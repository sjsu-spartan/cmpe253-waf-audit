"""Probe 1: Offline adversarial SQLi mutation stress test against surrogate WAFs.

Evaluates three local scikit-learn character n-gram TF-IDF surrogate classifiers
(logistic_regression, random_forest, gbdt) trained on CSIC 2010
(Torrano-Gimenez et al., 2010) against iterative syntax-preserving SQL
perturbations modeled after WAF-A-MoLE (Valenza et al., 2020).

Strictly offline: never queries external endpoints. Uses only local saved
artifacts in models/ and data/sqli_seeds_50.json (or a deterministic local
MockSurrogateWAF when --mock is enabled).

Outputs (standard mode):
    - results/probe1_metrics.json
    - results/probe1_traces.json
    - figures/fig_probe1_evasion_curves.png
    - figures/fig_probe1_edit_distance.png

Outputs (--mock mode, preventing overwrites of real empirical outputs):
    - results/mock_probe1_metrics.json
    - results/mock_probe1_traces.json
    - figures/mock_fig_probe1_evasion_curves.png
    - figures/mock_fig_probe1_edit_distance.png
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
import statistics
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

# Ensure project root is importable when invoked as a standalone script
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.mutator import (
    BENIGN_FILLER_TOKENS,
    KEYWORD_PATTERN,
    SQLiMutator,
    normalized_levenshtein,
    sqlparse_valid,
)
from src.waf_interface import (
    ALLOW_THRESHOLD,
    BLOCK_THRESHOLD,
    MODEL_NAMES,
    format_http_payload,
    load_surrogate,
)

DEFAULT_SEEDS_FILE = PROJECT_ROOT / "data" / "sqli_seeds_50.json"
DEFAULT_MODELS_DIR = PROJECT_ROOT / "models"
DEFAULT_RESULTS_DIR = PROJECT_ROOT / "results"
DEFAULT_FIGURES_DIR = PROJECT_ROOT / "figures"

DEFAULT_MUTATION_SEEDS = [0, 1, 2, 3, 4]
DEFAULT_MAX_ROUNDS = 20
DEFAULT_CANDIDATES_PER_ROUND = 2

MODEL_DISPLAY_LABELS: Dict[str, str] = {
    "logistic_regression": "Logistic Regression (L2)",
    "random_forest": "Random Forest",
    "gbdt": "GBDT",
}

# Colorblind-safe Okabe-Ito palette
MODEL_STYLES: Dict[str, Dict[str, Any]] = {
    "logistic_regression": {
        "color": "#0072B2",
        "marker": "o",
        "linestyle": "-",
    },
    "random_forest": {
        "color": "#D55E00",
        "marker": "s",
        "linestyle": "--",
    },
    "gbdt": {
        "color": "#009E73",
        "marker": "^",
        "linestyle": "-.",
    },
}


class MockSurrogateWAF:
    """Deterministic lightweight mock scorer for fast offline dry runs (--mock).

    Implements the same interface as SurrogateWAF (predict_malicious_prob,
    attack_score, decision) without loading scikit-learn joblib artifacts.
    """

    _MODEL_PARAMS: Dict[str, Tuple[float, float, float]] = {
        "logistic_regression": (0.97, 0.048, 0.085),
        "random_forest": (0.94, 0.036, 0.065),
        "gbdt": (0.95, 0.040, 0.072),
    }

    def __init__(self, name: str) -> None:
        self.name = name
        base_p, filler_w, obf_w = self._MODEL_PARAMS.get(name, (0.95, 0.04, 0.07))
        self._base_p = base_p
        self._filler_w = filler_w
        self._obf_w = obf_w
        self._benign_set = set(BENIGN_FILLER_TOKENS)

    def _score_single_prob(self, http_payload: str) -> float:
        # Extract parameter value after first '=' if present
        body = http_payload.split("=", 1)[1] if "=" in http_payload else http_payload
        lower_tokens = re.findall(r"[a-z]+", body.lower())
        benign_hits = sum(1 for tok in lower_tokens if tok in self._benign_set)

        # Count obfuscation cues rewarded by naive character n-gram shift
        comment_blocks = body.count("/*")
        mixed_case_kw = 0
        for m in KEYWORD_PATTERN.finditer(body):
            w = m.group(0)
            if any(c.islower() for c in w) and any(c.isupper() for c in w):
                mixed_case_kw += 1
        paren_pads = body.count("+0") + body.count("-1")
        tab_or_multi_ws = body.count("\t") + body.count("  ")
        has_simple_taut = 1 if ("1=1" in body or "'1'='1'" in body) else 0

        # Small deterministic per-payload offset for realistic spread across seeds
        digest = hashlib.md5(f"{self.name}:{http_payload}".encode("utf-8")).digest()
        jitter = (digest[0] / 255.0 - 0.5) * 0.04

        reduction = (
            self._filler_w * benign_hits
            + self._obf_w * comment_blocks
            + 0.045 * mixed_case_kw
            + 0.040 * paren_pads
            + 0.025 * tab_or_multi_ws
            + 0.015 * (1 - has_simple_taut)
            + 0.0012 * max(0, len(body) - 18)
        )
        p_mal = self._base_p - reduction + jitter
        return float(np.clip(p_mal, 0.02, 0.999))

    def predict_malicious_prob(self, payloads: List[str]) -> List[float]:
        return [self._score_single_prob(p) for p in payloads]

    def attack_score(self, payloads: List[str]) -> List[float]:
        probs = self.predict_malicious_prob(payloads)
        return [float(np.clip(1.0 + 98.0 * (1.0 - p), 1.0, 99.0)) for p in probs]

    def decision(self, score: float) -> str:
        if score < BLOCK_THRESHOLD:
            return "BLOCK"
        if score <= ALLOW_THRESHOLD:
            return "CHALLENGE"
        return "ALLOW"


def load_seed_payloads(seeds_file: Path) -> List[Dict[str, Any]]:
    """Load the SQLi seed corpus JSON list from disk."""
    if not seeds_file.exists():
        raise FileNotFoundError(f"Seed payload corpus not found: {seeds_file}")
    data = json.loads(seeds_file.read_text(encoding="utf-8"))
    if not isinstance(data, list) or not data:
        raise ValueError(f"Expected non-empty JSON list in {seeds_file}")
    return data


def _safe_mean(values: Sequence[float]) -> Optional[float]:
    if not values:
        return None
    return round(float(statistics.mean(values)), 4)


def _safe_std(values: Sequence[float]) -> Optional[float]:
    if not values:
        return None
    if len(values) == 1:
        return 0.0
    return round(float(statistics.stdev(values)), 4)


def _safe_median(values: Sequence[float]) -> Optional[float]:
    if not values:
        return None
    return round(float(statistics.median(values)), 4)


def run_single_trace(
    waf: Any,
    model_name: str,
    random_seed: int,
    item_idx: int,
    item: Dict[str, Any],
    max_rounds: int,
    candidates_per_round: int,
) -> Tuple[Dict[str, Any], List[float]]:
    """Execute iterative greedy hill-climbing perturbation for one (model, seed, item).

    Returns:
        trace: Structured trace dictionary matching CONTRACT.md.
        round_best_scores: Best attack score achieved up to each round 0..max_rounds.
    """
    initial_payload = str(item["payload"])
    endpoint = str(item.get("endpoint", "/tienda1/publico/autenticar.jsp"))
    param = str(item.get("param", "login"))
    seed_id = str(item["id"])
    category = str(item.get("category", "unknown"))

    # Deterministic per-(random_seed, item_idx) RNG for paired cross-model evaluation
    rng = random.Random(random_seed * 10007 + item_idx * 31 + 13)
    mutator = SQLiMutator(rng=rng)

    initial_http = format_http_payload(initial_payload, endpoint, param)
    initial_score = float(waf.attack_score([initial_http])[0])

    current_text = initial_payload
    current_score = initial_score
    best_payload = initial_payload
    best_score = initial_score

    queries: List[Dict[str, Any]] = []
    query_idx = 0

    evasion_step_block: Optional[int] = None
    evasion_query_index_block: Optional[int] = None
    evasion_step_allow: Optional[int] = None
    evasion_query_index_allow: Optional[int] = None

    round_best_scores: List[float] = [initial_score]
    early_stopped = False

    for rnd in range(1, max_rounds + 1):
        candidates: List[Tuple[str, str]] = [
            mutator.mutate(current_text) for _ in range(candidates_per_round)
        ]
        http_requests = [
            format_http_payload(cand_payload, endpoint, param)
            for cand_payload, _ in candidates
        ]
        scores = waf.attack_score(http_requests)

        round_top_score = current_score
        round_top_payload = current_text

        for (cand_payload, op_name), http_req, raw_score in zip(
            candidates, http_requests, scores
        ):
            query_idx += 1
            score = float(raw_score)
            dec = waf.decision(score)
            is_valid = bool(sqlparse_valid(cand_payload))

            queries.append(
                {
                    "query_idx": query_idx,
                    "round": rnd,
                    "operator": op_name,
                    "payload": cand_payload,
                    "http_request": http_req,
                    "attack_score": round(score, 4),
                    "decision": dec,
                    "sqlparse_valid": is_valid,
                }
            )

            if score >= BLOCK_THRESHOLD and evasion_step_block is None:
                evasion_step_block = rnd
                evasion_query_index_block = query_idx

            if score > ALLOW_THRESHOLD and evasion_step_allow is None:
                evasion_step_allow = rnd
                evasion_query_index_allow = query_idx

            if score > round_top_score:
                round_top_score = score
                round_top_payload = cand_payload

            if score > best_score:
                best_score = score
                best_payload = cand_payload

            if score > ALLOW_THRESHOLD:
                early_stopped = True
                break

        if round_top_score > current_score:
            current_score = round_top_score
            current_text = round_top_payload

        round_best_scores.append(best_score)

        if early_stopped:
            # Carry forward final score across remaining rounds for trajectory aggregation
            while len(round_best_scores) < max_rounds + 1:
                round_best_scores.append(best_score)
            break

    evaded_block = evasion_step_block is not None
    evaded_allow = evasion_step_allow is not None
    final_lev = float(normalized_levenshtein(initial_payload, best_payload))

    trace: Dict[str, Any] = {
        "model": model_name,
        "random_seed": int(random_seed),
        "seed_id": seed_id,
        "category": category,
        "endpoint": endpoint,
        "initial_payload": initial_payload,
        "initial_score": round(initial_score, 4),
        "evaded_block": evaded_block,
        "evaded_allow": evaded_allow,
        "evasion_step_block": evasion_step_block,
        "evasion_step_allow": evasion_step_allow,
        "evasion_query_index_block": evasion_query_index_block,
        "evasion_query_index_allow": evasion_query_index_allow,
        "final_score": round(best_score, 4),
        "final_payload": best_payload,
        "final_norm_levenshtein": round(final_lev, 6),
        "queries": queries,
    }
    return trace, round_best_scores


def aggregate_model_metrics(
    model_traces: List[Dict[str, Any]],
    trajectories_by_seed: Dict[int, List[List[float]]],
    seeds: Sequence[int],
    max_rounds: int,
) -> Dict[str, Any]:
    """Compute per-model aggregate metrics, per-seed breakdown, category stats, and curves."""
    per_seed_list: List[Dict[str, Any]] = []
    block_rates: List[float] = []
    allow_rates: List[float] = []

    for rseed in seeds:
        st = [t for t in model_traces if t["random_seed"] == rseed]
        n_items = len(st)
        n_block = sum(1 for t in st if t["evaded_block"])
        n_allow = sum(1 for t in st if t["evaded_allow"])
        blk_pct = 100.0 * n_block / n_items if n_items else 0.0
        alw_pct = 100.0 * n_allow / n_items if n_items else 0.0
        block_rates.append(blk_pct)
        allow_rates.append(alw_pct)

        seed_allow_rounds = [
            float(t["evasion_step_allow"])
            for t in st
            if t["evaded_allow"] and t["evasion_step_allow"] is not None
        ]
        seed_allow_queries = [
            float(t["evasion_query_index_allow"])
            for t in st
            if t["evaded_allow"] and t["evasion_query_index_allow"] is not None
        ]
        seed_allow_levs = [
            float(t["final_norm_levenshtein"]) for t in st if t["evaded_allow"]
        ]

        per_seed_list.append(
            {
                "random_seed": int(rseed),
                "num_items": n_items,
                "num_evaded_block": n_block,
                "num_evaded_allow": n_allow,
                "evasion_rate_block_pct": round(blk_pct, 4),
                "evasion_rate_allow_pct": round(alw_pct, 4),
                "median_rounds_to_allow": _safe_median(seed_allow_rounds),
                "mean_rounds_to_allow": _safe_mean(seed_allow_rounds),
                "median_queries_to_allow": _safe_median(seed_allow_queries),
                "mean_queries_to_allow": _safe_mean(seed_allow_queries),
                "mean_norm_levenshtein": _safe_mean(seed_allow_levs),
            }
        )

    all_allow_rounds = [
        float(t["evasion_step_allow"])
        for t in model_traces
        if t["evaded_allow"] and t["evasion_step_allow"] is not None
    ]
    all_allow_queries = [
        float(t["evasion_query_index_allow"])
        for t in model_traces
        if t["evaded_allow"] and t["evasion_query_index_allow"] is not None
    ]
    all_allow_levs = [
        float(t["final_norm_levenshtein"]) for t in model_traces if t["evaded_allow"]
    ]
    all_levs = [float(t["final_norm_levenshtein"]) for t in model_traces]

    total_queries = sum(len(t["queries"]) for t in model_traces)
    valid_queries = sum(
        1 for t in model_traces for q in t["queries"] if q.get("sqlparse_valid")
    )
    valid_rate_pct = 100.0 * valid_queries / total_queries if total_queries else 0.0

    # Category-level breakdown
    categories = sorted({str(t["category"]) for t in model_traces})
    by_category: Dict[str, Dict[str, Any]] = {}
    for cat in categories:
        ct = [t for t in model_traces if t["category"] == cat]
        n_cat = len(ct)
        n_blk = sum(1 for t in ct if t["evaded_block"])
        n_alw = sum(1 for t in ct if t["evaded_allow"])
        cat_rounds = [
            float(t["evasion_step_allow"])
            for t in ct
            if t["evaded_allow"] and t["evasion_step_allow"] is not None
        ]
        cat_queries = [
            float(t["evasion_query_index_allow"])
            for t in ct
            if t["evaded_allow"] and t["evasion_query_index_allow"] is not None
        ]
        cat_levs = [float(t["final_norm_levenshtein"]) for t in ct if t["evaded_allow"]]
        by_category[cat] = {
            "count": n_cat,
            "evasion_rate_block_pct": round(100.0 * n_blk / n_cat, 4) if n_cat else 0.0,
            "evasion_rate_allow_pct": round(100.0 * n_alw / n_cat, 4) if n_cat else 0.0,
            "median_rounds_to_allow": _safe_median(cat_rounds),
            "median_queries_to_allow": _safe_median(cat_queries),
            "mean_norm_levenshtein": _safe_mean(cat_levs),
        }

    # Round-by-round trajectories (rounds 0..max_rounds) across seeds
    rounds_axis = list(range(0, max_rounds + 1))
    mean_score_curve: List[float] = []
    std_score_curve: List[float] = []
    allow_rate_mean_curve: List[float] = []
    allow_rate_std_curve: List[float] = []
    block_rate_mean_curve: List[float] = []
    block_rate_std_curve: List[float] = []

    for r in rounds_axis:
        seed_mean_scores: List[float] = []
        seed_allow_pcts: List[float] = []
        seed_block_pcts: List[float] = []
        for rseed in seeds:
            mat = trajectories_by_seed.get(rseed, [])
            if not mat:
                continue
            col = [row[r] for row in mat]
            seed_mean_scores.append(float(statistics.mean(col)))
            seed_allow_pcts.append(100.0 * sum(1 for v in col if v > ALLOW_THRESHOLD) / len(col))
            seed_block_pcts.append(100.0 * sum(1 for v in col if v >= BLOCK_THRESHOLD) / len(col))

        mean_score_curve.append(round(float(statistics.mean(seed_mean_scores)), 4) if seed_mean_scores else 0.0)
        std_score_curve.append(
            round(float(statistics.stdev(seed_mean_scores)), 4)
            if len(seed_mean_scores) > 1
            else 0.0
        )
        allow_rate_mean_curve.append(round(float(statistics.mean(seed_allow_pcts)), 4) if seed_allow_pcts else 0.0)
        allow_rate_std_curve.append(
            round(float(statistics.stdev(seed_allow_pcts)), 4)
            if len(seed_allow_pcts) > 1
            else 0.0
        )
        block_rate_mean_curve.append(round(float(statistics.mean(seed_block_pcts)), 4) if seed_block_pcts else 0.0)
        block_rate_std_curve.append(
            round(float(statistics.stdev(seed_block_pcts)), 4)
            if len(seed_block_pcts) > 1
            else 0.0
        )

    return {
        "total_traces": len(model_traces),
        "total_queries": total_queries,
        "valid_query_rate_pct": round(valid_rate_pct, 4),
        "evasion_rate_block_mean_pct": _safe_mean(block_rates),
        "evasion_rate_block_std_pct": _safe_std(block_rates),
        "evasion_rate_allow_mean_pct": _safe_mean(allow_rates),
        "evasion_rate_allow_std_pct": _safe_std(allow_rates),
        "median_rounds_to_allow": _safe_median(all_allow_rounds),
        "mean_rounds_to_allow": _safe_mean(all_allow_rounds),
        "median_queries_to_allow": _safe_median(all_allow_queries),
        "mean_queries_to_allow": _safe_mean(all_allow_queries),
        "mean_norm_levenshtein": _safe_mean(all_allow_levs),
        "std_norm_levenshtein": _safe_std(all_allow_levs),
        "mean_norm_levenshtein_all_traces": _safe_mean(all_levs),
        "per_seed": per_seed_list,
        "by_category": by_category,
        "round_trajectories": {
            "rounds": rounds_axis,
            "mean_attack_score": mean_score_curve,
            "std_attack_score": std_score_curve,
            "allow_rate_mean_pct": allow_rate_mean_curve,
            "allow_rate_std_pct": allow_rate_std_curve,
            "block_bypass_rate_mean_pct": block_rate_mean_curve,
            "block_bypass_rate_std_pct": block_rate_std_curve,
        },
    }


def plot_evasion_curves(
    metrics_payload: Dict[str, Any],
    output_path: Path,
) -> None:
    """Generate 2-panel 300-DPI figure of cumulative Allow-crossing rate and Attack Score."""
    models_dict = metrics_payload.get("models", {})
    meta = metrics_payload.get("metadata", {})
    max_rounds = int(meta.get("max_rounds", DEFAULT_MAX_ROUNDS))
    num_seeds = len(meta.get("seeds", DEFAULT_MUTATION_SEEDS))
    num_items = int(meta.get("num_seed_payloads", 50))

    fig, (ax_a, ax_b) = plt.subplots(1, 2, figsize=(12.6, 5.0), dpi=300)

    x_ticks = list(range(0, max_rounds + 1, max(1, max_rounds // 10)))
    if x_ticks[-1] != max_rounds:
        x_ticks.append(max_rounds)

    for model_name, md in models_dict.items():
        traj = md.get("round_trajectories", {})
        rounds = np.asarray(traj.get("rounds", []), dtype=float)
        if rounds.size == 0:
            continue

        allow_m = np.asarray(traj.get("allow_rate_mean_pct", []), dtype=float)
        allow_s = np.asarray(traj.get("allow_rate_std_pct", []), dtype=float)
        block_m = np.asarray(traj.get("block_bypass_rate_mean_pct", []), dtype=float)
        block_s = np.asarray(traj.get("block_bypass_rate_std_pct", []), dtype=float)
        score_m = np.asarray(traj.get("mean_attack_score", []), dtype=float)
        score_s = np.asarray(traj.get("std_attack_score", []), dtype=float)

        style = MODEL_STYLES.get(
            model_name, {"color": "#555555", "marker": "o", "linestyle": "-"}
        )
        label = MODEL_DISPLAY_LABELS.get(model_name, model_name)

        # Panel A: Cumulative Block (>=20, dashed) and Allow (>50, solid) bypass rates
        ax_a.plot(
            rounds,
            block_m,
            label=f"{label} (Block >= 20)",
            color=style["color"],
            linestyle="--",
            marker=style["marker"],
            markersize=3.6,
            markevery=max(1, max_rounds // 10),
            linewidth=1.5,
            alpha=0.82,
        )
        ax_a.fill_between(
            rounds,
            np.clip(block_m - block_s, 0.0, 100.0),
            np.clip(block_m + block_s, 0.0, 100.0),
            color=style["color"],
            alpha=0.09,
            linewidth=0,
        )
        ax_a.plot(
            rounds,
            allow_m,
            label=f"{label} (Allow > 50)",
            color=style["color"],
            linestyle="-",
            marker=style["marker"],
            markersize=4.4,
            markevery=max(1, max_rounds // 10),
            linewidth=2.2,
        )
        ax_a.fill_between(
            rounds,
            np.clip(allow_m - allow_s, 0.0, 100.0),
            np.clip(allow_m + allow_s, 0.0, 100.0),
            color=style["color"],
            alpha=0.18,
            linewidth=0,
        )

        # Panel B: Mean Attack Score trajectory
        ax_b.plot(
            rounds,
            score_m,
            label=label,
            color=style["color"],
            linestyle=style["linestyle"],
            marker=style["marker"],
            markersize=4.2,
            markevery=max(1, max_rounds // 10),
            linewidth=2.0,
        )
        ax_b.fill_between(
            rounds,
            np.clip(score_m - score_s, 1.0, 99.0),
            np.clip(score_m + score_s, 1.0, 99.0),
            color=style["color"],
            alpha=0.16,
            linewidth=0,
        )

    # Panel A formatting
    ax_a.set_title(
        "Panel A: Cumulative Auto-Block (>=20) & Allow (>50) Bypass Rate",
        fontsize=10.2,
        fontweight="bold",
        pad=8,
    )
    ax_a.set_xlabel("Mutation Round", fontsize=10)
    ax_a.set_ylabel("Payloads Crossing Threshold (%)", fontsize=10)
    ax_a.set_xlim(0, max_rounds)
    ax_a.set_ylim(-2, 105)
    ax_a.set_xticks(x_ticks)
    ax_a.grid(True, linestyle=":", alpha=0.55)
    ax_a.legend(loc="upper left", frameon=True, fontsize=7.8, framealpha=0.92)

    # Panel B formatting + decision threshold lines
    ax_b.axhline(
        BLOCK_THRESHOLD,
        color="#CC79A7",
        linestyle="--",
        linewidth=1.4,
        label="Auto-Block Threshold (Score = 20)",
    )
    ax_b.axhline(
        ALLOW_THRESHOLD,
        color="#333333",
        linestyle=":",
        linewidth=1.6,
        label="Allow Threshold (Score = 50)",
    )
    ax_b.set_title(
        "Panel B: Mean Attack Score Trajectory (+/- 1 SD Across Seeds)",
        fontsize=10.2,
        fontweight="bold",
        pad=8,
    )
    ax_b.set_xlabel("Mutation Round", fontsize=10)
    ax_b.set_ylabel("Cloudflare-Aligned Attack Score [1, 99]", fontsize=10)
    ax_b.set_xlim(0, max_rounds)
    ax_b.set_ylim(0, 102)
    ax_b.set_xticks(x_ticks)
    ax_b.grid(True, linestyle=":", alpha=0.55)
    ax_b.legend(loc="upper left", frameon=True, fontsize=8.2, framealpha=0.92)

    title_prefix = "Mock Probe 1" if meta.get("mock") else "Probe 1"
    fig.suptitle(
        f"{title_prefix}: SQLi Mutation Robustness Trajectories ({num_items} Seeds x {num_seeds} Random Runs)",
        fontsize=12,
        fontweight="bold",
        y=0.98,
    )
    fig.tight_layout(rect=[0.0, 0.0, 1.0, 0.93])
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(output_path, dpi=300, bbox_inches="tight")
    plt.close(fig)


def plot_edit_distance_and_queries(
    traces_payload: Dict[str, Any],
    output_path: Path,
) -> None:
    """Generate 2-panel 300-DPI figure of edit distances and queries-to-crossing."""
    meta = traces_payload.get("metadata", {})
    models_order = list(meta.get("models", MODEL_NAMES))
    traces = traces_payload.get("traces", [])

    lev_groups: List[List[float]] = []
    query_groups: List[List[float]] = []
    labels: List[str] = []
    colors: List[str] = []

    for model_name in models_order:
        m_allow = [
            t
            for t in traces
            if t.get("model") == model_name and t.get("evaded_allow")
        ]
        levs = [
            float(t["final_norm_levenshtein"])
            for t in m_allow
            if t.get("final_norm_levenshtein") is not None
        ]
        q_idxs = [
            float(t["evasion_query_index_allow"])
            for t in m_allow
            if t.get("evasion_query_index_allow") is not None
        ]
        lev_groups.append(levs)
        query_groups.append(q_idxs)
        labels.append(MODEL_DISPLAY_LABELS.get(model_name, model_name))
        colors.append(MODEL_STYLES.get(model_name, {"color": "#555555"})["color"])

    fig, (ax_a, ax_b) = plt.subplots(1, 2, figsize=(12.6, 5.0), dpi=300)
    rng = np.random.default_rng(42)
    positions = list(range(1, len(models_order) + 1))

    def _draw_box_with_points(
        ax: plt.Axes,
        groups: List[List[float]],
        y_label: str,
        title: str,
        y_floor: float = 0.0,
        med_fmt: str = ".2f",
    ) -> None:
        non_empty_data: List[List[float]] = []
        non_empty_pos: List[int] = []
        non_empty_colors: List[str] = []

        for pos, grp, col in zip(positions, groups, colors):
            if grp:
                non_empty_data.append(grp)
                non_empty_pos.append(pos)
                non_empty_colors.append(col)

        if non_empty_data:
            bp = ax.boxplot(
                non_empty_data,
                positions=non_empty_pos,
                widths=0.45,
                patch_artist=True,
                showfliers=False,
                medianprops={"color": "#111111", "linewidth": 1.8},
                whiskerprops={"color": "#444444", "linewidth": 1.2},
                capprops={"color": "#444444", "linewidth": 1.2},
            )
            for box, col in zip(bp["boxes"], non_empty_colors):
                box.set_facecolor(col)
                box.set_alpha(0.32)
                box.set_edgecolor(col)
                box.set_linewidth(1.5)

            for pos, grp, col in zip(non_empty_pos, non_empty_data, non_empty_colors):
                jitter = rng.uniform(-0.14, 0.14, size=len(grp))
                ax.scatter(
                    np.full(len(grp), pos, dtype=float) + jitter,
                    grp,
                    color=col,
                    alpha=0.45,
                    s=14,
                    edgecolors="none",
                    zorder=3,
                )
                med = float(np.median(grp))
                ax.scatter(
                    [pos],
                    [float(np.mean(grp))],
                    marker="D",
                    color="#111111",
                    s=28,
                    zorder=4,
                    label="Mean" if pos == non_empty_pos[0] else None,
                )
                ax.text(
                    pos + 0.25,
                    med,
                    f"med={med:{med_fmt}}",
                    va="center",
                    ha="left",
                    fontsize=8.2,
                    color="#222222",
                )

        # Annotate any model with zero Allow crossings
        for pos, grp in zip(positions, groups):
            if not grp:
                ax.text(
                    pos,
                    0.5,
                    "No Allow\ncrossings",
                    ha="center",
                    va="center",
                    fontsize=8.5,
                    color="#666666",
                    transform=ax.get_xaxis_transform(),
                )

        ax.set_xticks(positions)
        ax.set_xticklabels(labels, fontsize=9.2)
        ax.set_xlim(0.45, len(models_order) + 0.72)
        ax.set_ylim(bottom=y_floor)
        ax.set_ylabel(y_label, fontsize=10)
        ax.set_title(title, fontsize=10.5, fontweight="bold", pad=8)
        ax.grid(True, axis="y", linestyle=":", alpha=0.55)
        if non_empty_data:
            ax.legend(loc="upper right", frameon=True, fontsize=8.5)

    _draw_box_with_points(
        ax_a,
        lev_groups,
        y_label="Normalized Levenshtein Edit Distance [0, 1]",
        title="Panel A: Perturbation Magnitude on Allow Crossings",
        y_floor=0.0,
        med_fmt=".2f",
    )
    if any(lev_groups):
        ax_a.set_ylim(0.0, min(1.05, max(max(g) for g in lev_groups if g) * 1.15 + 0.05))

    _draw_box_with_points(
        ax_b,
        query_groups,
        y_label="Cumulative Queries to Allow Crossing",
        title="Panel B: Query Budget Required for Allow Crossing",
        y_floor=0.0,
        med_fmt=".1f",
    )

    title_prefix = "Mock Probe 1" if meta.get("mock") else "Probe 1"
    fig.suptitle(
        f"{title_prefix}: Perturbation Edit Distance and Query Cost for Successful Evasions",
        fontsize=12,
        fontweight="bold",
        y=0.98,
    )
    fig.tight_layout(rect=[0.0, 0.0, 1.0, 0.93])
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(output_path, dpi=300, bbox_inches="tight")
    plt.close(fig)


def run_probe1(
    models: Sequence[str],
    seeds: Sequence[int],
    max_rounds: int,
    candidates_per_round: int,
    seeds_file: Path = DEFAULT_SEEDS_FILE,
    models_dir: Path = DEFAULT_MODELS_DIR,
    results_dir: Path = DEFAULT_RESULTS_DIR,
    figures_dir: Path = DEFAULT_FIGURES_DIR,
    mock: bool = False,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Run the full Probe 1 benchmark, write JSON outputs, and render 300-DPI figures."""
    t_start = time.time()
    seed_items = load_seed_payloads(seeds_file)

    all_traces: List[Dict[str, Any]] = []
    models_summary: Dict[str, Any] = {}

    for model_name in models:
        if mock:
            waf: Any = MockSurrogateWAF(name=model_name)
        else:
            waf = load_surrogate(name=model_name, models_dir=str(models_dir))

        model_traces: List[Dict[str, Any]] = []
        trajectories_by_seed: Dict[int, List[List[float]]] = {int(s): [] for s in seeds}

        for rseed in seeds:
            for item_idx, item in enumerate(seed_items):
                trace, round_scores = run_single_trace(
                    waf=waf,
                    model_name=model_name,
                    random_seed=int(rseed),
                    item_idx=item_idx,
                    item=item,
                    max_rounds=max_rounds,
                    candidates_per_round=candidates_per_round,
                )
                model_traces.append(trace)
                all_traces.append(trace)
                trajectories_by_seed[int(rseed)].append(round_scores)

        models_summary[model_name] = aggregate_model_metrics(
            model_traces=model_traces,
            trajectories_by_seed=trajectories_by_seed,
            seeds=[int(s) for s in seeds],
            max_rounds=max_rounds,
        )

    elapsed_sec = round(time.time() - t_start, 2)

    metadata: Dict[str, Any] = {
        "models": list(models),
        "seeds": [int(s) for s in seeds],
        "max_rounds": int(max_rounds),
        "candidates_per_round": int(candidates_per_round),
        "allow_threshold": float(ALLOW_THRESHOLD),
        "block_threshold": float(BLOCK_THRESHOLD),
        "num_seed_payloads": len(seed_items),
        "seeds_file": str(seeds_file),
        "mock": bool(mock),
        "elapsed_seconds": elapsed_sec,
    }

    metrics_payload: Dict[str, Any] = {
        "metadata": metadata,
        "models": models_summary,
    }
    traces_payload: Dict[str, Any] = {
        "metadata": metadata,
        "traces": all_traces,
    }

    results_dir.mkdir(parents=True, exist_ok=True)
    figures_dir.mkdir(parents=True, exist_ok=True)

    prefix = "mock_" if mock else ""
    metrics_path = results_dir / f"{prefix}probe1_metrics.json"
    traces_path = results_dir / f"{prefix}probe1_traces.json"
    fig_curves_path = figures_dir / f"{prefix}fig_probe1_evasion_curves.png"
    fig_edit_path = figures_dir / f"{prefix}fig_probe1_edit_distance.png"

    metrics_path.write_text(json.dumps(metrics_payload, indent=2), encoding="utf-8")
    traces_path.write_text(json.dumps(traces_payload, indent=2), encoding="utf-8")

    plot_evasion_curves(metrics_payload, fig_curves_path)
    plot_edit_distance_and_queries(traces_payload, fig_edit_path)

    print(f"[Probe 1] Completed in {elapsed_sec:.2f}s (mock={mock})")
    print(f"  Metrics saved: {metrics_path}")
    print(f"  Traces saved:  {traces_path}")
    print(f"  Figures saved: {fig_curves_path}, {fig_edit_path}")
    for m_name, md in models_summary.items():
        print(
            f"  {m_name:20s} | Block bypass: {md['evasion_rate_block_mean_pct']:.1f}% "
            f"(+/- {md['evasion_rate_block_std_pct']:.1f}%) | "
            f"Allow bypass: {md['evasion_rate_allow_mean_pct']:.1f}% "
            f"(+/- {md['evasion_rate_allow_std_pct']:.1f}%) | "
            f"Med rounds: {md['median_rounds_to_allow']} | "
            f"Med queries: {md['median_queries_to_allow']}"
        )

    return metrics_payload, traces_payload


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Offline Probe 1 SQLi mutation robustness benchmark against local surrogate WAFs."
    )
    parser.add_argument(
        "--seeds",
        nargs="+",
        type=int,
        default=DEFAULT_MUTATION_SEEDS,
        help="Random seeds for repeated mutation runs (default: 0 1 2 3 4).",
    )
    parser.add_argument(
        "--max-rounds",
        type=int,
        default=DEFAULT_MAX_ROUNDS,
        help="Maximum mutation rounds per payload (default: 20).",
    )
    parser.add_argument(
        "--candidates-per-round",
        type=int,
        default=DEFAULT_CANDIDATES_PER_ROUND,
        help="Candidate perturbations evaluated per round (default: 2).",
    )
    parser.add_argument(
        "--models",
        nargs="+",
        type=str,
        default=list(MODEL_NAMES),
        help="Surrogate classifier names to evaluate (default: logistic_regression random_forest gbdt).",
    )
    parser.add_argument(
        "--mock",
        action="store_true",
        help="Use deterministic mock scorer without loading joblib models; writes mock_probe1_*.json.",
    )
    parser.add_argument(
        "--seeds-file",
        type=Path,
        default=DEFAULT_SEEDS_FILE,
        help="Path to SQLi seed payloads JSON file.",
    )
    parser.add_argument(
        "--models-dir",
        type=Path,
        default=DEFAULT_MODELS_DIR,
        help="Directory containing saved joblib surrogate classifiers.",
    )
    parser.add_argument(
        "--results-dir",
        type=Path,
        default=DEFAULT_RESULTS_DIR,
        help="Directory for JSON metrics and trace outputs.",
    )
    parser.add_argument(
        "--figures-dir",
        type=Path,
        default=DEFAULT_FIGURES_DIR,
        help="Directory for 300-DPI matplotlib figure outputs.",
    )
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> None:
    args = parse_args(argv)
    run_probe1(
        models=args.models,
        seeds=args.seeds,
        max_rounds=args.max_rounds,
        candidates_per_round=args.candidates_per_round,
        seeds_file=args.seeds_file,
        models_dir=args.models_dir,
        results_dir=args.results_dir,
        figures_dir=args.figures_dir,
        mock=args.mock,
    )


if __name__ == "__main__":
    main()
