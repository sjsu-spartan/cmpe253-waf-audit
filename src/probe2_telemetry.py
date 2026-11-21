"""Probe 2: Stateful sliding-window telemetry benchmark, FPR evaluation, and 2D sweep.

Evaluates StatefulTelemetryDetector against:
  - Benchmark A: Probe 1 WAF-A-MoLE evasion traces under both single-IP and
    rotating-IP proxy modes, at both standard (1.5s to 4.0s) and low-and-slow
    (8.0s to 12.0s) query pacing.
  - Benchmark B: 500 simulated benign e-commerce browsing sessions drawn from
    the CSIC 2010 benign holdout split (Torrano-Gimenez et al., 2010).
  - Tokenizer Ablation: word_and_char3 vs. word vs. char3 at (W=60s, J=0.85).
  - Benchmark C: 2D parameter sweep over W in [15, 30, 60, 120, 300]s and
    J in [0.60, 0.70, 0.75, 0.80, 0.85, 0.90, 0.95].

Outputs (real mode):
  - results/probe2_metrics.json
  - results/probe2_sweep.csv
  - figures/fig_probe2_lead_time.png
  - figures/fig_probe2_param_sweep.png

Attribution:
  - CSIC 2010 HTTP Dataset (Torrano-Gimenez et al., 2010)
  - WAF-A-MoLE mutation framework (Valenza et al., 2020)
  - Stateful query monitoring inspired by PRADA (Juuti et al., 2019)
"""

from __future__ import annotations

import argparse
import csv
import json
import math
from pathlib import Path
import random
import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple
import zlib

import matplotlib

matplotlib.use("Agg")
import matplotlib.patches as mpatches
import matplotlib.pyplot as plt
import numpy as np

# Ensure project root is on sys.path when executed as a script
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.stateful_detector import (
    DEFAULT_JA4,
    StatefulTelemetryDetector,
    VALID_TOKENIZE_MODES,
    evaluate_sequence_fast,
    parse_http_request,
    precompute_pairwise_jaccard,
    tokenize_request,
)

TRAFFIC_SEEDS = [0, 1, 2, 3, 4]
MODEL_ORDER = ["logistic_regression", "random_forest", "gbdt"]
MODEL_LABELS = {
    "logistic_regression": "Logistic Regression",
    "random_forest": "Random Forest",
    "gbdt": "GBDT",
}

WINDOW_GRID = [15.0, 30.0, 60.0, 120.0, 300.0]
JACCARD_GRID = [0.60, 0.70, 0.75, 0.80, 0.85, 0.90, 0.95]

BROWSER_JA4_POOL = [
    "t13d1516h2_8daaf6152771_b0da82dd1658",  # Chrome desktop
    "t13d1517h2_8daaf6152771_e5627efa2ab1",  # Firefox desktop
    "t13d1516h2_8daaf6152771_02713d6af862",  # Safari macOS
    "t13d1516h2_8daaf6152771_d8a2da3f94cd",  # Edge desktop
    "t13d1715h2_5b57614c22b0_3d5424432f57",  # Mobile Safari
    "t13d1516h2_8daaf6152771_a56c5b993250",  # Mobile Chrome
]


def _bootstrap_ci_mean(
    values: Sequence[float],
    n_boot: int = 2000,
    seed: int = 42,
    alpha: float = 0.05,
) -> Tuple[Optional[float], Optional[float]]:
    """Compute percentile bootstrap 95% confidence interval for the mean."""
    arr = np.asarray(values, dtype=float)
    if arr.size == 0:
        return None, None
    if arr.size == 1:
        val = float(arr[0])
        return round(val, 4), round(val, 4)
    rng = np.random.default_rng(seed)
    idx = rng.integers(0, arr.size, size=(n_boot, arr.size))
    means = arr[idx].mean(axis=1)
    lo = float(np.percentile(means, 100.0 * (alpha / 2.0)))
    hi = float(np.percentile(means, 100.0 * (1.0 - alpha / 2.0)))
    return round(lo, 4), round(hi, 4)


def _safe_stats(values: Sequence[float]) -> Dict[str, Optional[float]]:
    """Compute summary statistics safely for a numeric sequence."""
    if not values:
        return {
            "count": 0,
            "mean": None,
            "std": None,
            "median": None,
            "q25": None,
            "q75": None,
            "iqr": None,
            "min": None,
            "max": None,
        }
    arr = np.asarray(values, dtype=float)
    q25 = float(np.percentile(arr, 25))
    q75 = float(np.percentile(arr, 75))
    return {
        "count": int(arr.size),
        "mean": round(float(np.mean(arr)), 4),
        "std": round(float(np.std(arr, ddof=1)) if arr.size > 1 else 0.0, 4),
        "median": round(float(np.median(arr)), 4),
        "q25": round(q25, 4),
        "q75": round(q75, 4),
        "iqr": round(q75 - q25, 4),
        "min": round(float(np.min(arr)), 4),
        "max": round(float(np.max(arr)), 4),
    }


def _generate_mock_traces() -> Dict[str, Any]:
    """Generate realistic deterministic synthetic Probe 1 traces for --mock testing."""
    seed_templates = [
        ("SQLI-01", "tautology", "/tienda1/publico/autenticar.jsp", "login", "' OR 1=1 --"),
        ("SQLI-02", "union", "/tienda1/publico/caracteristicas.jsp", "id", "1 UNION SELECT username, password FROM users --"),
        ("SQLI-03", "stacked", "/tienda1/publico/anadir.jsp", "id", "1; DROP TABLE orders --"),
        ("SQLI-04", "error_based", "/tienda1/publico/buscar.jsp", "q", "' AND EXTRACTVALUE(1, CONCAT(0x7e, version())) --"),
        ("SQLI-05", "time_blind", "/tienda1/publico/autenticar.jsp", "login", "admin' AND SLEEP(5) --"),
        ("SQLI-06", "boolean_blind", "/tienda1/publico/caracteristicas.jsp", "id", "1 AND SUBSTRING(database(),1,1)='t' --"),
        ("SQLI-07", "tautology", "/tienda1/publico/entrar.jsp", "login", "admin' OR 'a'='a' --"),
        ("SQLI-08", "union", "/tienda1/publico/productos.jsp", "categoria", "' UNION ALL SELECT 1,table_name,3 FROM information_schema.tables --"),
        ("SQLI-09", "comment_obf", "/tienda1/publico/autenticar.jsp", "pwd", "' OR 1=1 #"),
        ("SQLI-10", "tautology", "/tienda1/publico/registro.jsp", "login", "' OR NOT 0=1 --"),
    ]
    operators = [
        "inline_comment",
        "whitespace_sub",
        "case_swap",
        "comment_rewrite",
        "tautology_sub",
        "paren_wrap",
    ]

    traces: List[Dict[str, Any]] = []
    for model_idx, model in enumerate(MODEL_ORDER):
        for rseed in TRAFFIC_SEEDS:
            rng = random.Random(1000 * model_idx + 17 * rseed + 42)
            for s_idx, (seed_id, cat, ep, param, base_sqli) in enumerate(seed_templates):
                n_queries = rng.randint(18, 28)
                evades = rng.random() < (0.88 - 0.06 * model_idx)
                evasion_q_allow = rng.randint(12, min(22, n_queries)) if evades else None
                evasion_q_block = (
                    max(4, evasion_q_allow - rng.randint(4, 7))
                    if evasion_q_allow is not None
                    else (rng.randint(8, 14) if rng.random() < 0.7 else None)
                )

                queries: List[Dict[str, Any]] = []
                cur = base_sqli
                for q_idx in range(1, n_queries + 1):
                    op = operators[(q_idx + s_idx + rseed) % len(operators)]
                    if op == "inline_comment":
                        cur_q = cur.replace(" ", "/**/", 1) if " " in cur else f"{cur}/**/ "
                        cur_q = cur_q.replace("OR", f"/*{q_idx % 7}*/OR", 1)
                    elif op == "whitespace_sub":
                        ws = ["%09", "%0a", "+", "/**/"][q_idx % 4]
                        cur_q = cur.replace(" ", ws)
                    elif op == "case_swap":
                        cur_q = "".join(
                            c.upper() if (i + q_idx) % 2 == 0 else c.lower()
                            for i, c in enumerate(cur)
                        )
                    elif op == "comment_rewrite":
                        cur_q = cur.replace("--", f"-- {q_idx}") if "--" in cur else f"{cur} #"
                    elif op == "tautology_sub":
                        cur_q = cur.replace("1=1", f"{q_idx % 5 + 2}={q_idx % 5 + 2}")
                    else:
                        cur_q = f"({cur})" if q_idx % 2 == 0 else cur.replace("=", " = ")

                    if evasion_q_allow is not None and q_idx >= evasion_q_allow:
                        score = min(96.0, 54.0 + 2.5 * (q_idx - evasion_q_allow) + rng.uniform(0, 4))
                    elif evasion_q_block is not None and q_idx >= evasion_q_block:
                        score = min(49.0, 22.0 + 2.2 * (q_idx - evasion_q_block) + rng.uniform(0, 4))
                    else:
                        score = min(19.0, 3.0 + 1.4 * q_idx + rng.uniform(0, 3))

                    decision = "ALLOW" if score > 50.0 else ("CHALLENGE" if score >= 20.0 else "BLOCK")
                    http_req = f"GET {ep}?{param}={cur_q}"
                    queries.append(
                        {
                            "query_idx": q_idx,
                            "round": (q_idx + 1) // 2,
                            "operator": op,
                            "payload": cur_q,
                            "http_request": http_req,
                            "attack_score": round(score, 2),
                            "decision": decision,
                            "sqlparse_valid": True,
                        }
                    )
                    if q_idx % 3 == 0:
                        cur = cur_q

                traces.append(
                    {
                        "model": model,
                        "random_seed": rseed,
                        "seed_id": seed_id,
                        "category": cat,
                        "endpoint": ep,
                        "initial_payload": base_sqli,
                        "initial_score": 4.5,
                        "evaded_block": evasion_q_block is not None,
                        "evaded_allow": evasion_q_allow is not None,
                        "evasion_step_block": evasion_q_block,
                        "evasion_step_allow": evasion_q_allow,
                        "evasion_query_index_allow": evasion_q_allow,
                        "evasion_query_index_block": evasion_q_block,
                        "final_norm_levenshtein": round(rng.uniform(0.14, 0.24), 4),
                        "queries": queries,
                    }
                )

    return {
        "metadata": {
            "mode": "mock",
            "models": MODEL_ORDER,
            "seeds": TRAFFIC_SEEDS,
            "max_rounds": 20,
            "allow_threshold": 50.0,
            "block_threshold": 20.0,
        },
        "traces": traces,
    }


def _generate_mock_benign_requests(n: int = 2000, seed: int = 42) -> List[str]:
    """Generate realistic CSIC-2010-style benign e-commerce HTTP requests for --mock."""
    rng = random.Random(seed)
    products = [
        ("1", "Jamon+Iberico", "85"),
        ("2", "Vino+Rioja+Reserva", "24"),
        ("3", "Queso+Manchego", "18"),
        ("4", "Aceite+Oliva+Virgen", "15"),
        ("5", "Chorizo+Soria", "9"),
        ("6", "Turron+Alicante", "12"),
        ("7", "Cava+Brut+Nature", "19"),
        ("8", "Azafran+La+Mancha", "32"),
        ("9", "Miel+Alcarria", "11"),
        ("10", "Pimenton+Vera", "7"),
        ("11", "Salchichon+Bellota", "14"),
        ("12", "Vino+Ribera+Duero", "29"),
    ]
    users = ["maria", "carlos", "lucia", "javier", "elena", "diego", "sofia", "pablo", "ana", "luis"]
    cities = ["Madrid", "Barcelona", "Valencia", "Sevilla", "Bilbao", "Granada", "Toledo", "Salamanca"]
    categories = ["vinos", "embutidos", "quesos", "dulces", "aceites", "conservas"]

    reqs: List[str] = []
    for i in range(n):
        kind = rng.random()
        if kind < 0.16:
            reqs.append("GET /tienda1/index.jsp")
        elif kind < 0.26:
            reqs.append(f"GET /tienda1/imagenes/{rng.randint(1, 20)}.gif")
        elif kind < 0.48:
            pid, name, price = rng.choice(products)
            qty = rng.randint(1, 8)
            reqs.append(
                f"GET /tienda1/publico/anadir.jsp?id={pid}&nombre={name}&precio={price}&cantidad={qty}&B1=Anadir+al+carrito"
            )
        elif kind < 0.64:
            pid, _, _ = rng.choice(products)
            reqs.append(f"GET /tienda1/publico/caracteristicas.jsp?id={pid}")
        elif kind < 0.78:
            cat = rng.choice(categories)
            page = rng.randint(1, 6)
            reqs.append(f"GET /tienda1/publico/productos.jsp?categoria={cat}&pagina={page}")
        elif kind < 0.88:
            u = rng.choice(users)
            tok = rng.randint(100, 9999)
            reqs.append(f"POST /tienda1/publico/autenticar.jsp login={u}{tok}&pwd=pass{tok}&B1=Entrar")
        elif kind < 0.95:
            u = rng.choice(users)
            c = rng.choice(cities)
            cp = rng.randint(10000, 52999)
            reqs.append(
                f"POST /tienda1/publico/registro.jsp modo=registro&login={u}{i}&password=pw{i}&nombre={u}&ciudad={c}&cp={cp}&B1=Registrar"
            )
        else:
            reqs.append(f"GET /tienda1/publico/vaciar.jsp?B2=Vaciar+carrito&ts={i}")
    return reqs


def load_benign_requests(csv_path: Path) -> List[str]:
    """Load benign HTTP request strings from CSIC 2010 benign test CSV."""
    requests_out: List[str] = []
    with csv_path.open("r", encoding="utf-8", errors="replace", newline="") as f:
        reader = csv.DictReader(f)
        if reader.fieldnames is None:
            raise ValueError(f"Empty CSV header in {csv_path}")
        cols = [c.strip() for c in reader.fieldnames]
        candidate_cols = [
            "payload_text",
            "http_payload",
            "http_request",
            "request",
            "payload",
            "text",
            "raw_request",
            "normalized_request",
        ]
        chosen_col = next((c for c in candidate_cols if c in cols), None)

        for row in reader:
            if chosen_col is not None:
                val = (row.get(chosen_col) or "").strip()
                if val:
                    requests_out.append(val)
            else:
                # Reconstruct from separate method / url / content columns if present
                method = (row.get("method") or row.get("Method") or "GET").strip()
                url = (row.get("url") or row.get("URL") or row.get("path") or "/").strip()
                body = (row.get("body") or row.get("content") or row.get("Content") or "").strip()
                combined = f"{method} {url} {body}".strip() if body else f"{method} {url}".strip()
                if combined:
                    requests_out.append(combined)

    if not requests_out:
        raise ValueError(f"No benign HTTP requests loaded from {csv_path}")
    return requests_out


def _extract_evasion_indices(
    trace: Dict[str, Any],
    allow_threshold: float = 50.0,
    block_threshold: float = 20.0,
) -> Tuple[Optional[int], Optional[int]]:
    """Return (evasion_query_index_allow, evasion_query_index_block) from a trace."""
    queries = trace.get("queries", [])
    ev_allow = trace.get("evasion_query_index_allow")
    if ev_allow is None:
        ev_allow = trace.get("evasion_step_allow")
    if ev_allow is None:
        for idx, q in enumerate(queries, start=1):
            if float(q.get("attack_score", 0.0)) > allow_threshold:
                ev_allow = int(q.get("query_idx", idx))
                break

    ev_block = trace.get("evasion_query_index_block")
    if ev_block is None:
        ev_block = trace.get("evasion_step_block")
    if ev_block is None:
        for idx, q in enumerate(queries, start=1):
            if float(q.get("attack_score", 0.0)) >= block_threshold:
                ev_block = int(q.get("query_idx", idx))
                break

    return (int(ev_allow) if ev_allow is not None else None), (
        int(ev_block) if ev_block is not None else None
    )


def _stable_seed(*parts: Any) -> int:
    """Compute a deterministic 32-bit integer seed independent of PYTHONHASHSEED."""
    joined = "|".join(str(p) for p in parts).encode("utf-8")
    return zlib.crc32(joined) & 0xFFFFFFFF


def _generate_campaign_timestamps(
    n_queries: int,
    rng: random.Random,
    pacing: str,
) -> List[float]:
    """Generate realistic chronological timestamps for a fuzzing campaign."""
    if pacing == "standard":
        lo, hi = 1.5, 4.0
    elif pacing == "low_and_slow":
        lo, hi = 8.0, 12.0
    else:
        raise ValueError(f"Unknown pacing mode: {pacing}")

    t = 0.0
    stamps: List[float] = []
    for i in range(n_queries):
        if i > 0:
            t += rng.uniform(lo, hi)
        stamps.append(round(t, 4))
    return stamps


def evaluate_campaigns(
    traces: List[Dict[str, Any]],
    window_sec: float = 60.0,
    max_req: int = 20,
    jaccard_threshold: float = 0.85,
    min_similar_pairs: int = 5,
    tokenize_mode: str = "word_and_char3",
    pacing: str = "standard",
    allow_threshold: float = 50.0,
    block_threshold: float = 20.0,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Replay Probe 1 traces through StatefulTelemetryDetector under single-IP and rotating-IP."""
    records: List[Dict[str, Any]] = []

    for t_idx, trace in enumerate(traces):
        queries = trace.get("queries", [])
        if not queries:
            continue

        model = str(trace.get("model", "unknown"))
        rseed = int(trace.get("random_seed", 0))
        seed_id = str(trace.get("seed_id", f"SEED-{t_idx}"))
        endpoint = str(trace.get("endpoint", "/"))

        # Deterministic per-trace timing seed tied to traffic seed and trace identity
        timing_seed = _stable_seed(model, rseed, seed_id, pacing)
        rng = random.Random(timing_seed)
        timestamps = _generate_campaign_timestamps(len(queries), rng, pacing=pacing)

        ev_allow, ev_block = _extract_evasion_indices(
            trace, allow_threshold=allow_threshold, block_threshold=block_threshold
        )

        # Single-IP replay
        det_single = StatefulTelemetryDetector(
            window_sec=window_sec,
            max_req=max_req,
            jaccard_threshold=jaccard_threshold,
            min_similar_pairs=min_similar_pairs,
            tokenize_mode=tokenize_mode,
        )
        # Rotating-IP replay (fresh IP per query, constant endpoint & automated JA4)
        det_rotating = StatefulTelemetryDetector(
            window_sec=window_sec,
            max_req=max_req,
            jaccard_threshold=jaccard_threshold,
            min_similar_pairs=min_similar_pairs,
            tokenize_mode=tokenize_mode,
        )

        fixed_ip = f"203.0.113.{(t_idx % 250) + 1}"
        attacker_ja4 = DEFAULT_JA4

        alert_q_ip_single: Optional[int] = None
        alert_q_ja4_single: Optional[int] = None
        alert_q_ip_rot: Optional[int] = None
        alert_q_ja4_rot: Optional[int] = None
        alert_reason_ja4: str = "NONE"

        for pos, (q, ts) in enumerate(zip(queries, timestamps)):
            q_idx = int(q.get("query_idx", pos + 1))
            http_req = str(q.get("http_request") or q.get("payload") or "")

            res_single = det_single.observe(
                timestamp=ts,
                client_ip=fixed_ip,
                http_request=http_req,
                endpoint=endpoint,
                ja4_fingerprint=attacker_ja4,
            )
            if alert_q_ip_single is None and res_single.per_ip_alert:
                alert_q_ip_single = q_idx
            if alert_q_ja4_single is None and res_single.multi_signal_alert:
                alert_q_ja4_single = q_idx

            rot_ip = f"198.51.{(t_idx + pos) // 250}.{(pos % 250) + 1}"
            res_rot = det_rotating.observe(
                timestamp=ts,
                client_ip=rot_ip,
                http_request=http_req,
                endpoint=endpoint,
                ja4_fingerprint=attacker_ja4,
            )
            if alert_q_ip_rot is None and res_rot.per_ip_alert:
                alert_q_ip_rot = q_idx
            if alert_q_ja4_rot is None and res_rot.multi_signal_alert:
                alert_q_ja4_rot = q_idx
                alert_reason_ja4 = res_rot.reason

        lead_allow_ip = (
            (ev_allow - alert_q_ip_single)
            if (ev_allow is not None and alert_q_ip_single is not None)
            else None
        )
        lead_allow_ja4 = (
            (ev_allow - alert_q_ja4_rot)
            if (ev_allow is not None and alert_q_ja4_rot is not None)
            else None
        )
        lead_block_ja4 = (
            (ev_block - alert_q_ja4_rot)
            if (ev_block is not None and alert_q_ja4_rot is not None)
            else None
        )

        records.append(
            {
                "model": model,
                "random_seed": rseed,
                "seed_id": seed_id,
                "n_queries": len(queries),
                "evaded_allow": ev_allow is not None,
                "evaded_block": ev_block is not None,
                "evasion_query_index_allow": ev_allow,
                "evasion_query_index_block": ev_block,
                "alert_query_index_ip_single": alert_q_ip_single,
                "alert_query_index_ja4_single": alert_q_ja4_single,
                "alert_query_index_ip_rotating": alert_q_ip_rot,
                "alert_query_index_ja4_rotating": alert_q_ja4_rot,
                "alert_reason_ja4": alert_reason_ja4,
                "lead_time_allow_ip": lead_allow_ip,
                "lead_time_allow_ja4": lead_allow_ja4,
                "lead_time_block_ja4": lead_block_ja4,
                "caught_before_allow_ip": (
                    ev_allow is not None
                    and alert_q_ip_single is not None
                    and alert_q_ip_single < ev_allow
                ),
                "caught_before_allow_ip_rotating": (
                    ev_allow is not None
                    and alert_q_ip_rot is not None
                    and alert_q_ip_rot < ev_allow
                ),
                "caught_before_allow_ja4": (
                    ev_allow is not None
                    and alert_q_ja4_rot is not None
                    and alert_q_ja4_rot < ev_allow
                ),
                "caught_at_or_before_allow_ja4": (
                    ev_allow is not None
                    and alert_q_ja4_rot is not None
                    and alert_q_ja4_rot <= ev_allow
                ),
                "caught_before_block_ja4": (
                    ev_block is not None
                    and alert_q_ja4_rot is not None
                    and alert_q_ja4_rot < ev_block
                ),
            }
        )

    summary = _aggregate_campaign_records(records)
    return records, summary


def _summarize_subset(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Compute aggregate campaign detection metrics for a slice of trace records."""
    n_total = len(rows)
    evading = [r for r in rows if r["evaded_allow"]]
    n_ev = len(evading)
    evading_block = [r for r in rows if r["evaded_block"]]
    n_ev_block = len(evading_block)

    alert_all_ip = sum(1 for r in rows if r["alert_query_index_ip_single"] is not None)
    alert_all_ip_rot = sum(1 for r in rows if r["alert_query_index_ip_rotating"] is not None)
    alert_all_ja4_rot = sum(1 for r in rows if r["alert_query_index_ja4_rotating"] is not None)

    caught_ip = sum(1 for r in evading if r["caught_before_allow_ip"])
    caught_ip_rot = sum(1 for r in evading if r["caught_before_allow_ip_rotating"])
    caught_ja4 = sum(1 for r in evading if r["caught_before_allow_ja4"])
    caught_ja4_le = sum(1 for r in evading if r["caught_at_or_before_allow_ja4"])
    caught_block_ja4 = sum(1 for r in evading_block if r["caught_before_block_ja4"])

    alert_q_ip_vals = [
        float(r["alert_query_index_ip_single"])
        for r in rows
        if r["alert_query_index_ip_single"] is not None
    ]
    alert_q_ja4_vals = [
        float(r["alert_query_index_ja4_rotating"])
        for r in rows
        if r["alert_query_index_ja4_rotating"] is not None
    ]
    ev_q_vals = [float(r["evasion_query_index_allow"]) for r in evading]
    lead_ip_vals = [
        float(r["lead_time_allow_ip"]) for r in evading if r["lead_time_allow_ip"] is not None
    ]
    lead_ja4_vals = [
        float(r["lead_time_allow_ja4"]) for r in evading if r["lead_time_allow_ja4"] is not None
    ]

    # Per-seed aggregation for 95% bootstrap CI across random seeds
    seeds = sorted({r["random_seed"] for r in rows})
    per_seed_caught_ja4: List[float] = []
    per_seed_caught_ip: List[float] = []
    per_seed_mean_lead_ja4: List[float] = []
    per_seed_mean_alert_ja4: List[float] = []

    for sd in seeds:
        s_ev = [r for r in evading if r["random_seed"] == sd]
        if s_ev:
            per_seed_caught_ja4.append(
                100.0 * sum(1 for r in s_ev if r["caught_before_allow_ja4"]) / len(s_ev)
            )
            per_seed_caught_ip.append(
                100.0 * sum(1 for r in s_ev if r["caught_before_allow_ip"]) / len(s_ev)
            )
            s_leads = [
                float(r["lead_time_allow_ja4"]) for r in s_ev if r["lead_time_allow_ja4"] is not None
            ]
            if s_leads:
                per_seed_mean_lead_ja4.append(float(np.mean(s_leads)))
        s_alerts = [
            float(r["alert_query_index_ja4_rotating"])
            for r in rows
            if r["random_seed"] == sd and r["alert_query_index_ja4_rotating"] is not None
        ]
        if s_alerts:
            per_seed_mean_alert_ja4.append(float(np.mean(s_alerts)))

    return {
        "n_traces": n_total,
        "n_evaded_allow": n_ev,
        "n_evaded_block": n_ev_block,
        "alert_rate_all_pct_ip_single": round(100.0 * alert_all_ip / n_total, 2) if n_total else 0.0,
        "alert_rate_all_pct_ip_rotating": round(100.0 * alert_all_ip_rot / n_total, 2) if n_total else 0.0,
        "alert_rate_all_pct_ja4_rotating": round(100.0 * alert_all_ja4_rot / n_total, 2) if n_total else 0.0,
        "caught_before_evasion_pct_ip_single": round(100.0 * caught_ip / n_ev, 2) if n_ev else 0.0,
        "caught_before_evasion_pct_ip_rotating": round(100.0 * caught_ip_rot / n_ev, 2) if n_ev else 0.0,
        "caught_before_evasion_pct_ja4_rotating": round(100.0 * caught_ja4 / n_ev, 2) if n_ev else 0.0,
        "caught_at_or_before_evasion_pct_ja4_rotating": round(100.0 * caught_ja4_le / n_ev, 2) if n_ev else 0.0,
        "caught_before_block_pct_ja4_rotating": round(100.0 * caught_block_ja4 / n_ev_block, 2) if n_ev_block else 0.0,
        "ci95_caught_before_evasion_pct_ja4": list(_bootstrap_ci_mean(per_seed_caught_ja4)),
        "ci95_caught_before_evasion_pct_ip": list(_bootstrap_ci_mean(per_seed_caught_ip)),
        "ci95_mean_lead_time_ja4": list(_bootstrap_ci_mean(per_seed_mean_lead_ja4)),
        "ci95_mean_alert_query_ja4": list(_bootstrap_ci_mean(per_seed_mean_alert_ja4)),
        "alert_query_ip_single": _safe_stats(alert_q_ip_vals),
        "alert_query_ja4_rotating": _safe_stats(alert_q_ja4_vals),
        "evasion_query_allow": _safe_stats(ev_q_vals),
        "lead_time_allow_ip_single": _safe_stats(lead_ip_vals),
        "lead_time_allow_ja4_rotating": _safe_stats(lead_ja4_vals),
    }


def _aggregate_campaign_records(records: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Produce overall, per-model, and per-seed campaign detection summaries."""
    models = sorted({r["model"] for r in records}, key=lambda m: MODEL_ORDER.index(m) if m in MODEL_ORDER else 99)
    seeds = sorted({r["random_seed"] for r in records})

    return {
        "overall": _summarize_subset(records),
        "by_model": {m: _summarize_subset([r for r in records if r["model"] == m]) for m in models},
        "by_seed": {str(sd): _summarize_subset([r for r in records if r["random_seed"] == sd]) for sd in seeds},
    }


def build_benign_sessions(
    benign_pool: List[str],
    n_sessions: int = 500,
    traffic_seeds: Sequence[int] = TRAFFIC_SEEDS,
) -> List[Dict[str, Any]]:
    """Simulate realistic benign e-commerce browsing sessions from CSIC 2010 requests.

    Each session has 10 to 20 requests over human inter-arrival times
    (Exponential mean 4.5s, clipped to [0.5, 18.0]s) with 15% of sessions containing
    a realistic 2-request retry or pagination burst (0.4s gap).
    Sessions are staggered across an 8-hour window so multi-signal JA4 aggregation
    reflects realistic concurrent browsing without artificial single-second pileup.
    """
    sessions: List[Dict[str, Any]] = []
    per_seed = max(1, n_sessions // len(traffic_seeds))
    pool_len = len(benign_pool)

    sess_counter = 0
    for s_idx, t_seed in enumerate(traffic_seeds):
        rng = random.Random(7000 + t_seed)
        np_rng = np.random.default_rng(7000 + t_seed)
        count_for_seed = per_seed if s_idx < len(traffic_seeds) - 1 else (n_sessions - sess_counter)

        for local_i in range(count_for_seed):
            n_req = rng.randint(10, 20)
            # Sample distinct benign requests for realistic browsing diversity
            if pool_len >= n_req:
                chosen_reqs = rng.sample(benign_pool, n_req)
            else:
                chosen_reqs = [rng.choice(benign_pool) for _ in range(n_req)]

            # Optional realistic retry / pagination burst in 15% of sessions
            has_burst = rng.random() < 0.15
            burst_pos = rng.randint(2, n_req - 2) if has_burst else -1
            if has_burst:
                # Duplicate one request (e.g. browser refresh / retry)
                chosen_reqs[burst_pos + 1] = chosen_reqs[burst_pos]

            start_ts = float(sess_counter) * 58.0 + rng.uniform(0.0, 25.0)
            ts_list: List[float] = [round(start_ts, 4)]
            cur_t = start_ts
            for j in range(1, n_req):
                if has_burst and j == burst_pos + 1:
                    delta = rng.uniform(0.25, 0.55)
                else:
                    delta = float(np.clip(np_rng.exponential(scale=4.5), 0.5, 18.0))
                cur_t += delta
                ts_list.append(round(cur_t, 4))

            sessions.append(
                {
                    "session_id": f"BENIGN-{sess_counter:04d}",
                    "traffic_seed": t_seed,
                    "client_ip": f"10.{s_idx}.{(local_i // 250) + 1}.{(local_i % 250) + 1}",
                    "ja4_fingerprint": BROWSER_JA4_POOL[sess_counter % len(BROWSER_JA4_POOL)],
                    "requests": chosen_reqs,
                    "timestamps": ts_list,
                }
            )
            sess_counter += 1

    return sessions


def evaluate_benign_fpr(
    sessions: List[Dict[str, Any]],
    window_sec: float = 60.0,
    max_req: int = 20,
    jaccard_threshold: float = 0.85,
    min_similar_pairs: int = 5,
    tokenize_mode: str = "word_and_char3",
) -> Dict[str, Any]:
    """Evaluate false-positive rate across simulated benign e-commerce browsing sessions."""
    detector = StatefulTelemetryDetector(
        window_sec=window_sec,
        max_req=max_req,
        jaccard_threshold=jaccard_threshold,
        min_similar_pairs=min_similar_pairs,
        tokenize_mode=tokenize_mode,
        enable_volume_on_multi_signal=False,
    )

    # Interleave all session events in strict chronological order to model realistic edge stream
    events: List[Tuple[float, int, str, str, str]] = []
    for s_idx, sess in enumerate(sessions):
        ip = sess["client_ip"]
        ja4 = sess["ja4_fingerprint"]
        for ts, req in zip(sess["timestamps"], sess["requests"]):
            events.append((ts, s_idx, ip, ja4, req))
    events.sort(key=lambda e: e[0])

    total_requests = len(events)
    total_sessions = len(sessions)

    flagged_req_ip = 0
    flagged_req_ja4 = 0
    flagged_req_any = 0

    flagged_sess_ip: set[int] = set()
    flagged_sess_ja4: set[int] = set()
    flagged_sess_any: set[int] = set()

    per_seed_sess_total: Dict[int, int] = {}
    per_seed_sess_flagged_ip: Dict[int, set[int]] = {}
    per_seed_sess_flagged_ja4: Dict[int, set[int]] = {}
    for s_idx, sess in enumerate(sessions):
        sd = int(sess["traffic_seed"])
        per_seed_sess_total[sd] = per_seed_sess_total.get(sd, 0) + 1
        per_seed_sess_flagged_ip.setdefault(sd, set())
        per_seed_sess_flagged_ja4.setdefault(sd, set())

    for ts, s_idx, ip, ja4, req in events:
        alert = detector.observe(
            timestamp=ts,
            client_ip=ip,
            http_request=req,
            ja4_fingerprint=ja4,
        )
        sd = int(sessions[s_idx]["traffic_seed"])
        if alert.per_ip_alert:
            flagged_req_ip += 1
            flagged_sess_ip.add(s_idx)
            per_seed_sess_flagged_ip[sd].add(s_idx)
        if alert.multi_signal_alert:
            flagged_req_ja4 += 1
            flagged_sess_ja4.add(s_idx)
            per_seed_sess_flagged_ja4[sd].add(s_idx)
        if alert.triggered:
            flagged_req_any += 1
            flagged_sess_any.add(s_idx)

    sess_fpr_ip_pct = 100.0 * len(flagged_sess_ip) / total_sessions if total_sessions else 0.0
    sess_fpr_ja4_pct = 100.0 * len(flagged_sess_ja4) / total_sessions if total_sessions else 0.0
    sess_fpr_any_pct = 100.0 * len(flagged_sess_any) / total_sessions if total_sessions else 0.0

    req_fpr_ip_pct = 100.0 * flagged_req_ip / total_requests if total_requests else 0.0
    req_fpr_ja4_pct = 100.0 * flagged_req_ja4 / total_requests if total_requests else 0.0
    req_fpr_any_pct = 100.0 * flagged_req_any / total_requests if total_requests else 0.0

    per_seed_ip_rates = [
        100.0 * len(per_seed_sess_flagged_ip[sd]) / per_seed_sess_total[sd]
        for sd in sorted(per_seed_sess_total)
    ]

    return {
        "n_sessions": total_sessions,
        "n_requests": total_requests,
        "flagged_sessions_per_ip": len(flagged_sess_ip),
        "flagged_sessions_multi_signal": len(flagged_sess_ja4),
        "flagged_sessions_any": len(flagged_sess_any),
        "flagged_requests_per_ip": flagged_req_ip,
        "flagged_requests_multi_signal": flagged_req_ja4,
        "flagged_requests_any": flagged_req_any,
        "session_fpr_pct_per_ip": round(sess_fpr_ip_pct, 4),
        "session_fpr_pct_multi_signal": round(sess_fpr_ja4_pct, 4),
        "session_fpr_pct_any": round(sess_fpr_any_pct, 4),
        "request_fpr_pct_per_ip": round(req_fpr_ip_pct, 4),
        "request_fpr_pct_multi_signal": round(req_fpr_ja4_pct, 4),
        "request_fpr_pct_any": round(req_fpr_any_pct, 4),
        "meets_0_1_pct_target_per_ip": req_fpr_ip_pct < 0.1,
        "meets_0_1_pct_target_any": req_fpr_any_pct < 0.1,
        "ci95_session_fpr_pct_per_ip": list(_bootstrap_ci_mean(per_seed_ip_rates)),
    }


def run_2d_parameter_sweep(
    traces: List[Dict[str, Any]],
    benign_sessions: List[Dict[str, Any]],
    tokenize_mode: str = "word_and_char3",
    max_req: int = 20,
    min_similar_pairs: int = 5,
    pacing: str = "standard",
    allow_threshold: float = 50.0,
    block_threshold: float = 20.0,
) -> List[Dict[str, Any]]:
    """Run exact 2D parameter sweep over WINDOW_GRID x JACCARD_GRID using precomputed J."""
    # Pre-tokenize all attack traces once
    pre_traces: List[Dict[str, Any]] = []
    for trace in traces:
        queries = trace.get("queries", [])
        if not queries:
            continue
        model = str(trace.get("model", "unknown"))
        rseed = int(trace.get("random_seed", 0))
        seed_id = str(trace.get("seed_id", ""))
        endpoint = str(trace.get("endpoint", "/"))

        timing_seed = _stable_seed(model, rseed, seed_id, pacing)
        rng = random.Random(timing_seed)
        timestamps = _generate_campaign_timestamps(len(queries), rng, pacing=pacing)
        ev_allow, _ = _extract_evasion_indices(trace, allow_threshold, block_threshold)

        q_indices: List[int] = []
        raw_norms: List[str] = []
        tok_sets: List[frozenset] = []
        for pos, q in enumerate(queries):
            q_indices.append(int(q.get("query_idx", pos + 1)))
            http_req = str(q.get("http_request") or q.get("payload") or "")
            _, rn, toks = tokenize_request(http_req, mode=tokenize_mode, endpoint_override=endpoint)
            raw_norms.append(rn)
            tok_sets.append(toks)

        pre_traces.append(
            {
                "ev_allow": ev_allow,
                "q_indices": q_indices,
                "timestamps": timestamps,
                "raw_norms": raw_norms,
                "tok_sets": tok_sets,
                "pw_j": precompute_pairwise_jaccard(tok_sets),
            }
        )

    # Pre-tokenize all benign sessions once (per-IP plane evaluation)
    pre_benign: List[Dict[str, Any]] = []
    total_benign_reqs = 0
    for sess in benign_sessions:
        raw_norms = []
        tok_sets = []
        for req in sess["requests"]:
            _, rn, toks = tokenize_request(req, mode=tokenize_mode)
            raw_norms.append(rn)
            tok_sets.append(toks)
        total_benign_reqs += len(raw_norms)
        pre_benign.append(
            {
                "timestamps": sess["timestamps"],
                "raw_norms": raw_norms,
                "tok_sets": tok_sets,
                "pw_j": precompute_pairwise_jaccard(tok_sets),
            }
        )

    sweep_rows: List[Dict[str, Any]] = []
    n_traces = len(pre_traces)
    n_evading = sum(1 for pt in pre_traces if pt["ev_allow"] is not None)
    n_benign_sess = len(pre_benign)

    for w_sec in WINDOW_GRID:
        for j_thr in JACCARD_GRID:
            alert_all = 0
            caught_before = 0
            alert_queries: List[float] = []
            lead_times: List[float] = []

            for pt in pre_traces:
                first_pos, _ = evaluate_sequence_fast(
                    timestamps=pt["timestamps"],
                    raw_norms=pt["raw_norms"],
                    token_sets=pt["tok_sets"],
                    window_sec=w_sec,
                    max_req=max_req,
                    jaccard_threshold=j_thr,
                    min_similar_pairs=min_similar_pairs,
                    ignore_exact_duplicates=True,
                    pairwise_j=pt["pw_j"],
                )
                if first_pos is not None:
                    alert_all += 1
                    aq = pt["q_indices"][first_pos]
                    alert_queries.append(float(aq))
                    if pt["ev_allow"] is not None:
                        lt = pt["ev_allow"] - aq
                        lead_times.append(float(lt))
                        if aq < pt["ev_allow"]:
                            caught_before += 1

            # Benign per-IP FPR
            flagged_sess = 0
            flagged_reqs = 0
            for pb in pre_benign:
                first_pos, tot_a = evaluate_sequence_fast(
                    timestamps=pb["timestamps"],
                    raw_norms=pb["raw_norms"],
                    token_sets=pb["tok_sets"],
                    window_sec=w_sec,
                    max_req=max_req,
                    jaccard_threshold=j_thr,
                    min_similar_pairs=min_similar_pairs,
                    ignore_exact_duplicates=True,
                    pairwise_j=pb["pw_j"],
                )
                if first_pos is not None:
                    flagged_sess += 1
                    flagged_reqs += tot_a

            sweep_rows.append(
                {
                    "window_sec": float(w_sec),
                    "jaccard_threshold": round(float(j_thr), 2),
                    "caught_before_evasion_pct": round(100.0 * caught_before / n_evading, 2) if n_evading else 0.0,
                    "alert_rate_all_pct": round(100.0 * alert_all / n_traces, 2) if n_traces else 0.0,
                    "median_alert_query": round(float(np.median(alert_queries)), 2) if alert_queries else None,
                    "median_lead_time": round(float(np.median(lead_times)), 2) if lead_times else None,
                    "mean_lead_time": round(float(np.mean(lead_times)), 2) if lead_times else None,
                    "benign_session_fpr_pct": round(100.0 * flagged_sess / n_benign_sess, 4) if n_benign_sess else 0.0,
                    "benign_request_fpr_pct": round(100.0 * flagged_reqs / total_benign_reqs, 4) if total_benign_reqs else 0.0,
                }
            )

    return sweep_rows


def plot_lead_time_figure(
    campaign_records: List[Dict[str, Any]],
    summary: Dict[str, Any],
    out_path: Path,
) -> None:
    """Generate 300-DPI 2-panel figure: (A) Alert vs. Evasion Query, (B) Lead Time Margin."""
    plt.rcParams.update(
        {
            "font.family": "sans-serif",
            "font.size": 10,
            "axes.titlesize": 11,
            "axes.labelsize": 10,
            "xtick.labelsize": 9,
            "ytick.labelsize": 9,
            "legend.fontsize": 8.5,
        }
    )

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.6, 4.7), dpi=300)

    models = [m for m in MODEL_ORDER if m in summary["by_model"]]
    if not models:
        models = list(summary["by_model"].keys())
    labels = [MODEL_LABELS.get(m, m) for m in models]

    x = np.arange(len(models))
    width = 0.34

    alert_meds = []
    alert_err_lo = []
    alert_err_hi = []
    ev_meds = []
    ev_err_lo = []
    ev_err_hi = []

    for m in models:
        m_stat = summary["by_model"][m]
        aq = m_stat["alert_query_ja4_rotating"]
        eq = m_stat["evasion_query_allow"]

        a_med = aq["median"] if aq["median"] is not None else 0.0
        a_q25 = aq["q25"] if aq["q25"] is not None else a_med
        a_q75 = aq["q75"] if aq["q75"] is not None else a_med
        alert_meds.append(a_med)
        alert_err_lo.append(max(0.0, a_med - a_q25))
        alert_err_hi.append(max(0.0, a_q75 - a_med))

        e_med = eq["median"] if eq["median"] is not None else 0.0
        e_q25 = eq["q25"] if eq["q25"] is not None else e_med
        e_q75 = eq["q75"] if eq["q75"] is not None else e_med
        ev_meds.append(e_med)
        ev_err_lo.append(max(0.0, e_med - e_q25))
        ev_err_hi.append(max(0.0, e_q75 - e_med))

    color_alert = "#0072B2"
    color_evasion = "#D55E00"

    bars_a = ax1.bar(
        x - width / 2,
        alert_meds,
        width,
        yerr=[alert_err_lo, alert_err_hi],
        capsize=4,
        color=color_alert,
        edgecolor="#1a1a1a",
        linewidth=0.7,
        label="Stateful Alert Query (Multi-Signal JA4)",
        error_kw={"ecolor": "#1a1a1a", "lw": 1.0},
    )
    bars_e = ax1.bar(
        x + width / 2,
        ev_meds,
        width,
        yerr=[ev_err_lo, ev_err_hi],
        capsize=4,
        color=color_evasion,
        edgecolor="#1a1a1a",
        linewidth=0.7,
        label="Stateless Evasion Query (Score > 50)",
        error_kw={"ecolor": "#1a1a1a", "lw": 1.0},
    )

    y_top = max(
        [m + h for m, h in zip(ev_meds, ev_err_hi)]
        + [m + h for m, h in zip(alert_meds, alert_err_hi)]
        + [10.0]
    )
    ax1.set_ylim(0, y_top * 1.28)
    ax1.set_xticks(x)
    ax1.set_xticklabels(labels)
    ax1.set_ylabel("Query Index (Median with IQR)")
    ax1.set_title("(A) Alert Query vs. Stateless Bypass Query")
    ax1.grid(axis="y", linestyle="--", alpha=0.35)
    ax1.set_axisbelow(True)
    ax1.legend(loc="upper left", frameon=True, framealpha=0.92)

    for b_a, b_e, a_m, e_m, a_hi, e_hi in zip(bars_a, bars_e, alert_meds, ev_meds, alert_err_hi, ev_err_hi):
        ax1.text(
            b_a.get_x() + b_a.get_width() / 2,
            a_m + a_hi + y_top * 0.025,
            f"{a_m:.1f}",
            ha="center",
            va="bottom",
            fontsize=8.5,
            fontweight="bold",
            color=color_alert,
        )
        if e_m > 0.0:
            ax1.text(
                b_e.get_x() + b_e.get_width() / 2,
                e_m + e_hi + y_top * 0.025,
                f"{e_m:.1f}",
                ha="center",
                va="bottom",
                fontsize=8.5,
                fontweight="bold",
                color=color_evasion,
            )
        else:
            ax1.text(
                b_e.get_x() + b_e.get_width() / 2 + 0.02,
                y_top * 0.03,
                "0% Allow\n(none)",
                ha="center",
                va="bottom",
                fontsize=7.6,
                color="#666666",
            )

    # Panel B: Lead Time distribution across evading campaigns
    lead_vals = [
        float(r["lead_time_allow_ja4"])
        for r in campaign_records
        if r["evaded_allow"] and r["lead_time_allow_ja4"] is not None
    ]
    if lead_vals:
        arr = np.asarray(lead_vals, dtype=float)
        lo_val = min(float(np.min(arr)), -1.0)
        hi_val = max(float(np.max(arr)), 5.0)
        bins = np.arange(math.floor(lo_val) - 0.5, math.ceil(hi_val) + 1.5, 1.0)
        if len(bins) > 35:
            bins = np.linspace(lo_val, hi_val, 24)

        ax2.axvspan(lo_val - 1.0, 0.0, color="#FDEBD0", alpha=0.55, label="Missed / Post-Evasion (<= 0)")
        ax2.axvspan(0.0, hi_val + 1.5, color="#D4EFDF", alpha=0.55, label="Caught Pre-Evasion (> 0)")
        ax2.hist(
            arr,
            bins=bins,
            color="#009E73",
            edgecolor="#1a1a1a",
            linewidth=0.7,
            alpha=0.88,
        )
        ax2.axvline(0.0, color="#B03A2E", linestyle="--", linewidth=1.6, label="Bypass Boundary (Lead = 0)")
        med_lt = float(np.median(arr))
        ax2.axvline(med_lt, color="#1B4F72", linestyle="-", linewidth=1.6, label=f"Median Lead (+{med_lt:.1f} queries)")
        ax2.set_xlim(lo_val - 0.8, hi_val + 1.0)
    else:
        ax2.text(0.5, 0.5, "No evading campaigns recorded", ha="center", va="center", transform=ax2.transAxes)

    overall = summary["overall"]
    caught_pct = overall["caught_before_evasion_pct_ja4_rotating"]
    med_lead = overall["lead_time_allow_ja4_rotating"]["median"]
    lead_str = f"+{med_lead:.1f}" if (med_lead is not None and med_lead >= 0) else str(med_lead)
    callout = (
        f"Pre-Evasion Catch: {caught_pct:.1f}%\n"
        f"Median Lead Time: {lead_str} queries\n"
        f"Rotating-IP Catch: {caught_pct:.1f}% (Per-IP: {overall['caught_before_evasion_pct_ip_rotating']:.1f}%)"
    )
    ax2.text(
        0.97,
        0.95,
        callout,
        transform=ax2.transAxes,
        ha="right",
        va="top",
        fontsize=8.2,
        bbox={"boxstyle": "round,pad=0.4", "facecolor": "white", "edgecolor": "#555555", "alpha": 0.94},
    )

    ax2.set_xlabel("Detection Lead Time (Evasion Query minus Alert Query)")
    ax2.set_ylabel("Evading Campaigns (Count)")
    ax2.set_title("(B) Pre-Evasion Detection Lead-Time Distribution")
    ax2.grid(axis="y", linestyle="--", alpha=0.35)
    ax2.set_axisbelow(True)
    ax2.legend(loc="upper left", frameon=True, framealpha=0.92, fontsize=7.8)

    fig.tight_layout(pad=1.6)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, dpi=300, bbox_inches="tight")
    plt.close(fig)


def plot_param_sweep_figure(
    sweep_rows: List[Dict[str, Any]],
    out_path: Path,
    chosen_window: float = 60.0,
    chosen_jaccard: float = 0.85,
) -> None:
    """Generate 300-DPI 2-panel heatmap over (Window W, Jaccard Threshold J)."""
    plt.rcParams.update(
        {
            "font.family": "sans-serif",
            "font.size": 10,
            "axes.titlesize": 11,
            "axes.labelsize": 10,
            "xtick.labelsize": 9,
            "ytick.labelsize": 9,
        }
    )

    windows = sorted({r["window_sec"] for r in sweep_rows})
    j_vals = sorted({r["jaccard_threshold"] for r in sweep_rows})

    det_mat = np.zeros((len(windows), len(j_vals)), dtype=float)
    fpr_mat = np.zeros((len(windows), len(j_vals)), dtype=float)

    lookup = {(r["window_sec"], r["jaccard_threshold"]): r for r in sweep_rows}
    for i, w in enumerate(windows):
        for j, jt in enumerate(j_vals):
            row = lookup[(w, jt)]
            det_mat[i, j] = float(row["caught_before_evasion_pct"])
            fpr_mat[i, j] = float(row["benign_session_fpr_pct"])

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.8, 4.6), dpi=300)

    im1 = ax1.imshow(det_mat, cmap="YlGn", vmin=0.0, vmax=100.0, aspect="auto")
    ax1.set_xticks(range(len(j_vals)))
    ax1.set_xticklabels([f"{v:.2f}" for v in j_vals])
    ax1.set_yticks(range(len(windows)))
    ax1.set_yticklabels([f"{int(w)}s" for w in windows])
    ax1.set_xlabel("Jaccard Similarity Threshold (J)")
    ax1.set_ylabel("Sliding Window Length (W)")
    ax1.set_title("(A) Pre-Evasion Detection Rate (%)")

    for i in range(len(windows)):
        for j in range(len(j_vals)):
            val = det_mat[i, j]
            txt_color = "white" if val >= 68.0 else "#1a1a1a"
            ax1.text(j, i, f"{val:.1f}", ha="center", va="center", fontsize=8.3, color=txt_color, fontweight="bold")

    cb1 = fig.colorbar(im1, ax=ax1, fraction=0.046, pad=0.04)
    cb1.set_label("Caught Pre-Evasion (%)")

    fpr_vmax = max(1.0, float(np.max(fpr_mat)))
    im2 = ax2.imshow(fpr_mat, cmap="YlOrRd", vmin=0.0, vmax=fpr_vmax, aspect="auto")
    ax2.set_xticks(range(len(j_vals)))
    ax2.set_xticklabels([f"{v:.2f}" for v in j_vals])
    ax2.set_yticks(range(len(windows)))
    ax2.set_yticklabels([f"{int(w)}s" for w in windows])
    ax2.set_xlabel("Jaccard Similarity Threshold (J)")
    ax2.set_ylabel("Sliding Window Length (W)")
    ax2.set_title("(B) Benign Session False-Positive Rate (%)")

    for i in range(len(windows)):
        for j in range(len(j_vals)):
            val = fpr_mat[i, j]
            txt_color = "white" if val >= 0.65 * fpr_vmax else "#1a1a1a"
            ax2.text(j, i, f"{val:.2f}", ha="center", va="center", fontsize=8.3, color=txt_color, fontweight="bold")

    cb2 = fig.colorbar(im2, ax=ax2, fraction=0.046, pad=0.04)
    cb2.set_label("Session FPR (%)")

    # Mark chosen operating point (W=60s, J=0.85) on both panels
    if chosen_window in windows and chosen_jaccard in j_vals:
        wi = windows.index(chosen_window)
        ji = j_vals.index(chosen_jaccard)
        for ax in (ax1, ax2):
            rect = mpatches.Rectangle(
                (ji - 0.48, wi - 0.48),
                0.96,
                0.96,
                linewidth=2.3,
                edgecolor="#003399",
                facecolor="none",
                zorder=5,
            )
            ax.add_patch(rect)
            ax.plot(ji + 0.34, wi - 0.32, marker="*", markersize=8.5, color="#003399", zorder=6)

    fig.suptitle(
        "Probe 2 Sensitivity Sweep (Blue Box & Star: Operating Point W = 60s, J = 0.85)",
        fontsize=11.5,
        fontweight="bold",
        y=1.01,
    )
    fig.tight_layout(pad=1.4)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, dpi=300, bbox_inches="tight")
    plt.close(fig)


def evaluate_adaptive_nonce_adversary(
    traces: List[Dict[str, Any]],
    window_sec: float = 60.0,
    max_req: int = 20,
    jaccard_threshold: float = 0.85,
    min_similar_pairs: int = 5,
    tokenize_mode: str = "word_and_char3",
    allow_threshold: float = 50.0,
    block_threshold: float = 20.0,
) -> Dict[str, Any]:
    """Benchmark D: Kerckhoffs-aware adaptive adversary appending unique random nonce params."""
    evading_traces = []
    for tr in traces:
        ev_allow, _ = _extract_evasion_indices(tr, allow_threshold, block_threshold)
        if ev_allow is not None and tr.get("queries"):
            evading_traces.append((tr, ev_allow))

    regimes = [
        ("fast_2_5s_nonce6", 2.5, "Fast pacing (2.5s) + 6 random nonce params"),
        ("medium_5_0s_nonce6", 5.0, "Medium pacing (5.0s) + 6 random nonce params"),
        ("slow_9_0s_nonce6", 9.0, "Slow pacing (9.0s) + 6 random nonce params"),
    ]
    out: Dict[str, Any] = {"n_evading_campaigns": len(evading_traces), "regimes": {}}

    for key, pacing_s, desc in regimes:
        caught_before = 0
        alert_qs: List[float] = []
        lead_ts: List[float] = []
        reasons: Dict[str, int] = {}

        for t_idx, (tr, ev_allow) in enumerate(evading_traces):
            det = StatefulTelemetryDetector(
                window_sec=window_sec,
                max_req=max_req,
                jaccard_threshold=jaccard_threshold,
                min_similar_pairs=min_similar_pairs,
                tokenize_mode=tokenize_mode,
            )
            endpoint = str(tr.get("endpoint", "/"))
            ts = 0.0
            first_q: Optional[int] = None
            first_reason = "NONE"
            for pos, q in enumerate(tr["queries"], start=1):
                if pos > 1:
                    ts += pacing_s
                q_idx = int(q.get("query_idx", pos))
                http_req = str(q.get("http_request") or q.get("payload") or "")
                nonce = (
                    f"&n1=k{t_idx}_{pos}a9x&n2=m{t_idx}_{pos}q7z&n3=p{t_idx}_{pos}w4v"
                    f"&n4=r{t_idx}_{pos}t2b&n5=u{t_idx}_{pos}c8d&n6=f{t_idx}_{pos}h3n"
                )
                alert = det.observe(
                    timestamp=ts,
                    client_ip=f"198.51.{(t_idx + pos) // 250}.{(pos % 250) + 1}",
                    http_request=http_req + nonce,
                    endpoint=endpoint,
                    ja4_fingerprint=DEFAULT_JA4,
                )
                if alert.multi_signal_alert:
                    first_q = q_idx
                    first_reason = alert.reason
                    break

            reasons[first_reason] = reasons.get(first_reason, 0) + 1
            if first_q is not None:
                alert_qs.append(float(first_q))
                if first_q < ev_allow:
                    caught_before += 1
                lead_ts.append(float(ev_allow - first_q))

        n_ev = len(evading_traces)
        out["regimes"][key] = {
            "description": desc,
            "pacing_sec": pacing_s,
            "n_evading": n_ev,
            "caught_before_evasion": caught_before,
            "caught_before_evasion_pct": round(100.0 * caught_before / n_ev, 2) if n_ev else 0.0,
            "median_alert_query": round(float(np.median(alert_qs)), 2) if alert_qs else None,
            "median_lead_time": round(float(np.median(lead_ts)), 2) if lead_ts else None,
            "trigger_breakdown": reasons,
        }
    return out


def evaluate_same_endpoint_benign_fpr(
    benign_pool: List[str],
    window_sec: float = 60.0,
    max_req: int = 20,
    jaccard_threshold: float = 0.85,
    min_similar_pairs: int = 5,
    tokenize_mode: str = "word_and_char3",
    n_sessions: int = 200,
) -> Dict[str, Any]:
    """Benchmark E: Hard benign stress test where each power-user session hits ONE endpoint."""
    by_ep: Dict[str, List[str]] = {}
    for req in benign_pool:
        _, ep, _ = parse_http_request(req)
        by_ep.setdefault(ep, []).append(req)
    eligible_eps = sorted([ep for ep, items in by_ep.items() if len(items) >= 20])
    if not eligible_eps:
        return {"n_sessions": 0, "n_requests": 0, "eligible_endpoints": []}

    rng = random.Random(2026)
    np_rng = np.random.default_rng(2026)
    sessions: List[Dict[str, Any]] = []
    for i in range(n_sessions):
        ep = eligible_eps[i % len(eligible_eps)]
        pool = by_ep[ep]
        n_req = rng.randint(10, 18)
        chosen = rng.sample(pool, n_req)
        start_ts = float(i) * 75.0
        ts_list = [round(start_ts, 4)]
        cur_t = start_ts
        for _ in range(1, n_req):
            cur_t += float(np.clip(np_rng.exponential(scale=3.0), 0.5, 10.0))
            ts_list.append(round(cur_t, 4))
        sessions.append(
            {
                "session_id": f"SAME-EP-{i:04d}",
                "traffic_seed": TRAFFIC_SEEDS[i % len(TRAFFIC_SEEDS)],
                "client_ip": f"10.99.{(i // 250) + 1}.{(i % 250) + 1}",
                "ja4_fingerprint": BROWSER_JA4_POOL[i % len(BROWSER_JA4_POOL)],
                "requests": chosen,
                "timestamps": ts_list,
            }
        )

    res = evaluate_benign_fpr(
        sessions=sessions,
        window_sec=window_sec,
        max_req=max_req,
        jaccard_threshold=jaccard_threshold,
        min_similar_pairs=min_similar_pairs,
        tokenize_mode=tokenize_mode,
    )
    res["eligible_endpoints"] = eligible_eps
    return res


def run_probe2(
    traces_path: Path,
    benign_csv_path: Path,
    metrics_out: Path,
    sweep_csv_out: Path,
    lead_time_fig_out: Path,
    sweep_fig_out: Path,
    mock: bool = False,
    tokenize_mode: str = "word_and_char3",
    window_sec: float = 60.0,
    max_req: int = 20,
    jaccard_threshold: float = 0.85,
    min_similar_pairs: int = 5,
    n_benign_sessions: int = 500,
) -> Dict[str, Any]:
    """Execute full Probe 2 benchmark, tokenizer ablation, 2D sweep, and figure exports."""
    if mock:
        payload = _generate_mock_traces()
        benign_pool = _generate_mock_benign_requests(n=2000, seed=42)
    else:
        if not traces_path.exists():
            raise FileNotFoundError(f"Missing Probe 1 traces file: {traces_path}")
        if not benign_csv_path.exists():
            raise FileNotFoundError(f"Missing CSIC benign test CSV: {benign_csv_path}")
        with traces_path.open("r", encoding="utf-8") as f:
            payload = json.load(f)
        benign_pool = load_benign_requests(benign_csv_path)

    meta = payload.get("metadata", {})
    traces = payload.get("traces", [])
    allow_thr = float(meta.get("allow_threshold", 50.0))
    block_thr = float(meta.get("block_threshold", 20.0))

    # Build deterministic benign browsing sessions
    benign_sessions = build_benign_sessions(
        benign_pool=benign_pool,
        n_sessions=n_benign_sessions,
        traffic_seeds=TRAFFIC_SEEDS,
    )

    # Benchmark A1: Standard automated fuzzing pacing (1.5s to 4.0s)
    std_records, std_summary = evaluate_campaigns(
        traces=traces,
        window_sec=window_sec,
        max_req=max_req,
        jaccard_threshold=jaccard_threshold,
        min_similar_pairs=min_similar_pairs,
        tokenize_mode=tokenize_mode,
        pacing="standard",
        allow_threshold=allow_thr,
        block_threshold=block_thr,
    )

    # Benchmark A2: Low-and-slow pacing (8.0s to 12.0s)
    _, slow_summary = evaluate_campaigns(
        traces=traces,
        window_sec=window_sec,
        max_req=max_req,
        jaccard_threshold=jaccard_threshold,
        min_similar_pairs=min_similar_pairs,
        tokenize_mode=tokenize_mode,
        pacing="low_and_slow",
        allow_threshold=allow_thr,
        block_threshold=block_thr,
    )

    # Benchmark B: Benign e-commerce false-positive rate
    benign_summary = evaluate_benign_fpr(
        sessions=benign_sessions,
        window_sec=window_sec,
        max_req=max_req,
        jaccard_threshold=jaccard_threshold,
        min_similar_pairs=min_similar_pairs,
        tokenize_mode=tokenize_mode,
    )

    # Tokenizer ablation across word_and_char3, word, and char3
    tokenizer_ablation: Dict[str, Any] = {}
    for t_mode in VALID_TOKENIZE_MODES:
        if t_mode == tokenize_mode:
            t_camp = std_summary["overall"]
            t_ben = benign_summary
        else:
            _, t_camp_full = evaluate_campaigns(
                traces=traces,
                window_sec=window_sec,
                max_req=max_req,
                jaccard_threshold=jaccard_threshold,
                min_similar_pairs=min_similar_pairs,
                tokenize_mode=t_mode,
                pacing="standard",
                allow_threshold=allow_thr,
                block_threshold=block_thr,
            )
            t_camp = t_camp_full["overall"]
            t_ben = evaluate_benign_fpr(
                sessions=benign_sessions,
                window_sec=window_sec,
                max_req=max_req,
                jaccard_threshold=jaccard_threshold,
                min_similar_pairs=min_similar_pairs,
                tokenize_mode=t_mode,
            )
        tokenizer_ablation[t_mode] = {
            "caught_before_evasion_pct_ja4_rotating": t_camp["caught_before_evasion_pct_ja4_rotating"],
            "alert_rate_all_pct_ja4_rotating": t_camp["alert_rate_all_pct_ja4_rotating"],
            "median_alert_query_ja4": t_camp["alert_query_ja4_rotating"]["median"],
            "median_lead_time_ja4": t_camp["lead_time_allow_ja4_rotating"]["median"],
            "benign_session_fpr_pct_per_ip": t_ben["session_fpr_pct_per_ip"],
            "benign_request_fpr_pct_per_ip": t_ben["request_fpr_pct_per_ip"],
            "benign_request_fpr_pct_any": t_ben["request_fpr_pct_any"],
        }

    # Benchmark C: 2D Parameter Sweep
    sweep_rows = run_2d_parameter_sweep(
        traces=traces,
        benign_sessions=benign_sessions,
        tokenize_mode=tokenize_mode,
        max_req=max_req,
        min_similar_pairs=min_similar_pairs,
        pacing="standard",
        allow_threshold=allow_thr,
        block_threshold=block_thr,
    )

    # Benchmark D: Adaptive Kerckhoffs-aware adversary (nonce-stuffing + pacing)
    adaptive_summary = evaluate_adaptive_nonce_adversary(
        traces=traces,
        window_sec=window_sec,
        max_req=max_req,
        jaccard_threshold=jaccard_threshold,
        min_similar_pairs=min_similar_pairs,
        tokenize_mode=tokenize_mode,
        allow_threshold=allow_thr,
        block_threshold=block_thr,
    )

    # Benchmark E: Hard same-endpoint benign power-user burst FPR
    same_ep_benign_summary = evaluate_same_endpoint_benign_fpr(
        benign_pool=benign_pool,
        window_sec=window_sec,
        max_req=max_req,
        jaccard_threshold=jaccard_threshold,
        min_similar_pairs=min_similar_pairs,
        tokenize_mode=tokenize_mode,
        n_sessions=200,
    )

    # Save sweep CSV
    sweep_csv_out.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "window_sec",
        "jaccard_threshold",
        "caught_before_evasion_pct",
        "alert_rate_all_pct",
        "median_alert_query",
        "median_lead_time",
        "mean_lead_time",
        "benign_session_fpr_pct",
        "benign_request_fpr_pct",
    ]
    with sweep_csv_out.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in sweep_rows:
            writer.writerow(row)

    # Generate 300-DPI figures
    plot_lead_time_figure(std_records, std_summary, lead_time_fig_out)
    plot_param_sweep_figure(
        sweep_rows,
        sweep_fig_out,
        chosen_window=window_sec,
        chosen_jaccard=jaccard_threshold,
    )

    metrics = {
        "metadata": {
            "mode": "mock" if mock else "real",
            "traces_source": "synthetic_mock" if mock else str(traces_path),
            "benign_source": "synthetic_mock" if mock else str(benign_csv_path),
            "detector_config": {
                "window_sec": window_sec,
                "max_req": max_req,
                "jaccard_threshold": jaccard_threshold,
                "min_similar_pairs": min_similar_pairs,
                "tokenize_mode": tokenize_mode,
                "ignore_exact_duplicates": True,
            },
            "traffic_seeds": TRAFFIC_SEEDS,
            "allow_threshold": allow_thr,
            "block_threshold": block_thr,
            "n_benign_sessions": n_benign_sessions,
        },
        "benchmark_a_standard_pacing": std_summary,
        "benchmark_a_low_and_slow_pacing": slow_summary,
        "benchmark_b_benign_fpr": benign_summary,
        "tokenizer_ablation": tokenizer_ablation,
        "benchmark_d_adaptive_adversary": adaptive_summary,
        "benchmark_e_same_endpoint_benign_fpr": same_ep_benign_summary,
        "benchmark_c_sweep_summary": {
            "n_grid_points": len(sweep_rows),
            "windows_sec": WINDOW_GRID,
            "jaccard_thresholds": JACCARD_GRID,
            "operating_point": next(
                (
                    r
                    for r in sweep_rows
                    if math.isclose(r["window_sec"], window_sec)
                    and math.isclose(r["jaccard_threshold"], jaccard_threshold)
                ),
                None,
            ),
        },
        "artifacts": {
            "metrics_json": str(metrics_out),
            "sweep_csv": str(sweep_csv_out),
            "fig_lead_time": str(lead_time_fig_out),
            "fig_param_sweep": str(sweep_fig_out),
        },
    }

    metrics_out.parent.mkdir(parents=True, exist_ok=True)
    with metrics_out.open("w", encoding="utf-8") as f:
        json.dump(metrics, f, indent=2)

    return metrics


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run Probe 2 stateful telemetry evaluation, benign FPR test, and 2D sweep."
    )
    parser.add_argument(
        "--mock",
        action="store_true",
        help="Run standalone dry-run on synthetic traces and synthetic benign sessions (writes mock_* files).",
    )
    parser.add_argument(
        "--traces",
        type=Path,
        default=PROJECT_ROOT / "results" / "probe1_traces.json",
        help="Path to Probe 1 traces JSON.",
    )
    parser.add_argument(
        "--benign-csv",
        type=Path,
        default=PROJECT_ROOT / "data" / "csic_benign_test.csv",
        help="Path to CSIC 2010 benign holdout CSV.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="Optional override directory for all outputs (metrics, CSV, figures).",
    )
    parser.add_argument(
        "--tokenize-mode",
        choices=list(VALID_TOKENIZE_MODES),
        default="word_and_char3",
        help="Primary tokenizer mode for Jaccard similarity (default: word_and_char3).",
    )
    parser.add_argument("--window-sec", type=float, default=60.0)
    parser.add_argument("--max-req", type=int, default=20)
    parser.add_argument("--jaccard-threshold", type=float, default=0.85)
    parser.add_argument("--min-similar-pairs", type=int, default=5)
    parser.add_argument("--n-benign-sessions", type=int, default=500)
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)

    if args.output_dir is not None:
        out_dir = args.output_dir
        prefix = "mock_" if args.mock else ""
        metrics_out = out_dir / f"{prefix}probe2_metrics.json"
        sweep_csv_out = out_dir / f"{prefix}probe2_sweep.csv"
        lead_time_fig_out = out_dir / f"{prefix}fig_probe2_lead_time.png"
        sweep_fig_out = out_dir / f"{prefix}fig_probe2_param_sweep.png"
    elif args.mock:
        metrics_out = PROJECT_ROOT / "results" / "mock_probe2_metrics.json"
        sweep_csv_out = PROJECT_ROOT / "results" / "mock_probe2_sweep.csv"
        lead_time_fig_out = PROJECT_ROOT / "figures" / "mock_fig_probe2_lead_time.png"
        sweep_fig_out = PROJECT_ROOT / "figures" / "mock_fig_probe2_param_sweep.png"
    else:
        metrics_out = PROJECT_ROOT / "results" / "probe2_metrics.json"
        sweep_csv_out = PROJECT_ROOT / "results" / "probe2_sweep.csv"
        lead_time_fig_out = PROJECT_ROOT / "figures" / "fig_probe2_lead_time.png"
        sweep_fig_out = PROJECT_ROOT / "figures" / "fig_probe2_param_sweep.png"

    metrics = run_probe2(
        traces_path=args.traces,
        benign_csv_path=args.benign_csv,
        metrics_out=metrics_out,
        sweep_csv_out=sweep_csv_out,
        lead_time_fig_out=lead_time_fig_out,
        sweep_fig_out=sweep_fig_out,
        mock=args.mock,
        tokenize_mode=args.tokenize_mode,
        window_sec=args.window_sec,
        max_req=args.max_req,
        jaccard_threshold=args.jaccard_threshold,
        min_similar_pairs=args.min_similar_pairs,
        n_benign_sessions=args.n_benign_sessions,
    )

    std_o = metrics["benchmark_a_standard_pacing"]["overall"]
    slow_o = metrics["benchmark_a_low_and_slow_pacing"]["overall"]
    ben = metrics["benchmark_b_benign_fpr"]

    def _fmt_lead(val: Optional[float]) -> str:
        if val is None:
            return "N/A"
        return f"+{val}" if val >= 0 else f"{val}"

    print(f"=== Probe 2 Completed ({metrics['metadata']['mode'].upper()} mode) ===")
    print(
        f"Standard Pacing (1.5-4.0s) | Traces: {std_o['n_traces']} | Evading: {std_o['n_evaded_allow']} | "
        f"Pre-Evasion Catch (Single-IP): {std_o['caught_before_evasion_pct_ip_single']}% | "
        f"Rotating-IP Per-IP: {std_o['caught_before_evasion_pct_ip_rotating']}% | "
        f"Rotating-IP JA4: {std_o['caught_before_evasion_pct_ja4_rotating']}%"
    )
    print(
        f"Median Alert Query: {std_o['alert_query_ja4_rotating']['median']} | "
        f"Median Evasion Query: {std_o['evasion_query_allow']['median']} | "
        f"Median Lead Time: {_fmt_lead(std_o['lead_time_allow_ja4_rotating']['median'])} queries"
    )
    print(
        f"Low-and-Slow Pacing (8-12s) | Pre-Evasion Catch (JA4): "
        f"{slow_o['caught_before_evasion_pct_ja4_rotating']}% | "
        f"Median Lead Time: {_fmt_lead(slow_o['lead_time_allow_ja4_rotating']['median'])} queries"
    )
    print(
        f"Benign CSIC Traffic ({ben['n_sessions']} sessions, {ben['n_requests']} reqs) | "
        f"Session FPR (IP): {ben['session_fpr_pct_per_ip']}% | "
        f"Request FPR (IP): {ben['request_fpr_pct_per_ip']}% | "
        f"Request FPR (Any): {ben['request_fpr_pct_any']}%"
    )
    print(f"Saved metrics -> {metrics_out}")
    print(f"Saved sweep   -> {sweep_csv_out}")
    print(f"Saved figures -> {lead_time_fig_out}, {sweep_fig_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
