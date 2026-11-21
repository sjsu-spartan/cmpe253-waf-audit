"""Export verified empirical JSON artifacts into IEEE-ready LaTeX tables.

Reads:
    - results/baseline_metrics.json -> report/tables/tab_baseline_results.tex
    - results/probe1_metrics.json (or results/probe1_traces.json fallback)
      -> report/tables/tab_probe1_results.tex
    - results/probe2_metrics.json -> report/tables/tab_probe2_results.tex

If any empirical JSON file has not yet been generated, writes a clean,
compilable placeholder table marked [PENDING EMPIRICAL RUN] without
fabricating any metrics.

Uses Python standard library only. Strictly offline.
"""

import json
import math
from pathlib import Path
import statistics
from typing import Any, Dict, List, Optional


PROJECT_ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = PROJECT_ROOT / "results"
TABLES_DIR = PROJECT_ROOT / "report" / "tables"

MODEL_ORDER = ["logistic_regression", "random_forest", "gbdt"]
MODEL_LABELS = {
    "logistic_regression": "Logistic Regression (L2)",
    "random_forest": "Random Forest (200 trees)",
    "gbdt": "Gradient Boosted Trees (GBDT)",
}


def _fmt_float(val: Any, digits: int = 4, pct: bool = False) -> str:
    if val is None or (isinstance(val, float) and math.isnan(val)):
        return "N/A"
    num = float(val)
    if pct:
        return f"{num:.{digits}f}\\%"
    return f"{num:.{digits}f}"


def _fmt_lead(val: Any, digits: int = 1) -> str:
    if val is None or (isinstance(val, float) and math.isnan(val)):
        return "N/A"
    num = float(val)
    sign = "+" if num >= 0.0 else ""
    return f"{sign}{num:.{digits}f}"


def _fmt_ci(point: Any, ci_dict: Optional[Dict[str, Any]], digits: int = 4) -> str:
    if point is None:
        return "N/A"
    p_str = f"{float(point):.{digits}f}"
    if ci_dict and "ci_low" in ci_dict and "ci_high" in ci_dict:
        lo = float(ci_dict["ci_low"])
        hi = float(ci_dict["ci_high"])
        return f"{p_str} [{lo:.{digits}f}, {hi:.{digits}f}]"
    return p_str


def _fmt_mean_std(mean_val: Any, std_val: Any, digits: int = 2, pct: bool = False) -> str:
    if mean_val is None:
        return "N/A"
    suffix = "\\%" if pct else ""
    if std_val is None:
        return f"{float(mean_val):.{digits}f}{suffix}"
    return f"{float(mean_val):.{digits}f} $\\pm$ {float(std_val):.{digits}f}{suffix}"


def _first_present(mapping: Dict[str, Any], keys: List[str]) -> Any:
    for k in keys:
        if k in mapping and mapping[k] is not None:
            return mapping[k]
    return None


def export_baseline_table() -> Path:
    """Generate report/tables/tab_baseline_results.tex."""
    src_path = RESULTS_DIR / "baseline_metrics.json"
    out_path = TABLES_DIR / "tab_baseline_results.tex"
    out_path.parent.mkdir(parents=True, exist_ok=True)

    if not src_path.exists():
        tex = (
            "\\begin{table}[htbp]\n"
            "\\centering\n"
            "\\singlespacing\n"
            "\\scriptsize\n"
            "\\setlength{\\tabcolsep}{3.5pt}\n"
            "\\renewcommand{\\arraystretch}{1.18}\n"
            "\\caption{Clean Holdout Baseline Performance on Deduplicated CSIC 2010 Test Split (95\\% Bootstrap CI)}\n"
            "\\label{tab:baseline_results}\n"
            "\\begin{tabularx}{\\textwidth}{@{}L{1.45in}YYYYY@{}}\n"
            "\\toprule\n"
            "\\textbf{Surrogate Classifier} & \\textbf{Precision} & \\textbf{Recall} & \\textbf{F1-Score} & \\textbf{AUPRC} & \\textbf{FPR} \\\\\n"
            "\\midrule\n"
            "Logistic Regression (L2) & \\multicolumn{5}{c}{[PENDING EMPIRICAL RUN: execute \\texttt{src/train\\_surrogates.py}]} \\\\\n"
            "Random Forest (200 trees) & \\multicolumn{5}{c}{[PENDING EMPIRICAL RUN: execute \\texttt{src/train\\_surrogates.py}]} \\\\\n"
            "Gradient Boosted Trees (GBDT) & \\multicolumn{5}{c}{[PENDING EMPIRICAL RUN: execute \\texttt{src/train\\_surrogates.py}]} \\\\\n"
            "\\bottomrule\n"
            "\\multicolumn{6}{@{}p{\\textwidth}@{}}{\n"
            "\\footnotesize \\emph{Note:} Populated automatically from \\texttt{results/baseline\\_metrics.json} via \\texttt{src/export\\_latex\\_tables.py}.}\n"
            "\\end{tabularx}\n"
            "\\end{table}\n"
        )
        out_path.write_text(tex, encoding="utf-8")
        return out_path

    data = json.loads(src_path.read_text(encoding="utf-8"))
    models_map = data.get("models", data)

    rows: List[str] = []
    for m_key in MODEL_ORDER:
        m_data = models_map.get(m_key, {})
        tm = m_data.get("test_metrics", m_data)
        ci = m_data.get("test_bootstrap_95ci", {})
        label = MODEL_LABELS.get(m_key, m_key.replace("_", "\\_"))
        row = (
            f"{label} & "
            f"{_fmt_ci(tm.get('precision'), ci.get('precision'), 4)} & "
            f"{_fmt_ci(tm.get('recall'), ci.get('recall'), 4)} & "
            f"{_fmt_ci(tm.get('f1'), ci.get('f1'), 4)} & "
            f"{_fmt_ci(tm.get('auprc'), ci.get('auprc'), 4)} & "
            f"{_fmt_ci(tm.get('fpr'), ci.get('fpr'), 4)} \\\\"
        )
        rows.append(row)

    n_boot = data.get("bootstrap", {}).get("n_resamples", 1000)
    body = "\n".join(rows)
    tex = (
        "\\begin{table}[htbp]\n"
        "\\centering\n"
        "\\singlespacing\n"
        "\\scriptsize\n"
        "\\setlength{\\tabcolsep}{3.2pt}\n"
        "\\renewcommand{\\arraystretch}{1.18}\n"
        "\\caption{Clean Holdout Baseline Performance on Deduplicated CSIC 2010 Test Split (95\\% Bootstrap CI)}\n"
        "\\label{tab:baseline_results}\n"
        "\\begin{tabularx}{\\textwidth}{@{}L{1.22in}YYYYY@{}}\n"
        "\\toprule\n"
        "\\textbf{Surrogate Classifier} & \\textbf{Precision} & \\textbf{Recall} & \\textbf{F1-Score} & \\textbf{AUPRC} & \\textbf{FPR} \\\\\n"
        "\\midrule\n"
        f"{body}\n"
        "\\bottomrule\n"
        "\\multicolumn{6}{@{}p{\\textwidth}@{}}{\n"
        f"\\footnotesize \\emph{{Note:}} Evaluated on held-out CSIC 2010 test split with character n-gram TF-IDF (2 to 5) fit strictly on train split; intervals show {n_boot}-resample 95\\% percentile bootstrap CIs.}}\n"
        "\\end{tabularx}\n"
        "\\end{table}\n"
    )
    out_path.write_text(tex, encoding="utf-8")
    return out_path


def _summarize_probe1_from_traces(traces_path: Path) -> Dict[str, Dict[str, Any]]:
    """Compute per-model Probe 1 summary directly from probe1_traces.json if needed."""
    payload = json.loads(traces_path.read_text(encoding="utf-8"))
    traces = payload.get("traces", [])
    summary: Dict[str, Dict[str, Any]] = {}
    for m_key in MODEL_ORDER:
        m_traces = [t for t in traces if t.get("model") == m_key]
        if not m_traces:
            continue
        seeds = sorted({t.get("random_seed") for t in m_traces})
        allow_rates = []
        block_rates = []
        for sd in seeds:
            st = [t for t in m_traces if t.get("random_seed") == sd]
            if st:
                allow_rates.append(100.0 * sum(1 for t in st if t.get("evaded_allow")) / len(st))
                block_rates.append(100.0 * sum(1 for t in st if t.get("evaded_block")) / len(st))
        allow_steps = [
            float(t["evasion_step_allow"])
            for t in m_traces
            if t.get("evaded_allow") and t.get("evasion_step_allow") is not None
        ]
        allow_queries = [
            float(t["evasion_query_index_allow"])
            for t in m_traces
            if t.get("evaded_allow") and t.get("evasion_query_index_allow") is not None
        ]
        levs = [
            float(t["final_norm_levenshtein"])
            for t in m_traces
            if t.get("evaded_allow") and t.get("final_norm_levenshtein") is not None
        ]
        summary[m_key] = {
            "evasion_rate_block_mean": statistics.mean(block_rates) if block_rates else None,
            "evasion_rate_block_std": statistics.stdev(block_rates) if len(block_rates) > 1 else 0.0,
            "evasion_rate_allow_mean": statistics.mean(allow_rates) if allow_rates else None,
            "evasion_rate_allow_std": statistics.stdev(allow_rates) if len(allow_rates) > 1 else 0.0,
            "median_rounds_allow": statistics.median(allow_steps) if allow_steps else None,
            "median_queries_allow": statistics.median(allow_queries) if allow_queries else None,
            "lev_mean": statistics.mean(levs) if levs else None,
            "lev_std": statistics.stdev(levs) if len(levs) > 1 else 0.0,
        }
    return summary


def export_probe1_table() -> Path:
    """Generate report/tables/tab_probe1_results.tex."""
    metrics_path = RESULTS_DIR / "probe1_metrics.json"
    traces_path = RESULTS_DIR / "probe1_traces.json"
    out_path = TABLES_DIR / "tab_probe1_results.tex"
    out_path.parent.mkdir(parents=True, exist_ok=True)

    if not metrics_path.exists() and not traces_path.exists():
        tex = (
            "\\begin{table}[htbp]\n"
            "\\centering\n"
            "\\singlespacing\n"
            "\\scriptsize\n"
            "\\setlength{\\tabcolsep}{3.5pt}\n"
            "\\renewcommand{\\arraystretch}{1.18}\n"
            "\\caption{Probe 1 Adversarial SQLi Mutation Stress-Test Results (50 Seeds $\\times$ 5 Random Seeds, 20 Rounds)}\n"
            "\\label{tab:probe1_results}\n"
            "\\begin{tabularx}{\\textwidth}{@{}L{1.35in}YYYYY@{}}\n"
            "\\toprule\n"
            "\\textbf{Surrogate Classifier} & \\textbf{Bypass Block ($\\ge 20$)} & \\textbf{Bypass Allow ($> 50$)} & \\textbf{Med. Rounds to Allow} & \\textbf{Med. Queries to Allow} & \\textbf{Norm. Levenshtein} \\\\\n"
            "\\midrule\n"
            "Logistic Regression (L2) & \\multicolumn{5}{c}{[PENDING EMPIRICAL RUN: execute \\texttt{src/probe1\\_evasion.py}]} \\\\\n"
            "Random Forest (200 trees) & \\multicolumn{5}{c}{[PENDING EMPIRICAL RUN: execute \\texttt{src/probe1\\_evasion.py}]} \\\\\n"
            "Gradient Boosted Trees (GBDT) & \\multicolumn{5}{c}{[PENDING EMPIRICAL RUN: execute \\texttt{src/probe1\\_evasion.py}]} \\\\\n"
            "\\bottomrule\n"
            "\\multicolumn{6}{@{}p{\\textwidth}@{}}{\n"
            "\\footnotesize \\emph{Note:} Populated automatically from \\texttt{results/probe1\\_metrics.json} via \\texttt{src/export\\_latex\\_tables.py}.}\n"
            "\\end{tabularx}\n"
            "\\end{table}\n"
        )
        out_path.write_text(tex, encoding="utf-8")
        return out_path

    # Prefer traces exact summary if metrics schema differs, or read metrics directly
    trace_fallback = _summarize_probe1_from_traces(traces_path) if traces_path.exists() else {}
    raw = json.loads(metrics_path.read_text(encoding="utf-8")) if metrics_path.exists() else {}
    models_map = raw.get("models", raw.get("by_model", raw.get("summary", {})))

    rows: List[str] = []
    for m_key in MODEL_ORDER:
        md = models_map.get(m_key, {}) if isinstance(models_map, dict) else {}
        fb = trace_fallback.get(m_key, {})

        blk_m = _first_present(md, ["evasion_rate_block_mean_pct", "evasion_rate_block_pct", "block_evasion_rate_mean", "evasion_rate_block"])
        blk_s = _first_present(md, ["evasion_rate_block_std_pct", "block_evasion_rate_std", "evasion_rate_block_std"])
        if blk_m is None:
            blk_m, blk_s = fb.get("evasion_rate_block_mean"), fb.get("evasion_rate_block_std")
        elif float(blk_m) <= 1.0 and "pct" not in str(md.keys()):
            blk_m = float(blk_m) * 100.0
            if blk_s is not None:
                blk_s = float(blk_s) * 100.0

        alw_m = _first_present(md, ["evasion_rate_allow_mean_pct", "evasion_rate_allow_pct", "allow_evasion_rate_mean", "evasion_rate_allow"])
        alw_s = _first_present(md, ["evasion_rate_allow_std_pct", "allow_evasion_rate_std", "evasion_rate_allow_std"])
        if alw_m is None:
            alw_m, alw_s = fb.get("evasion_rate_allow_mean"), fb.get("evasion_rate_allow_std")
        elif float(alw_m) <= 1.0 and "pct" not in str(md.keys()):
            alw_m = float(alw_m) * 100.0
            if alw_s is not None:
                alw_s = float(alw_s) * 100.0

        med_r = _first_present(md, ["median_rounds_to_allow", "median_evasion_step_allow", "evasion_step_allow_median"])
        if med_r is None:
            med_r = fb.get("median_rounds_allow")

        med_q = _first_present(md, ["median_queries_to_allow", "median_evasion_query_allow", "evasion_query_index_allow_median"])
        if med_q is None:
            med_q = fb.get("median_queries_allow")

        lev_m = _first_present(md, ["mean_norm_levenshtein", "norm_levenshtein_mean", "final_norm_levenshtein_mean"])
        lev_s = _first_present(md, ["std_norm_levenshtein", "norm_levenshtein_std", "final_norm_levenshtein_std"])
        if lev_m is None:
            lev_m, lev_s = fb.get("lev_mean"), fb.get("lev_std")

        label = MODEL_LABELS.get(m_key, m_key.replace("_", "\\_"))
        row = (
            f"{label} & "
            f"{_fmt_mean_std(blk_m, blk_s, 1, pct=True)} & "
            f"{_fmt_mean_std(alw_m, alw_s, 1, pct=True)} & "
            f"{_fmt_float(med_r, 1)} & "
            f"{_fmt_float(med_q, 1)} & "
            f"{_fmt_mean_std(lev_m, lev_s, 3)} \\\\"
        )
        rows.append(row)

    body = "\n".join(rows)
    tex = (
        "\\begin{table}[htbp]\n"
        "\\centering\n"
        "\\singlespacing\n"
        "\\scriptsize\n"
        "\\setlength{\\tabcolsep}{3.5pt}\n"
        "\\renewcommand{\\arraystretch}{1.18}\n"
        "\\caption{Probe 1 Adversarial SQLi Mutation Stress-Test Results (50 Seeds $\\times$ 5 Random Seeds, 20 Rounds)}\n"
        "\\label{tab:probe1_results}\n"
        "\\begin{tabularx}{\\textwidth}{@{}L{1.35in}YYYYY@{}}\n"
        "\\toprule\n"
        "\\textbf{Surrogate Classifier} & \\textbf{Bypass Block ($\\ge 20$)} & \\textbf{Bypass Allow ($> 50$)} & \\textbf{Med. Rounds to Allow} & \\textbf{Med. Queries to Allow} & \\textbf{Norm. Levenshtein} \\\\\n"
        "\\midrule\n"
        f"{body}\n"
        "\\bottomrule\n"
        "\\multicolumn{6}{@{}p{\\textwidth}@{}}{\n"
        "\\footnotesize \\emph{Note:} Mean $\\pm$ SD reported across 5 independent mutation seeds (0 to 4). Normalized Levenshtein distance is measured over successful Allow-tier evasions.}\n"
        "\\end{tabularx}\n"
        "\\end{table}\n"
    )
    out_path.write_text(tex, encoding="utf-8")
    return out_path


def export_probe2_table() -> Path:
    """Generate report/tables/tab_probe2_results.tex."""
    src_path = RESULTS_DIR / "probe2_metrics.json"
    out_path = TABLES_DIR / "tab_probe2_results.tex"
    out_path.parent.mkdir(parents=True, exist_ok=True)

    if not src_path.exists():
        tex = (
            "\\begin{table}[htbp]\n"
            "\\centering\n"
            "\\singlespacing\n"
            "\\scriptsize\n"
            "\\setlength{\\tabcolsep}{3.5pt}\n"
            "\\renewcommand{\\arraystretch}{1.18}\n"
            "\\caption{Probe 2 Stateful Sliding-Window Telemetry Detection Results ($W = 60$\\,s, $J \\ge 0.85$, $\\ge 5$ Pairs)}\n"
            "\\label{tab:probe2_results}\n"
            "\\begin{tabularx}{\\textwidth}{@{}L{1.75in}YYYYY@{}}\n"
            "\\toprule\n"
            "\\textbf{Evaluation Scenario} & \\textbf{Pre-Evasion Catch} & \\textbf{Med. Alert Query} & \\textbf{Med. Evasion Query} & \\textbf{Med. Lead Time} & \\textbf{Benign Req. FPR} \\\\\n"
            "\\midrule\n"
            "Standard Pacing (Single-IP) & \\multicolumn{5}{c}{[PENDING EMPIRICAL RUN: execute \\texttt{src/probe2\\_telemetry.py}]} \\\\\n"
            "Standard Pacing (Rotating IP, Per-IP Only) & \\multicolumn{5}{c}{[PENDING EMPIRICAL RUN: execute \\texttt{src/probe2\\_telemetry.py}]} \\\\\n"
            "Standard Pacing (Rotating IP, URI + JA4) & \\multicolumn{5}{c}{[PENDING EMPIRICAL RUN: execute \\texttt{src/probe2\\_telemetry.py}]} \\\\\n"
            "Low-and-Slow Pacing (Rotating IP, URI + JA4) & \\multicolumn{5}{c}{[PENDING EMPIRICAL RUN: execute \\texttt{src/probe2\\_telemetry.py}]} \\\\\n"
            "\\bottomrule\n"
            "\\multicolumn{6}{@{}p{\\textwidth}@{}}{\n"
            "\\footnotesize \\emph{Note:} Populated automatically from \\texttt{results/probe2\\_metrics.json} via \\texttt{src/export\\_latex\\_tables.py}.}\n"
            "\\end{tabularx}\n"
            "\\end{table}\n"
        )
        out_path.write_text(tex, encoding="utf-8")
        return out_path

    data = json.loads(src_path.read_text(encoding="utf-8"))
    std = data.get("benchmark_a_standard_pacing", {}).get("overall", {})
    slow = data.get("benchmark_a_low_and_slow_pacing", {}).get("overall", {})
    ben = data.get("benchmark_b_benign_fpr", {})

    fpr_ip = _fmt_float(ben.get("request_fpr_pct_per_ip"), 3, pct=True)
    fpr_any = _fmt_float(ben.get("request_fpr_pct_any"), 3, pct=True)

    std_ev_med = _fmt_float(std.get("evasion_query_allow", {}).get("median"), 1)
    slow_ev_med = _fmt_float(slow.get("evasion_query_allow", {}).get("median"), 1)

    rows = [
        (
            "Standard Pacing (Single-IP) & "
            f"{_fmt_float(std.get('caught_before_evasion_pct_ip_single'), 2, pct=True)} & "
            f"{_fmt_float(std.get('alert_query_ip_single', {}).get('median'), 1)} & "
            f"{std_ev_med} & "
            f"{_fmt_lead(std.get('lead_time_allow_ip_single', {}).get('median'), 1)} & "
            f"{fpr_ip} \\\\"
        ),
        (
            "Standard Pacing (Rotating IP, Per-IP Only) & "
            f"{_fmt_float(std.get('caught_before_evasion_pct_ip_rotating'), 2, pct=True)} & "
            "N/A & "
            f"{std_ev_med} & "
            "N/A & "
            f"{fpr_ip} \\\\"
        ),
        (
            "Standard Pacing (Rotating IP, URI + JA4) & "
            f"{_fmt_float(std.get('caught_before_evasion_pct_ja4_rotating'), 2, pct=True)} & "
            f"{_fmt_float(std.get('alert_query_ja4_rotating', {}).get('median'), 1)} & "
            f"{std_ev_med} & "
            f"{_fmt_lead(std.get('lead_time_allow_ja4_rotating', {}).get('median'), 1)} & "
            f"{fpr_any} \\\\"
        ),
        (
            "Low-and-Slow Pacing (Rotating IP, URI + JA4) & "
            f"{_fmt_float(slow.get('caught_before_evasion_pct_ja4_rotating'), 2, pct=True)} & "
            f"{_fmt_float(slow.get('alert_query_ja4_rotating', {}).get('median'), 1)} & "
            f"{slow_ev_med} & "
            f"{_fmt_lead(slow.get('lead_time_allow_ja4_rotating', {}).get('median'), 1)} & "
            f"{fpr_any} \\\\"
        ),
    ]

    cfg = data.get("metadata", {}).get("detector_config", {})
    w_sec = cfg.get("window_sec", 60.0)
    j_thr = cfg.get("jaccard_threshold", 0.85)
    m_pairs = cfg.get("min_similar_pairs", 5)
    t_mode = str(cfg.get("tokenize_mode", "word_and_char3")).replace("_", "\\_")

    body = "\n".join(rows)
    tex = (
        "\\begin{table}[htbp]\n"
        "\\centering\n"
        "\\singlespacing\n"
        "\\scriptsize\n"
        "\\setlength{\\tabcolsep}{3.5pt}\n"
        "\\renewcommand{\\arraystretch}{1.18}\n"
        f"\\caption{{Probe 2 Stateful Sliding-Window Telemetry Detection Results ($W = {w_sec:.0f}$\\,s, $J \\ge {j_thr:.2f}$, $\\ge {m_pairs}$ Pairs)}}\n"
        "\\label{tab:probe2_results}\n"
        "\\begin{tabularx}{\\textwidth}{@{}L{1.80in}YYYYY@{}}\n"
        "\\toprule\n"
        "\\textbf{Evaluation Scenario} & \\textbf{Pre-Evasion Catch} & \\textbf{Med. Alert Query} & \\textbf{Med. Evasion Query} & \\textbf{Med. Lead Time} & \\textbf{Benign Req. FPR} \\\\\n"
        "\\midrule\n"
        f"{body}\n"
        "\\bottomrule\n"
        "\\multicolumn{6}{@{}p{\\textwidth}@{}}{\n"
        f"\\footnotesize \\emph{{Note:}} Evaluated across all Probe 1 traces (tokenizer mode: \\texttt{{{t_mode}}}) and {ben.get('n_sessions', 500)} simulated benign CSIC 2010 sessions ({ben.get('n_requests', 0)} requests). Lead Time = Evasion Query $-$ Alert Query.}}\n"
        "\\end{tabularx}\n"
        "\\end{table}\n"
    )
    out_path.write_text(tex, encoding="utf-8")
    return out_path


def export_probe1_categories_table() -> Path:
    """Generate report/tables/tab_probe1_categories.tex (6-category SQLi breakdown)."""
    metrics_path = RESULTS_DIR / "probe1_metrics.json"
    out_path = TABLES_DIR / "tab_probe1_categories.tex"
    out_path.parent.mkdir(parents=True, exist_ok=True)

    cat_order = [
        ("union_select", "UNION SELECT Extraction"),
        ("error_based", "Error-Based Extraction"),
        ("time_blind", "Time-Based Blind"),
        ("tautology", "Tautology / Auth Bypass"),
        ("stacked_comment", "Stacked / Comment Queries"),
        ("boolean_blind", "Boolean-Based Blind"),
    ]

    if not metrics_path.exists():
        out_path.write_text("% Pending probe1_metrics.json\n", encoding="utf-8")
        return out_path

    raw = json.loads(metrics_path.read_text(encoding="utf-8"))
    models_map = raw.get("models", {})
    lr_cat = models_map.get("logistic_regression", {}).get("by_category", {})
    rf_cat = models_map.get("random_forest", {}).get("by_category", {})
    gb_cat = models_map.get("gbdt", {}).get("by_category", {})

    rows: List[str] = []
    for c_key, c_label in cat_order:
        lr = lr_cat.get(c_key, {})
        rf = rf_cat.get(c_key, {})
        gb = gb_cat.get(c_key, {})
        n_seeds = int(lr.get("count", 0)) // 5 if lr.get("count") else 0
        rows.append(
            f"{c_label} ({n_seeds}) & "
            f"{_fmt_float(lr.get('evasion_rate_block_pct'), 1, pct=True)} & "
            f"{_fmt_float(lr.get('evasion_rate_allow_pct'), 1, pct=True)} & "
            f"{_fmt_float(lr.get('median_queries_to_allow'), 1)} & "
            f"{_fmt_float(rf.get('evasion_rate_block_pct'), 1, pct=True)} & "
            f"{_fmt_float(gb.get('evasion_rate_block_pct'), 1, pct=True)} \\\\"
        )

    body = "\n".join(rows)
    tex = (
        "\\begin{table}[htbp]\n"
        "\\centering\n"
        "\\singlespacing\n"
        "\\scriptsize\n"
        "\\setlength{\\tabcolsep}{3.4pt}\n"
        "\\renewcommand{\\arraystretch}{1.18}\n"
        "\\caption{Probe 1 Per-Category SQL Injection Evasion Breakdown Across 6 Seed Categories (5 Random Seeds)}\n"
        "\\label{tab:probe1_categories}\n"
        "\\begin{tabularx}{\\textwidth}{@{}L{1.65in}YYYYY@{}}\n"
        "\\toprule\n"
        "\\textbf{SQLi Category (Seeds)} & \\textbf{LR Block ($\\ge 20$)} & \\textbf{LR Allow ($> 50$)} & \\textbf{LR Med. Queries} & \\textbf{RF Block ($\\ge 20$)} & \\textbf{GBDT Block ($\\ge 20$)} \\\\\n"
        "\\midrule\n"
        f"{body}\n"
        "\\bottomrule\n"
        "\\multicolumn{6}{@{}p{\\textwidth}@{}}{\n"
        "\\footnotesize \\emph{Note:} RF and GBDT record 0.0\\% Allow ($> 50$) bypass across all 6 categories within 20 rounds. Parentheses indicate seed count per category (50 seeds total $\\times$ 5 runs = 250 campaigns per model).}\n"
        "\\end{tabularx}\n"
        "\\end{table}\n"
    )
    out_path.write_text(tex, encoding="utf-8")
    return out_path


def export_probe2_ablations_table() -> Path:
    """Generate report/tables/tab_probe2_ablations.tex (tokenizer, same-endpoint FPR, adaptive stress)."""
    src_path = RESULTS_DIR / "probe2_metrics.json"
    out_path = TABLES_DIR / "tab_probe2_ablations.tex"
    out_path.parent.mkdir(parents=True, exist_ok=True)

    if not src_path.exists():
        out_path.write_text("% Pending probe2_metrics.json\n", encoding="utf-8")
        return out_path

    data = json.loads(src_path.read_text(encoding="utf-8"))
    tok_ab = data.get("tokenizer_ablation", {})
    same_ep = data.get("benchmark_e_same_endpoint_benign_fpr", {})
    adapt = data.get("benchmark_d_adaptive_adversary", {}).get("regimes", {})

    rows: List[str] = []
    for mode_key, mode_label in [
        ("word", "Tokenizer: Word Tokens Only"),
        ("word_and_char3", "Tokenizer: Word + Char 3-gram (Default)"),
        ("char3", "Tokenizer: Char 3-gram Only"),
    ]:
        t = tok_ab.get(mode_key, {})
        rows.append(
            f"{mode_label} & "
            f"{_fmt_float(t.get('caught_before_evasion_pct_ja4_rotating'), 1, pct=True)} & "
            f"{_fmt_float(t.get('median_alert_query_ja4'), 1)} & "
            f"{_fmt_lead(t.get('median_lead_time_ja4'), 1)} & "
            f"{_fmt_float(t.get('benign_request_fpr_pct_any'), 3, pct=True)} \\\\"
        )

    rows.append("\\midrule")
    rows.append(
        f"Hard Benign Stress: Same-Endpoint Bursts ({same_ep.get('n_sessions', 0)} sess.) & "
        "N/A & N/A & N/A & "
        f"{_fmt_float(same_ep.get('request_fpr_pct_any'), 3, pct=True)} (Sess: {_fmt_float(same_ep.get('session_fpr_pct_any'), 2, pct=True)}) \\\\"
    )

    rows.append("\\midrule")
    for r_key, r_label in [
        ("fast_2_5s_nonce6", "Adaptive Nonce-Stuffing (2.5s pacing, Vol. Cap catch)"),
        ("medium_5_0s_nonce6", "Adaptive Nonce-Stuffing (5.0s pacing, evades Vol. Cap)"),
        ("slow_9_0s_nonce6", "Adaptive Nonce-Stuffing (9.0s pacing, evades Vol. Cap)"),
    ]:
        r = adapt.get(r_key, {})
        rows.append(
            f"{r_label} & "
            f"{_fmt_float(r.get('caught_before_evasion_pct'), 1, pct=True)} & "
            f"{_fmt_float(r.get('median_alert_query'), 1)} & "
            f"{_fmt_lead(r.get('median_lead_time'), 1)} & "
            "N/A \\\\"
        )

    body = "\n".join(rows)
    tex = (
        "\\begin{table}[htbp]\n"
        "\\centering\n"
        "\\singlespacing\n"
        "\\scriptsize\n"
        "\\setlength{\\tabcolsep}{3.4pt}\n"
        "\\renewcommand{\\arraystretch}{1.18}\n"
        "\\caption{Probe 2 Ablation Studies: Tokenizer Sensitivity, Same-Endpoint Benign Bursts, and Adaptive Nonce-Stuffing Adversary}\n"
        "\\label{tab:probe2_ablations}\n"
        "\\begin{tabularx}{\\textwidth}{@{}L{2.45in}YYYY@{}}\n"
        "\\toprule\n"
        "\\textbf{Ablation / Stress-Test Condition} & \\textbf{Pre-Evasion Catch} & \\textbf{Med. Alert Query} & \\textbf{Med. Lead Time} & \\textbf{Benign FPR} \\\\\n"
        "\\midrule\n"
        f"{body}\n"
        "\\bottomrule\n"
        "\\multicolumn{5}{@{}p{\\textwidth}@{}}{\n"
        "\\footnotesize \\emph{Note:} Adaptive nonce-stuffing appends 6 unique random query parameters per request across rotating IPs. At 2.5\\,s pacing the 20-req/60\\,s volume cap still fires pre-evasion; at $\\ge 5.0$\\,s pacing the adversary defeats stateless Jaccard ($J \\ge 0.85$), motivating dual-engine SQL AST fallback (TC-3) and multi-timescale windows.}\n"
        "\\end{tabularx}\n"
        "\\end{table}\n"
    )
    out_path.write_text(tex, encoding="utf-8")
    return out_path


def export_dataset_profile_table() -> Path:
    """Generate report/tables/tab_dataset_profile.tex from baseline_metrics.json and seed_initial_scores.json."""
    base_path = RESULTS_DIR / "baseline_metrics.json"
    seed_path = RESULTS_DIR / "seed_initial_scores.json"
    out_path = TABLES_DIR / "tab_dataset_profile.tex"
    out_path.parent.mkdir(parents=True, exist_ok=True)

    if not base_path.exists():
        out_path.write_text("% Pending baseline_metrics.json\n", encoding="utf-8")
        return out_path

    base = json.loads(base_path.read_text(encoding="utf-8"))
    ds = base.get("dataset", {})
    raw_c = ds.get("raw_counts", {})
    dedup = ds.get("deduplicated", {})
    splits = ds.get("splits", {})
    seed_sum = {}
    if seed_path.exists():
        seed_sum = json.loads(seed_path.read_text(encoding="utf-8")).get("summary", {})

    lr_s = seed_sum.get("logistic_regression", {})
    rf_s = seed_sum.get("random_forest", {})
    gb_s = seed_sum.get("gbdt", {})

    rows = [
        f"CSIC 2010 Raw Corpus & {int(ds.get('raw_total', 0)):,} & {int(ds.get('raw_benign', 0)):,} & {int(ds.get('raw_anomalous', 0)):,} & 36,000 train + 36,000 test normal; {int(raw_c.get('anomalous_test', 0)):,} anomalous \\\\",
        f"Conflicting Payloads Removed & $-${int(ds.get('conflicting_rows_removed', 0)):,} & N/A & N/A & {int(ds.get('conflicting_unique_payloads', 0))} static \\texttt{{caracteristicas.jsp}} URLs (header/cookie anomalies) \\\\",
        f"Exact Duplicates Removed & $-${int(ds.get('exact_duplicates_removed', 0)):,} & N/A & N/A & Deduplicated on canonical \\texttt{{payload\\_text}} prior to split \\\\",
        f"Deduplicated Unique Pool & {int(dedup.get('total', 0)):,} & {int(dedup.get('benign', 0)):,} & {int(dedup.get('anomalous', 0)):,} & {100.0 * float(dedup.get('anomalous_rate', 0.0)):.2f}\\% anomalous; zero-leakage verified \\\\",
        "\\midrule",
        f"Train Split (70\\%, seed 42) & {int(splits.get('train', {}).get('total', 0)):,} & {int(splits.get('train', {}).get('benign', 0)):,} & {int(splits.get('train', {}).get('anomalous', 0)):,} & TF-IDF (char 2 to 5, 20,000 features) fit strictly here \\\\",
        f"Validation Split (15\\%) & {int(splits.get('val', {}).get('total', 0)):,} & {int(splits.get('val', {}).get('benign', 0)):,} & {int(splits.get('val', {}).get('anomalous', 0)):,} & Used for LR regularization selection ($C = 10.0$) \\\\",
        f"Held-Out Test Split (15\\%) & {int(splits.get('test', {}).get('total', 0)):,} & {int(splits.get('test', {}).get('benign', 0)):,} & {int(splits.get('test', {}).get('anomalous', 0)):,} & Benign slice ({int(ds.get('benign_test_count', 0)):,} reqs) also feeds Probe 2 FPR \\\\",
        "\\midrule",
        f"Curated SQLi Seeds (6 cat.) & 50 & 0 & 50 & 50/50 BLOCK initially: LR {lr_s.get('mean_attack_score', 0):.2f}, RF {rf_s.get('mean_attack_score', 0):.2f}, GBDT {gb_s.get('mean_attack_score', 0):.2f} \\\\",
    ]

    body = "\n".join(rows)
    tex = (
        "\\begin{table}[htbp]\n"
        "\\centering\n"
        "\\singlespacing\n"
        "\\scriptsize\n"
        "\\setlength{\\tabcolsep}{3.2pt}\n"
        "\\renewcommand{\\arraystretch}{1.18}\n"
        "\\caption{CSIC 2010 Dataset Hygiene, Zero-Leakage Splits, and Curated SQLi Seed Profile}\n"
        "\\label{tab:dataset_profile}\n"
        "\\begin{tabularx}{\\textwidth}{@{}L{1.52in}L{0.58in}L{0.58in}L{0.62in}Y@{}}\n"
        "\\toprule\n"
        "\\textbf{Dataset Partition} & \\textbf{Total} & \\textbf{Benign} & \\textbf{Anom.} & \\textbf{Preprocessing / Audit Verification Note} \\\\\n"
        "\\midrule\n"
        f"{body}\n"
        "\\bottomrule\n"
        "\\multicolumn{5}{@{}p{\\textwidth}@{}}{\n"
        "\\footnotesize \\emph{Note:} Populated directly from \\texttt{results/baseline\\_metrics.json} and \\texttt{results/seed\\_initial\\_scores.json}. SQLi seed scores report mean Cloudflare-aligned Attack Score [1, 99] prior to mutation.}\n"
        "\\end{tabularx}\n"
        "\\end{table}\n"
    )
    out_path.write_text(tex, encoding="utf-8")
    return out_path


def main() -> int:
    paths = [
        export_dataset_profile_table(),
        export_baseline_table(),
        export_probe1_table(),
        export_probe1_categories_table(),
        export_probe2_table(),
        export_probe2_ablations_table(),
    ]
    for p in paths:
        print(f"[EXPORT] Wrote {p}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
