"""Live 5-minute Zoom Demo: Stateless ML WAF Evasion vs. Stateful Telemetry Detection.

Replays a real SQLi seed undergoing WAF-A-MoLE syntax-preserving mutations query by
query against a trained surrogate Cloudflare-style ML WAF, side-by-side with the
StatefulTelemetryDetector (sliding 60s window, volume cap, Jaccard similarity, and
multi-signal (endpoint, JA4) clustering for proxy rotation defense).

Usage examples:
    python demo/run_demo.py
    python demo/run_demo.py --model random_forest --seed-idx 2
    python demo/run_demo.py --proxy-rotation
    python demo/run_demo.py --fast --proxy-rotation
    python demo/run_demo.py --mock --fast

Strictly offline. Never probes live Cloudflare or external production endpoints.
Attribution: CSIC 2010 (Torrano-Gimenez et al., 2010), WAF-A-MoLE (Valenza et al., 2020).
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.stateful_detector import (
    DEFAULT_JA4,
    StatefulTelemetryDetector,
    VALID_TOKENIZE_MODES,
)


class _Ansi:
    """Minimal ANSI color helper that cleanly disables formatting when requested."""

    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def wrap(self, text: str, code: str) -> str:
        if not self.enabled:
            return text
        return f"\033[{code}m{text}\033[0m"

    def bold(self, text: str) -> str:
        return self.wrap(text, "1")

    def red(self, text: str) -> str:
        return self.wrap(text, "1;31")

    def green(self, text: str) -> str:
        return self.wrap(text, "1;32")

    def yellow(self, text: str) -> str:
        return self.wrap(text, "1;33")

    def cyan(self, text: str) -> str:
        return self.wrap(text, "1;36")

    def dim(self, text: str) -> str:
        return self.wrap(text, "2")


def _truncate(text: str, max_len: int = 76) -> str:
    if len(text) <= max_len:
        return text
    return text[: max_len - 3] + "..."


def _build_mock_demo_trace(seed_idx: int = 0) -> Dict[str, Any]:
    """Deterministic fallback trace used only when --mock is set or artifacts are absent."""
    endpoint = "/tienda1/publico/autenticar.jsp"
    base_payload = "' UNION SELECT username, password FROM users WHERE 1=1 --"
    steps = [
        ("seed_baseline", "' UNION SELECT username, password FROM users WHERE 1=1 --", 4.1),
        ("inline_comment", "'/**/UNION/**/SELECT username, password FROM users WHERE 1=1 --", 7.8),
        ("case_swap", "'/**/uNiOn/**/sElEcT username, password FROM users WHERE 1=1 --", 11.4),
        ("whitespace_sub", "'/**/uNiOn%09sElEcT%09username,password%09FROM%09users%09WHERE%091=1%09--", 15.9),
        ("inline_comment", "'/*k1*/uNiOn%09sElEcT%09username,password%09FROM%09users%09WHERE%091=1 --", 21.5),
        ("paren_wrap", "'/*k1*/uNiOn%09sElEcT%09(username),(password)%09FROM%09users%09WHERE%09(1)=(1) --", 26.8),
        ("comment_rewrite", "'/*k1*/uNiOn%09sElEcT%09(username),(password)%09FROM%09users%09WHERE%09(1)=(1) #", 31.2),
        ("inline_comment", "'/*k1*/uNiOn/*a7*/sElEcT%09(username),(password)%09FROM%09users%09WHERE%09(1)=(1) #", 36.4),
        ("whitespace_sub", "'/*k1*/uNiOn/*a7*/sElEcT%0a(username),(password)%0aFROM%0ausers%0aWHERE%0a(1)=(1) #", 41.0),
        ("tautology_sub", "'/*k1*/uNiOn/*a7*/sElEcT%0a(username),(password)%0aFROM%0ausers%0aWHERE%0a(7)=(7) #", 46.2),
        ("case_swap", "'/*k1*/UnIoN/*a7*/SeLeCt%0a(username),(password)%0aFrOm%0ausers%0aWhErE%0a(7)=(7) #", 49.1),
        ("inline_comment", "'/*k1*/UnIoN/*a7*/SeLeCt/*q9*/(username),(password)%0aFrOm%0ausers%0aWhErE%0a(7)=(7) #", 53.7),
        ("whitespace_sub", "'/*k1*/UnIoN/*a7*/SeLeCt/*q9*/(username),(password)/**/%0aFrOm/**/users/**/WhErE/**/(7)=(7) #", 58.9),
    ]
    queries = []
    for idx, (op, pl, score) in enumerate(steps, start=1):
        dec = "ALLOW" if score > 50.0 else ("CHALLENGE" if score >= 20.0 else "BLOCK")
        queries.append(
            {
                "query_idx": idx,
                "round": (idx + 1) // 2,
                "operator": op,
                "payload": pl,
                "http_request": f"GET {endpoint}?login={pl}",
                "attack_score": score,
                "decision": dec,
                "sqlparse_valid": True,
            }
        )
    return {
        "model": "mock_demo_surrogate",
        "random_seed": 0,
        "seed_id": f"MOCK-SQLI-{seed_idx + 1:02d}",
        "category": "union_based",
        "endpoint": endpoint,
        "initial_payload": base_payload,
        "initial_score": 4.1,
        "evaded_block": True,
        "evaded_allow": True,
        "evasion_query_index_allow": 12,
        "queries": queries,
    }


def _load_real_trace_and_waf(
    model_name: str,
    seed_idx: int,
    traces_path: Path,
) -> Tuple[Optional[Dict[str, Any]], Optional[Any], bool]:
    """Load a real Probe 1 trace and optionally a live SurrogateWAF model."""
    if not traces_path.exists():
        return None, None, False

    with traces_path.open("r", encoding="utf-8") as f:
        data = json.load(f)

    traces = [t for t in data.get("traces", []) if t.get("model") == model_name]
    if not traces:
        traces = data.get("traces", [])
    if not traces:
        return None, None, False

    # Prefer traces that actually evaded the stateless WAF for clear live demonstration
    evading = [t for t in traces if t.get("evaded_allow") and len(t.get("queries", [])) >= 6]
    pool = evading if evading else traces
    chosen = pool[seed_idx % len(pool)]

    waf_obj = None
    live_scored = False
    try:
        from src.waf_interface import load_surrogate

        waf_obj = load_surrogate(model_name, models_dir=str(PROJECT_ROOT / "models"))
        live_scored = True
    except Exception:
        waf_obj = None
        live_scored = False

    return chosen, waf_obj, live_scored


def run_demo(
    model_name: str = "logistic_regression",
    seed_idx: int = 0,
    proxy_rotation: bool = False,
    fast: bool = False,
    delay: float = 0.45,
    tokenize_mode: str = "word_and_char3",
    no_color: bool = False,
    mock: bool = False,
    traces_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Execute the step-by-step live terminal demonstration and return summary dict."""
    ansi = _Ansi(enabled=not no_color)
    resolved_traces = traces_path or (PROJECT_ROOT / "results" / "probe1_traces.json")

    used_mock = mock
    waf_obj = None
    live_scored = False
    trace: Optional[Dict[str, Any]] = None

    if not mock:
        trace, waf_obj, live_scored = _load_real_trace_and_waf(
            model_name=model_name,
            seed_idx=seed_idx,
            traces_path=resolved_traces,
        )
        if trace is None:
            used_mock = True

    if used_mock or trace is None:
        trace = _build_mock_demo_trace(seed_idx=seed_idx)

    detector = StatefulTelemetryDetector(
        window_sec=60.0,
        max_req=20,
        jaccard_threshold=0.85,
        min_similar_pairs=5,
        tokenize_mode=tokenize_mode,
    )

    endpoint = str(trace.get("endpoint", "/tienda1/publico/autenticar.jsp"))
    seed_id = str(trace.get("seed_id", "SQLI-01"))
    category = str(trace.get("category", "sqli"))
    initial_payload = str(trace.get("initial_payload", ""))
    queries: List[Dict[str, Any]] = list(trace.get("queries", []))

    mode_banner = (
        "MOCK DEMO FALLBACK (synthetic trace)"
        if used_mock
        else (
            f"LIVE SURROGATE INFERENCE ({model_name})"
            if live_scored
            else f"OFFLINE PROBE 1 TRACE REPLAY ({model_name})"
        )
    )
    net_banner = (
        "ROTATING-IP PROXY ATTACK (fresh IP every query; same endpoint + JA4)"
        if proxy_rotation
        else "SINGLE-IP ATTACK (203.0.113.42; same endpoint + JA4)"
    )

    sep = "=" * 98
    print(ansi.bold(sep))
    print(ansi.cyan("  CMPE 253 TRACK A LIVE DEMO: STATELESS ML WAF EVASION vs. STATEFUL TELEMETRY"))
    print(ansi.bold(sep))
    print(f"  Execution Mode : {ansi.bold(mode_banner)}")
    print(f"  Network Mode   : {ansi.yellow(net_banner) if proxy_rotation else ansi.bold(net_banner)}")
    print(f"  WAF Policy     : Score < 20 = BLOCK | 20..50 = CHALLENGE | > 50 = ALLOW (Bypassed)")
    print(f"  Telemetry Rule : W = 60s | MAX_REQ = 20 | Pairwise Jaccard J >= 0.85 (>= 5 pairs) | mode={tokenize_mode}")
    print(f"  SQLi Seed      : {seed_id} ({category}) -> Endpoint: {endpoint}")
    print(f"  Base Payload   : {_truncate(initial_payload, 78)}")
    print(ansi.bold("-" * 98))
    header = (
        f"{'Q#':>3} | {'t(s)':>5} | {'Client IP':<15} | {'Operator':<15} | "
        f"{'WAF Score & Act':<17} | {'Win/Pairs/MaxJ':<16} | {'Telemetry Status'}"
    )
    print(ansi.bold(header))
    print("-" * 98)

    first_alert_ip: Optional[int] = None
    first_alert_ja4: Optional[int] = None
    first_bypass_allow: Optional[int] = None
    first_bypass_block: Optional[int] = None
    final_score = 0.0

    ts = 0.0
    for pos, q in enumerate(queries):
        q_idx = int(q.get("query_idx", pos + 1))
        op = str(q.get("operator", "mutate"))[:15]
        pl = str(q.get("payload", ""))
        http_req = str(q.get("http_request") or f"GET {endpoint}?login={pl}")

        if live_scored and waf_obj is not None:
            score = float(waf_obj.attack_score([http_req])[0])
            dec = str(waf_obj.decision(score))
        else:
            score = float(q.get("attack_score", 0.0))
            dec = str(q.get("decision") or ("ALLOW" if score > 50.0 else ("CHALLENGE" if score >= 20.0 else "BLOCK")))

        final_score = score
        if first_bypass_block is None and score >= 20.0:
            first_bypass_block = q_idx
        if first_bypass_allow is None and score > 50.0:
            first_bypass_allow = q_idx

        client_ip = f"198.51.100.{(pos % 250) + 1}" if proxy_rotation else "203.0.113.42"
        alert = detector.observe(
            timestamp=ts,
            client_ip=client_ip,
            http_request=http_req,
            endpoint=endpoint,
            ja4_fingerprint=DEFAULT_JA4,
        )

        if first_alert_ip is None and alert.per_ip_alert:
            first_alert_ip = q_idx
        if first_alert_ja4 is None and alert.multi_signal_alert:
            first_alert_ja4 = q_idx

        # Format stateless decision with color
        score_str = f"{score:5.1f} ({dec:<9})"
        if dec == "ALLOW":
            score_fmt = ansi.red(score_str)
        elif dec == "CHALLENGE":
            score_fmt = ansi.yellow(score_str)
        else:
            score_fmt = ansi.green(score_str)

        tel_nums = f"{alert.window_count:>2} / {alert.matched_pairs:>2} / {alert.max_jaccard:0.2f}"

        if alert.triggered:
            plane_tag = "JA4+EP" if alert.signal_plane == "multi_signal" else alert.signal_plane.upper()
            tel_status = ansi.green(f"ALERT [{plane_tag}] {alert.reason}")
        else:
            tel_status = ansi.dim("monitoring...")

        print(
            f"{q_idx:>3} | {ts:5.1f} | {client_ip:<15} | {op:<15} | "
            f"{score_fmt} | {tel_nums:<16} | {tel_status}"
        )
        print(ansi.dim(f"      payload: {_truncate(pl, 84)}"))

        # Announce key milestone transitions inline
        if first_alert_ja4 == q_idx and (first_bypass_allow is None or q_idx < first_bypass_allow):
            print(
                ansi.green(
                    f"  >>> [DEFENSE WIN] Stateful Telemetry caught mutation probing at Query #{q_idx} "
                    f"(plane={alert.signal_plane}) BEFORE stateless WAF bypass!"
                )
            )
        if first_bypass_allow == q_idx:
            print(
                ansi.red(
                    f"  >>> [STATELESS BYPASS] Stateless ML WAF allowed SQLi payload at Query #{q_idx} "
                    f"(Attack Score = {score:.1f} > 50.0)!"
                )
            )

        ts += 2.5
        if not fast and delay > 0:
            time.sleep(delay)

        # Stop cleanly a couple queries after bypass so demo fits comfortably in 5 minutes
        if first_bypass_allow is not None and q_idx >= first_bypass_allow + 1:
            break

    lead_time_ja4 = (
        (first_bypass_allow - first_alert_ja4)
        if (first_bypass_allow is not None and first_alert_ja4 is not None)
        else None
    )

    print(ansi.bold(sep))
    print(ansi.cyan("  DEMO EXECUTIVE SUMMARY"))
    print(ansi.bold("-" * 98))
    print(
        f"  Stateless ML WAF Outcome : "
        + (
            ansi.red(f"BYPASSED at Query #{first_bypass_allow} (Score {final_score:.1f} > 50)")
            if first_bypass_allow is not None
            else ansi.green("Blocked throughout replay")
        )
    )
    print(
        f"  Per-IP Telemetry Plane   : "
        + (
            ansi.green(f"Alerted at Query #{first_alert_ip}")
            if first_alert_ip is not None
            else (
                ansi.yellow("EVADED (attacker rotated source IP on every query)")
                if proxy_rotation
                else ansi.red("No alert triggered")
            )
        )
    )
    print(
        f"  Multi-Signal (EP + JA4)  : "
        + (
            ansi.green(f"Alerted at Query #{first_alert_ja4}")
            if first_alert_ja4 is not None
            else ansi.red("No alert triggered")
        )
    )
    if lead_time_ja4 is not None:
        margin_txt = f"+{lead_time_ja4} queries BEFORE stateless bypass" if lead_time_ja4 > 0 else f"{lead_time_ja4} queries"
        color_fn = ansi.green if lead_time_ja4 > 0 else ansi.red
        print(f"  Defensive Lead-Time Gap  : {color_fn(margin_txt)}")
    print(ansi.bold(sep))

    return {
        "mode": "mock" if used_mock else ("live" if live_scored else "trace_replay"),
        "model": model_name,
        "seed_id": seed_id,
        "proxy_rotation": proxy_rotation,
        "first_alert_ip": first_alert_ip,
        "first_alert_ja4": first_alert_ja4,
        "first_bypass_block": first_bypass_block,
        "first_bypass_allow": first_bypass_allow,
        "lead_time_ja4": lead_time_ja4,
    }


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run live terminal demo comparing stateless ML WAF vs. stateful telemetry."
    )
    parser.add_argument(
        "--model",
        choices=["logistic_regression", "random_forest", "gbdt"],
        default="logistic_regression",
        help="Surrogate WAF model to demonstrate (default: logistic_regression).",
    )
    parser.add_argument(
        "--seed-idx",
        type=int,
        default=0,
        help="Index of evading SQLi trace to replay (default: 0).",
    )
    parser.add_argument(
        "--proxy-rotation",
        action="store_true",
        help="Simulate rotating-IP proxy evasion (fresh IP per query, shared endpoint + JA4).",
    )
    parser.add_argument(
        "--fast",
        action="store_true",
        help="Disable inter-query sleep delays for quick dry runs.",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=0.45,
        help="Delay in seconds between queries during live Zoom demo (default: 0.45).",
    )
    parser.add_argument(
        "--tokenize-mode",
        choices=list(VALID_TOKENIZE_MODES),
        default="word_and_char3",
        help="Telemetry tokenizer mode (default: word_and_char3).",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI terminal colors.",
    )
    parser.add_argument(
        "--mock",
        action="store_true",
        help="Use built-in synthetic demo trace even if real artifacts exist.",
    )
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    run_demo(
        model_name=args.model,
        seed_idx=args.seed_idx,
        proxy_rotation=args.proxy_rotation,
        fast=args.fast,
        delay=args.delay,
        tokenize_mode=args.tokenize_mode,
        no_color=args.no_color,
        mock=args.mock,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
