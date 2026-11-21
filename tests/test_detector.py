"""Unit and integration tests for StatefulTelemetryDetector, Probe 2, and live demo.

Verifies:
  1. Exact Jaccard similarity calculations and edge cases.
  2. HTTP request parsing across GET, POST, path-only, static GET, and raw strings.
  3. Sliding-window rolling deque eviction outside window_sec.
  4. Volume cap threshold trigger (window_count > max_req).
  5. Near-duplicate similarity trigger (>= min_similar_pairs with J >= 0.85).
  6. Rotating-IP proxy defense via multi-signal (endpoint, JA4) plane.
  7. Zero false positives on diverse benign e-commerce browsing requests.
  8. Exact semantic equivalence between StatefulTelemetryDetector and fast 2D sweep evaluator.
  9. End-to-end --mock dry-run of probe2_telemetry.py and demo/run_demo.py.
"""

from __future__ import annotations

import csv
import json
import math
from pathlib import Path
import sys
import tempfile

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from demo.run_demo import run_demo
from src.probe2_telemetry import (
    JACCARD_GRID,
    WINDOW_GRID,
    run_probe2,
)
from src.stateful_detector import (
    DEFAULT_JA4,
    StatefulTelemetryDetector,
    evaluate_sequence_fast,
    jaccard_similarity,
    parse_http_request,
    precompute_pairwise_jaccard,
    tokenize_request,
)


def test_jaccard_exact_values() -> None:
    assert jaccard_similarity(frozenset(), frozenset({"a"})) == 0.0
    assert jaccard_similarity(frozenset(), frozenset()) == 0.0
    assert jaccard_similarity(frozenset({"a", "b"}), frozenset({"a", "b"})) == 1.0
    assert jaccard_similarity(frozenset({"a", "b"}), frozenset({"c", "d"})) == 0.0
    assert math.isclose(
        jaccard_similarity(frozenset({"a", "b", "c"}), frozenset({"b", "c", "d"})),
        0.5,
        rel_tol=1e-9,
    )


def test_parse_http_request_formats() -> None:
    m, ep, pl = parse_http_request("GET /tienda1/publico/autenticar.jsp?login=' OR 1=1 -- HTTP/1.1")
    assert m == "GET"
    assert ep == "/tienda1/publico/autenticar.jsp"
    assert pl == "login=' OR 1=1 --"

    m2, ep2, pl2 = parse_http_request("POST /tienda1/publico/registro.jsp modo=registro&login=alice")
    assert m2 == "POST"
    assert ep2 == "/tienda1/publico/registro.jsp"
    assert pl2 == "modo=registro&login=alice"

    m3, ep3, pl3 = parse_http_request("GET /tienda1/index.jsp")
    assert m3 == "GET"
    assert ep3 == "/tienda1/index.jsp"
    assert pl3 == ""

    _, _, toks_static = tokenize_request("GET /tienda1/index.jsp", mode="word_and_char3")
    assert len(toks_static) == 0


def test_rolling_window_eviction() -> None:
    det = StatefulTelemetryDetector(
        window_sec=10.0,
        max_req=5,
        jaccard_threshold=0.85,
        min_similar_pairs=5,
        tokenize_mode="word",
    )
    mutations = [
        "GET /tienda1/publico/autenticar.jsp?login=' OR 1=1 --",
        "GET /tienda1/publico/autenticar.jsp?login='/**/OR/**/1=1 --",
        "GET /tienda1/publico/autenticar.jsp?login=' oR 1=1 --",
        "GET /tienda1/publico/autenticar.jsp?login='%09OR%091=1 --",
        "GET /tienda1/publico/autenticar.jsp?login='/**/oR/**/1=1%20--",
        "GET /tienda1/publico/autenticar.jsp?login='/*a*/OR/**/1=1 --",
    ]
    # Space queries 15s apart (> window_sec=10s) so each evicts the previous one
    for i, req in enumerate(mutations):
        alert = det.observe(timestamp=i * 15.0, client_ip="192.0.2.10", http_request=req)
        assert not alert.triggered
        assert alert.per_ip_window_count == 1
        assert alert.matched_pairs == 0


def test_volume_cap_trigger() -> None:
    det = StatefulTelemetryDetector(
        window_sec=60.0,
        max_req=20,
        jaccard_threshold=0.85,
        min_similar_pairs=5,
        tokenize_mode="word_and_char3",
    )
    for i in range(1, 21):
        req = f"GET /tienda1/publico/item{i}.jsp?q=uniqueval{i}xyz&tag=cat{i}"
        alert = det.observe(timestamp=float(i), client_ip="192.0.2.20", http_request=req)
        assert not alert.triggered
        assert alert.per_ip_window_count == i

    # 21st request within 60s exceeds max_req=20
    alert_21 = det.observe(
        timestamp=21.0,
        client_ip="192.0.2.20",
        http_request="GET /tienda1/publico/item21.jsp?q=uniqueval21xyz&tag=cat21",
    )
    assert alert_21.triggered
    assert alert_21.per_ip_alert
    assert "Volume" in alert_21.reason
    assert alert_21.per_ip_window_count == 21


def test_jaccard_near_duplicate_trigger() -> None:
    det = StatefulTelemetryDetector(
        window_sec=60.0,
        max_req=20,
        jaccard_threshold=0.85,
        min_similar_pairs=5,
        tokenize_mode="word_and_char3",
    )
    # 5 syntax-preserving mutations of the same SQLi seed within 12 seconds
    mutations = [
        "GET /tienda1/publico/autenticar.jsp?login=' UNION SELECT username, password FROM users WHERE 1=1 --",
        "GET /tienda1/publico/autenticar.jsp?login=' uNiOn sElEcT username, password FROM users WHERE 1=1 --",
        "GET /tienda1/publico/autenticar.jsp?login='%09UNION%09SELECT%09username,%20password%20FROM%20users%20WHERE%201=1%20--",
        "GET /tienda1/publico/autenticar.jsp?login=' UNION SELECT username, password FROM users WHERE 1=1   --",
        "GET /tienda1/publico/autenticar.jsp?login=' UnIoN SeLeCt username, password FrOm users WhErE 1=1 --",
    ]
    triggered_at = None
    last_alert = None
    for idx, req in enumerate(mutations, start=1):
        last_alert = det.observe(timestamp=idx * 2.0, client_ip="203.0.113.5", http_request=req)
        if last_alert.triggered and triggered_at is None:
            triggered_at = idx

    assert triggered_at is not None
    assert triggered_at == 4  # C(4, 2) = 6 >= 5 pairs
    assert last_alert is not None
    assert last_alert.matched_pairs >= 5
    assert last_alert.max_jaccard >= 0.85
    assert "Reused Template / Mutation Probing" in last_alert.reason


def test_rotating_ip_multi_signal_detection() -> None:
    det = StatefulTelemetryDetector(
        window_sec=60.0,
        max_req=20,
        jaccard_threshold=0.85,
        min_similar_pairs=5,
        tokenize_mode="word_and_char3",
    )
    mutations = [
        "GET /tienda1/publico/autenticar.jsp?login=' UNION SELECT username, password FROM users WHERE 1=1 --",
        "GET /tienda1/publico/autenticar.jsp?login=' uNiOn sElEcT username, password FROM users WHERE 1=1 --",
        "GET /tienda1/publico/autenticar.jsp?login='%09UNION%09SELECT%09username,%20password%20FROM%20users%20WHERE%201=1%20--",
        "GET /tienda1/publico/autenticar.jsp?login=' UnIoN SeLeCt username, password FrOm users WhErE 1=1 --",
        "GET /tienda1/publico/autenticar.jsp?login=' UNION%0aSELECT%0ausername, password FROM users WHERE 1=1 --",
    ]
    ja4_caught_at = None
    for idx, req in enumerate(mutations, start=1):
        fresh_ip = f"198.51.100.{idx}"
        alert = det.observe(
            timestamp=idx * 2.5,
            client_ip=fresh_ip,
            http_request=req,
            endpoint="/tienda1/publico/autenticar.jsp",
            ja4_fingerprint=DEFAULT_JA4,
        )
        # Per-IP plane sees only 1 request per IP and must NOT trigger
        assert not alert.per_ip_alert
        assert alert.per_ip_window_count == 1
        if alert.multi_signal_alert and ja4_caught_at is None:
            ja4_caught_at = idx
            assert alert.signal_plane == "multi_signal"
            assert "Reused Template / Mutation Probing" in alert.reason

    assert ja4_caught_at == 4


def test_benign_diverse_requests_zero_alerts() -> None:
    det = StatefulTelemetryDetector(
        window_sec=60.0,
        max_req=20,
        jaccard_threshold=0.85,
        min_similar_pairs=5,
        tokenize_mode="word_and_char3",
    )
    benign_session = [
        "GET /tienda1/index.jsp",
        "GET /tienda1/imagenes/3.gif",
        "GET /tienda1/publico/productos.jsp?categoria=vinos&pagina=1",
        "GET /tienda1/publico/caracteristicas.jsp?id=2",
        "GET /tienda1/publico/anadir.jsp?id=2&nombre=Vino+Rioja+Reserva&precio=24&cantidad=2&B1=Anadir+al+carrito",
        "GET /tienda1/publico/productos.jsp?categoria=quesos&pagina=1",
        "GET /tienda1/publico/caracteristicas.jsp?id=3",
        "GET /tienda1/publico/anadir.jsp?id=3&nombre=Queso+Manchego&precio=18&cantidad=1&B1=Anadir+al+carrito",
        "GET /tienda1/publico/productos.jsp?categoria=embutidos&pagina=2",
        "GET /tienda1/publico/anadir.jsp?id=1&nombre=Jamon+Iberico&precio=85&cantidad=1&B1=Anadir+al+carrito",
        "POST /tienda1/publico/autenticar.jsp login=maria88&pwd=secret99&B1=Entrar",
        "GET /tienda1/publico/anadir.jsp?id=4&nombre=Aceite+Oliva+Virgen&precio=15&cantidad=3&B1=Anadir+al+carrito",
        "GET /tienda1/index.jsp",
        "GET /tienda1/index.jsp",
        "GET /tienda1/publico/caracteristicas.jsp?id=2",
        "GET /tienda1/publico/caracteristicas.jsp?id=2",
        "GET /tienda1/publico/vaciar.jsp?B2=Vaciar+carrito",
    ]
    for i, req in enumerate(benign_session):
        alert = det.observe(
            timestamp=i * 3.0,
            client_ip="10.0.1.25",
            http_request=req,
            ja4_fingerprint="t13d1516h2_8daaf6152771_b0da82dd1658",
        )
        assert not alert.triggered, f"Unexpected benign alert at step {i}: {alert}"


def test_fast_sweep_matches_detector() -> None:
    reqs = [
        "GET /tienda1/publico/autenticar.jsp?login=' UNION SELECT username, password FROM users WHERE 1=1 --",
        "GET /tienda1/publico/autenticar.jsp?login='/**/UNION/**/SELECT username, password FROM users WHERE 1=1 --",
        "GET /tienda1/publico/autenticar.jsp?login=' uNiOn sElEcT username, password FROM users WHERE 1=1 --",
        "GET /tienda1/publico/autenticar.jsp?login='%09UNION%09SELECT%09username,password%09FROM%09users%09WHERE%091=1 --",
        "GET /tienda1/publico/autenticar.jsp?login=' UnIoN/**/SeLeCt username, password FROM users WHERE 2=2 --",
        "GET /tienda1/publico/autenticar.jsp?login=' UNION SELECT username, password FROM users WHERE 3=3 --",
        "GET /tienda1/publico/autenticar.jsp?login=' UNION%0aSELECT username, password FROM users WHERE 1=1 --",
    ]
    timestamps = [0.0, 4.0, 9.0, 22.0, 25.0, 28.0, 31.0]
    raw_norms = []
    tok_sets = []
    for r in reqs:
        _, rn, toks = tokenize_request(r, mode="word_and_char3")
        raw_norms.append(rn)
        tok_sets.append(toks)
    pw_j = precompute_pairwise_jaccard(tok_sets)

    for w_sec in (15.0, 30.0, 60.0):
        for j_thr in (0.70, 0.80, 0.85, 0.90):
            det = StatefulTelemetryDetector(
                window_sec=w_sec,
                max_req=20,
                jaccard_threshold=j_thr,
                min_similar_pairs=5,
                tokenize_mode="word_and_char3",
            )
            det_first = None
            det_total = 0
            for idx, (ts, r) in enumerate(zip(timestamps, reqs)):
                a = det.observe(timestamp=ts, client_ip="203.0.113.9", http_request=r)
                if a.per_ip_alert:
                    det_total += 1
                    if det_first is None:
                        det_first = idx

            fast_first, fast_total = evaluate_sequence_fast(
                timestamps=timestamps,
                raw_norms=raw_norms,
                token_sets=tok_sets,
                window_sec=w_sec,
                max_req=20,
                jaccard_threshold=j_thr,
                min_similar_pairs=5,
                ignore_exact_duplicates=True,
                pairwise_j=pw_j,
            )
            assert fast_first == det_first, f"Mismatch first alert for W={w_sec}, J={j_thr}: {fast_first} vs {det_first}"
            assert fast_total == det_total, f"Mismatch total alerts for W={w_sec}, J={j_thr}: {fast_total} vs {det_total}"


def test_probe2_mock_dry_run_and_demo() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        metrics_out = tmp / "mock_probe2_metrics.json"
        sweep_out = tmp / "mock_probe2_sweep.csv"
        fig_lead = tmp / "mock_fig_probe2_lead_time.png"
        fig_sweep = tmp / "mock_fig_probe2_param_sweep.png"

        metrics = run_probe2(
            traces_path=tmp / "unused.json",
            benign_csv_path=tmp / "unused.csv",
            metrics_out=metrics_out,
            sweep_csv_out=sweep_out,
            lead_time_fig_out=fig_lead,
            sweep_fig_out=fig_sweep,
            mock=True,
            n_benign_sessions=100,
        )

        assert metrics_out.exists() and metrics_out.stat().st_size > 100
        assert sweep_out.exists() and sweep_out.stat().st_size > 100
        assert fig_lead.exists() and fig_lead.stat().st_size > 5000
        assert fig_sweep.exists() and fig_sweep.stat().st_size > 5000

        loaded = json.loads(metrics_out.read_text(encoding="utf-8"))
        assert loaded["metadata"]["mode"] == "mock"
        assert "benchmark_a_standard_pacing" in loaded
        assert "benchmark_a_low_and_slow_pacing" in loaded
        assert "benchmark_b_benign_fpr" in loaded
        assert "tokenizer_ablation" in loaded
        assert set(loaded["tokenizer_ablation"].keys()) == {"word", "word_and_char3", "char3"}

        # Rotating-IP per-IP plane should catch 0%, while multi-signal JA4 plane catches campaigns
        std_o = loaded["benchmark_a_standard_pacing"]["overall"]
        assert std_o["caught_before_evasion_pct_ip_rotating"] == 0.0
        assert std_o["caught_before_evasion_pct_ja4_rotating"] > 0.0
        assert loaded["benchmark_b_benign_fpr"]["request_fpr_pct_per_ip"] < 0.1

        with sweep_out.open("r", encoding="utf-8") as f:
            rows = list(csv.DictReader(f))
        assert len(rows) == len(WINDOW_GRID) * len(JACCARD_GRID)

        # Also verify live demo runs cleanly in mock + proxy-rotation + fast mode
        demo_res = run_demo(proxy_rotation=True, fast=True, no_color=True, mock=True)
        assert demo_res["first_alert_ip"] is None
        assert demo_res["first_alert_ja4"] is not None
        assert demo_res["first_bypass_allow"] is not None
        assert demo_res["lead_time_ja4"] is not None and demo_res["lead_time_ja4"] > 0


def _run_all() -> None:
    tests = [
        test_jaccard_exact_values,
        test_parse_http_request_formats,
        test_rolling_window_eviction,
        test_volume_cap_trigger,
        test_jaccard_near_duplicate_trigger,
        test_rotating_ip_multi_signal_detection,
        test_benign_diverse_requests_zero_alerts,
        test_fast_sweep_matches_detector,
        test_probe2_mock_dry_run_and_demo,
    ]
    for fn in tests:
        fn()
        print(f"PASS: {fn.__name__}")
    print(f"ALL {len(tests)} TESTS PASSED.")


if __name__ == "__main__":
    _run_all()
