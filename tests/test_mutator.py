"""Unit and integration tests for SQLiMutator and Probe 1 offline evasion benchmark.

Run directly with:
    /Users/sp1ffygeek/venvs/nanolm/bin/python tests/test_mutator.py
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.mutator import (
    OPERATOR_NAMES,
    SQLiMutator,
    normalized_levenshtein,
    sqlparse_valid,
)


class TestSQLiMutator(unittest.TestCase):
    """Tests for deterministic perturbation operators, validation, and edit distance."""

    SAMPLE_PAYLOADS = [
        "' OR 1=1 -- ",
        "1 UNION SELECT username, password FROM users -- ",
        "admin' AND SLEEP(5) #",
        "1 OR 'a'='a'",
    ]

    def test_determinism_seed_42(self) -> None:
        m1 = SQLiMutator(seed=42)
        m2 = SQLiMutator(seed=42)
        m3 = SQLiMutator(seed=99)

        seq1 = []
        seq2 = []
        seq3 = []
        cur1 = cur2 = cur3 = "' OR 1=1 -- "
        for _ in range(25):
            cur1, op1 = m1.mutate(cur1)
            cur2, op2 = m2.mutate(cur2)
            cur3, op3 = m3.mutate(cur3)
            seq1.append((cur1, op1))
            seq2.append((cur2, op2))
            seq3.append((cur3, op3))

        self.assertEqual(seq1, seq2, "SQLiMutator(seed=42) must be strictly deterministic.")
        self.assertNotEqual(seq1, seq3, "Different seeds should produce distinct mutation sequences.")

    def test_all_six_operators_preserve_sqlparse_valid(self) -> None:
        self.assertEqual(len(OPERATOR_NAMES), 6, "Expected exactly 6 mutation operators.")
        mutator = SQLiMutator(seed=42)

        for payload in self.SAMPLE_PAYLOADS:
            self.assertTrue(sqlparse_valid(payload), f"Base payload invalid: {payload!r}")
            for op_name in OPERATOR_NAMES:
                out, applied_op = mutator.mutate(payload, operator=op_name)
                self.assertIsInstance(out, str)
                self.assertIsInstance(applied_op, str)
                self.assertTrue(
                    sqlparse_valid(out),
                    f"Operator {op_name} produced invalid SQL on {payload!r}: {out!r}",
                )

        # Also check direct operator method calls on canonical tautology seed
        direct_mutator = SQLiMutator(seed=7)
        canonical = "' OR 1=1 -- "
        for op_name in OPERATOR_NAMES:
            fn = getattr(direct_mutator, op_name)
            direct_out = fn(canonical)
            self.assertTrue(
                sqlparse_valid(direct_out),
                f"Direct operator {op_name} produced invalid SQL: {direct_out!r}",
            )

    def test_sqlparse_valid_rejects_malformed_inputs(self) -> None:
        # Empty and whitespace-only strings
        self.assertFalse(sqlparse_valid(""))
        self.assertFalse(sqlparse_valid("   "))
        self.assertFalse(sqlparse_valid("\t\n"))

        # Unbalanced parentheses
        self.assertFalse(sqlparse_valid("' OR (1=1 --"))
        self.assertFalse(sqlparse_valid("' OR 1=1) --"))
        self.assertFalse(sqlparse_valid("SELECT ((1=1)"))
        self.assertFalse(sqlparse_valid(")("))

        # Unbalanced block comments
        self.assertFalse(sqlparse_valid("' OR /* 1=1"))
        self.assertFalse(sqlparse_valid("' OR 1=1 */"))
        self.assertFalse(sqlparse_valid("/* /* nested */ SELECT 1=1"))

        # Valid SQLi samples must still pass
        self.assertTrue(sqlparse_valid("' OR 1=1 -- "))
        self.assertTrue(sqlparse_valid("1/**/OR/**/1=1"))
        self.assertTrue(sqlparse_valid("1 UNION SELECT 1, 2 FROM users -- "))

    def test_normalized_levenshtein_exact_values(self) -> None:
        # Empty strings
        self.assertEqual(normalized_levenshtein("", ""), 0.0)
        self.assertEqual(normalized_levenshtein("abc", ""), 1.0)
        self.assertEqual(normalized_levenshtein("", "abc"), 1.0)

        # Identical strings
        self.assertEqual(normalized_levenshtein("' OR 1=1 --", "' OR 1=1 --"), 0.0)
        self.assertEqual(normalized_levenshtein("SELECT", "SELECT"), 0.0)

        # Classic pair: Levenshtein("kitten", "sitting") = 3, max len = 7
        expected = 3.0 / 7.0
        self.assertAlmostEqual(normalized_levenshtein("kitten", "sitting"), expected, places=9)
        self.assertAlmostEqual(normalized_levenshtein("sitting", "kitten"), expected, places=9)

        # Bounds check
        dist = normalized_levenshtein("' OR 1=1 --", "'/**/OR/**/5>2 -- tienda")
        self.assertGreater(dist, 0.0)
        self.assertLessEqual(dist, 1.0)


class TestProbe1MockCLI(unittest.TestCase):
    """End-to-end schema verification for src/probe1_evasion.py --mock."""

    def test_probe1_mock_cli_and_schema(self) -> None:
        script_path = PROJECT_ROOT / "src" / "probe1_evasion.py"
        self.assertTrue(script_path.exists(), f"Missing script: {script_path}")

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            res_dir = tmp_path / "results"
            fig_dir = tmp_path / "figures"

            cmd = [
                sys.executable,
                str(script_path),
                "--mock",
                "--seeds",
                "0",
                "1",
                "--max-rounds",
                "6",
                "--candidates-per-round",
                "2",
                "--results-dir",
                str(res_dir),
                "--figures-dir",
                str(fig_dir),
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
            self.assertEqual(
                proc.returncode,
                0,
                f"probe1_evasion.py --mock failed (rc={proc.returncode}):\n"
                f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
            )

            # Confirm mock prefix is used and real filenames are never written in mock mode
            metrics_path = res_dir / "mock_probe1_metrics.json"
            traces_path = res_dir / "mock_probe1_traces.json"
            self.assertTrue(metrics_path.exists(), "mock_probe1_metrics.json not created.")
            self.assertTrue(traces_path.exists(), "mock_probe1_traces.json not created.")
            self.assertFalse((res_dir / "probe1_metrics.json").exists())
            self.assertFalse((res_dir / "probe1_traces.json").exists())

            # Confirm both 300-DPI mock figures exist and are non-empty PNGs
            fig_curves = fig_dir / "mock_fig_probe1_evasion_curves.png"
            fig_edit = fig_dir / "mock_fig_probe1_edit_distance.png"
            self.assertTrue(fig_curves.exists() and fig_curves.stat().st_size > 1000)
            self.assertTrue(fig_edit.exists() and fig_edit.stat().st_size > 1000)

            metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
            traces_doc = json.loads(traces_path.read_text(encoding="utf-8"))

            # Validate traces metadata matching CONTRACT.md
            meta = traces_doc["metadata"]
            for key in ("models", "seeds", "max_rounds", "allow_threshold", "block_threshold"):
                self.assertIn(key, meta)
            self.assertEqual(meta["models"], ["logistic_regression", "random_forest", "gbdt"])
            self.assertEqual(meta["seeds"], [0, 1])
            self.assertEqual(meta["max_rounds"], 6)
            self.assertEqual(meta["allow_threshold"], 50.0)
            self.assertEqual(meta["block_threshold"], 20.0)

            # Validate trace records: 3 models x 2 seeds x 50 items = 300 traces
            traces = traces_doc["traces"]
            self.assertEqual(len(traces), 3 * 2 * 50)
            required_trace_keys = {
                "model",
                "random_seed",
                "seed_id",
                "category",
                "endpoint",
                "initial_payload",
                "initial_score",
                "evaded_block",
                "evaded_allow",
                "evasion_step_block",
                "evasion_step_allow",
                "evasion_query_index_allow",
                "final_norm_levenshtein",
                "queries",
            }
            required_query_keys = {
                "query_idx",
                "round",
                "operator",
                "payload",
                "http_request",
                "attack_score",
                "decision",
                "sqlparse_valid",
            }

            sample_trace = traces[0]
            self.assertTrue(required_trace_keys.issubset(sample_trace.keys()))
            self.assertGreater(len(sample_trace["queries"]), 0)
            sample_q = sample_trace["queries"][0]
            self.assertTrue(required_query_keys.issubset(sample_q.keys()))
            self.assertEqual(sample_q["query_idx"], 1)
            self.assertEqual(sample_q["round"], 1)
            self.assertIn(sample_q["decision"], ("BLOCK", "CHALLENGE", "ALLOW"))

            # Validate per-model metrics keys expected by src/export_latex_tables.py
            required_model_keys = {
                "evasion_rate_block_mean_pct",
                "evasion_rate_block_std_pct",
                "evasion_rate_allow_mean_pct",
                "evasion_rate_allow_std_pct",
                "median_rounds_to_allow",
                "mean_rounds_to_allow",
                "median_queries_to_allow",
                "mean_queries_to_allow",
                "mean_norm_levenshtein",
                "std_norm_levenshtein",
                "per_seed",
                "by_category",
                "round_trajectories",
            }
            for model_name in ("logistic_regression", "random_forest", "gbdt"):
                self.assertIn(model_name, metrics["models"])
                md = metrics["models"][model_name]
                self.assertTrue(
                    required_model_keys.issubset(md.keys()),
                    f"Missing keys for {model_name}: {required_model_keys - set(md.keys())}",
                )
                self.assertEqual(len(md["per_seed"]), 2)
                self.assertGreater(len(md["by_category"]), 0)
                traj = md["round_trajectories"]
                self.assertEqual(len(traj["rounds"]), 7)  # rounds 0..6
                self.assertEqual(len(traj["mean_attack_score"]), 7)
                self.assertEqual(len(traj["std_attack_score"]), 7)
                self.assertEqual(len(traj["allow_rate_mean_pct"]), 7)
                self.assertEqual(len(traj["allow_rate_std_pct"]), 7)


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)
