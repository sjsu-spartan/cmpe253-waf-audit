"""Parse and preprocess raw CSIC 2010 HTTP traffic files into deduplicated splits.

Dataset attribution:
    Carmen Torrano-Gimenez, Alejandro Perez-Villegas, and Gonzalo Alvarez (2010).
    "HTTP Dataset CSIC 2010." Spanish Research National Council (CSIC),
    Information Security Institute.

Outputs:
    data/csic_train.csv         (70% stratified, deduplicated on payload_text)
    data/csic_val.csv           (15% stratified, deduplicated on payload_text)
    data/csic_test.csv          (15% stratified, deduplicated on payload_text)
    data/csic_benign_test.csv   (benign subset of csic_test.csv for Probe 2)
    results/baseline_metrics.json (dataset statistics section)
"""

import json
from pathlib import Path
import re
import sys
from typing import Dict, List
from urllib.parse import urlsplit
import pandas as pd
from sklearn.model_selection import train_test_split

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT / "src"))

from waf_interface import build_http_payload  # noqa: E402

DATA_SEED = 42
RAW_DIR = PROJECT_ROOT / "data" / "raw"
DATA_DIR = PROJECT_ROOT / "data"
RESULTS_PATH = PROJECT_ROOT / "results" / "baseline_metrics.json"

REQUEST_LINE_RE = re.compile(
    r"^(GET|POST|PUT|DELETE|HEAD|OPTIONS)\s+(https?://.+?|/.*?)\s+HTTP/1\.[01]$"
)

RAW_SPECS = [
    ("normalTrafficTraining.txt", 0, "normal_train"),
    ("normalTrafficTest.txt", 0, "normal_test"),
    ("anomalousTrafficTest.txt", 1, "anomalous_test"),
]


def parse_csic_file(filepath: Path, label: int, source: str) -> List[Dict[str, object]]:
    """Parse a raw CSIC 2010 HTTP dump into structured request dictionaries."""
    if not filepath.exists():
        raise FileNotFoundError(f"Raw CSIC file not found: {filepath}")

    records: List[Dict[str, object]] = []
    current_lines: List[str] = []

    def flush_block(lines: List[str]) -> None:
        if not lines:
            return
        req_line = lines[0].rstrip("\r\n")
        match = REQUEST_LINE_RE.match(req_line)
        if not match:
            return
        method, url = match.group(1), match.group(2)

        blank_idx = None
        for idx in range(1, len(lines)):
            if lines[idx].strip() == "":
                blank_idx = idx
                break

        body = ""
        if blank_idx is not None:
            body_lines = [
                ln.rstrip("\r\n")
                for ln in lines[blank_idx + 1 :]
                if ln.strip() != ""
            ]
            if body_lines:
                body = "\n".join(body_lines).strip()

        parsed = urlsplit(url)
        endpoint = parsed.path or "/"
        query_string = parsed.query or ""
        if parsed.fragment:
            if query_string:
                query_string = f"{query_string}#{parsed.fragment}"
            else:
                endpoint = f"{endpoint}#{parsed.fragment}"
        payload_text = build_http_payload(
            method=method,
            endpoint=endpoint,
            query_string=query_string,
            body=body,
            decode=True,
        )

        records.append(
            {
                "method": method,
                "url": url,
                "endpoint": endpoint,
                "query_string": query_string,
                "body": body,
                "payload_text": payload_text,
                "label": int(label),
                "source": source,
            }
        )

    with filepath.open("r", encoding="latin-1", errors="replace") as fh:
        for line in fh:
            stripped = line.rstrip("\r\n")
            if REQUEST_LINE_RE.match(stripped):
                flush_block(current_lines)
                current_lines = [stripped]
            elif current_lines:
                current_lines.append(stripped)
        flush_block(current_lines)

    return records


def split_summary(df: pd.DataFrame) -> Dict[str, object]:
    """Compute size and class balance statistics for a split DataFrame."""
    total = int(len(df))
    benign = int((df["label"] == 0).sum())
    anomalous = int((df["label"] == 1).sum())
    return {
        "total": total,
        "benign": benign,
        "anomalous": anomalous,
        "anomalous_rate": round(anomalous / total, 6) if total > 0 else 0.0,
    }


def preprocess_csic(
    raw_dir: Path = RAW_DIR,
    data_dir: Path = DATA_DIR,
    results_path: Path = RESULTS_PATH,
) -> Dict[str, object]:
    """Parse all CSIC 2010 files, deduplicate, create stratified splits, and save CSVs."""
    all_records: List[Dict[str, object]] = []
    raw_counts: Dict[str, int] = {}

    for filename, label, source in RAW_SPECS:
        path = raw_dir / filename
        recs = parse_csic_file(path, label=label, source=source)
        raw_counts[source] = len(recs)
        all_records.extend(recs)
        print(f"[PARSE] {filename}: {len(recs):,} HTTP requests parsed (label={label})")

    df_raw = pd.DataFrame(all_records)
    raw_total = int(len(df_raw))
    raw_benign = int((df_raw["label"] == 0).sum())
    raw_anomalous = int((df_raw["label"] == 1).sum())

    # Identify and drop any payload_text appearing under both benign and anomalous labels
    label_nunique = df_raw.groupby("payload_text")["label"].nunique()
    conflicting_payloads = set(label_nunique[label_nunique > 1].index)
    conflict_rows_removed = int(df_raw["payload_text"].isin(conflicting_payloads).sum())
    df_clean = df_raw[~df_raw["payload_text"].isin(conflicting_payloads)].copy()

    # Exact record-level deduplication on canonical payload_text
    before_dedup = int(len(df_clean))
    df_dedup = df_clean.drop_duplicates(subset=["payload_text"], keep="first").reset_index(drop=True)
    exact_duplicates_removed = before_dedup - int(len(df_dedup))

    # Stratified 70% train / 15% val / 15% test split
    train_df, temp_df = train_test_split(
        df_dedup,
        test_size=0.30,
        stratify=df_dedup["label"],
        random_state=DATA_SEED,
    )
    val_df, test_df = train_test_split(
        temp_df,
        test_size=0.50,
        stratify=temp_df["label"],
        random_state=DATA_SEED,
    )

    train_df = train_df.reset_index(drop=True)
    val_df = val_df.reset_index(drop=True)
    test_df = test_df.reset_index(drop=True)

    # Zero-leakage verification across splits
    train_set = set(train_df["payload_text"])
    val_set = set(val_df["payload_text"])
    test_set = set(test_df["payload_text"])
    assert len(train_set & val_set) == 0, "Leakage detected between train and val"
    assert len(train_set & test_set) == 0, "Leakage detected between train and test"
    assert len(val_set & test_set) == 0, "Leakage detected between val and test"

    data_dir.mkdir(parents=True, exist_ok=True)
    cols = ["method", "url", "endpoint", "query_string", "body", "payload_text", "label", "source"]
    train_df[cols].to_csv(data_dir / "csic_train.csv", index=False)
    val_df[cols].to_csv(data_dir / "csic_val.csv", index=False)
    test_df[cols].to_csv(data_dir / "csic_test.csv", index=False)

    benign_test_df = test_df[test_df["label"] == 0][
        ["method", "endpoint", "query_string", "body", "payload_text"]
    ].reset_index(drop=True)
    benign_test_df.to_csv(data_dir / "csic_benign_test.csv", index=False)

    dataset_stats = {
        "data_seed": DATA_SEED,
        "raw_counts": raw_counts,
        "raw_total": raw_total,
        "raw_benign": raw_benign,
        "raw_anomalous": raw_anomalous,
        "conflicting_unique_payloads": len(conflicting_payloads),
        "conflicting_rows_removed": conflict_rows_removed,
        "exact_duplicates_removed": exact_duplicates_removed,
        "deduplicated": split_summary(df_dedup),
        "splits": {
            "train": split_summary(train_df),
            "val": split_summary(val_df),
            "test": split_summary(test_df),
        },
        "benign_test_count": int(len(benign_test_df)),
        "zero_leakage_verified": True,
    }

    results_path.parent.mkdir(parents=True, exist_ok=True)
    existing = {}
    if results_path.exists():
        try:
            existing = json.loads(results_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            existing = {}
    existing["dataset"] = dataset_stats
    results_path.write_text(json.dumps(existing, indent=2) + "\n", encoding="utf-8")

    print(
        f"[DEDUP] raw={raw_total:,} -> conflicts_removed={conflict_rows_removed:,} "
        f"-> exact_dups_removed={exact_duplicates_removed:,} -> unique={len(df_dedup):,}"
    )
    print(
        f"[SPLITS] train={len(train_df):,} | val={len(val_df):,} | "
        f"test={len(test_df):,} | benign_test={len(benign_test_df):,}"
    )
    return dataset_stats


def main() -> int:
    preprocess_csic()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
