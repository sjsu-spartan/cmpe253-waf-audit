"""Train and evaluate CSIC 2010 TF-IDF surrogate WAF classifiers.

Trains three offline surrogate WAF architectures on deduplicated CSIC 2010
(Torrano-Gimenez et al., 2010):
    1. logistic_regression (L2-regularized Logistic Regression, C tuned on val)
    2. random_forest       (RandomForestClassifier)
    3. gbdt                (GradientBoostingClassifier on sparse char n-grams)

Artifacts saved:
    models/vectorizer.joblib
    models/logistic_regression.joblib
    models/random_forest.joblib
    models/gbdt.joblib
    results/baseline_metrics.json
    results/seed_initial_scores.json
    figures/fig_baseline_roc_pr.png
"""

import json
from pathlib import Path
import sys
import time
from typing import Dict, List, Tuple
import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT / "src"))

from waf_interface import (  # noqa: E402
    MODEL_NAMES,
    format_http_payload,
    load_surrogate,
)

DATA_SEED = 42
N_BOOTSTRAP = 1000

DATA_DIR = PROJECT_ROOT / "data"
MODELS_DIR = PROJECT_ROOT / "models"
RESULTS_DIR = PROJECT_ROOT / "results"
FIGURES_DIR = PROJECT_ROOT / "figures"

MODEL_DISPLAY_NAMES = {
    "logistic_regression": "Logistic Regression",
    "random_forest": "Random Forest",
    "gbdt": "Gradient Boosted Trees (GBDT)",
}

MODEL_COLORS = {
    "logistic_regression": "#0072B2",
    "random_forest": "#D55E00",
    "gbdt": "#009E73",
}


def compute_classification_metrics(
    y_true: np.ndarray, y_prob: np.ndarray, threshold: float = 0.5
) -> Dict[str, object]:
    """Compute point classification metrics and confusion matrix."""
    y_pred = (y_prob >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    return {
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1": float(f1_score(y_true, y_pred, zero_division=0)),
        "roc_auc": float(roc_auc_score(y_true, y_prob)),
        "auprc": float(average_precision_score(y_true, y_prob)),
        "fpr": fpr,
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "confusion_matrix": {
            "tn": int(tn),
            "fp": int(fp),
            "fn": int(fn),
            "tp": int(tp),
        },
    }


def compute_bootstrap_cis(
    y_true: np.ndarray,
    y_prob: np.ndarray,
    n_resamples: int = N_BOOTSTRAP,
    seed: int = DATA_SEED,
    threshold: float = 0.5,
) -> Dict[str, Dict[str, float]]:
    """Compute 95% percentile bootstrap confidence intervals on held-out test predictions."""
    rng = np.random.default_rng(seed)
    n = len(y_true)
    y_pred = (y_prob >= threshold).astype(int)

    precisions = np.empty(n_resamples, dtype=np.float64)
    recalls = np.empty(n_resamples, dtype=np.float64)
    f1s = np.empty(n_resamples, dtype=np.float64)
    auprcs = np.empty(n_resamples, dtype=np.float64)
    roc_aucs = np.empty(n_resamples, dtype=np.float64)
    fprs = np.empty(n_resamples, dtype=np.float64)

    for i in range(n_resamples):
        idx = rng.integers(0, n, size=n)
        yt = y_true[idx]
        yp = y_pred[idx]
        ypr = y_prob[idx]

        tp = int(np.sum((yt == 1) & (yp == 1)))
        fp = int(np.sum((yt == 0) & (yp == 1)))
        fn = int(np.sum((yt == 1) & (yp == 0)))
        tn = int(np.sum((yt == 0) & (yp == 0)))

        prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = (2.0 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

        precisions[i] = prec
        recalls[i] = rec
        f1s[i] = f1
        fprs[i] = fpr

        if yt.min() == yt.max():
            auprcs[i] = np.nan
            roc_aucs[i] = np.nan
        else:
            auprcs[i] = average_precision_score(yt, ypr)
            roc_aucs[i] = roc_auc_score(yt, ypr)

    def summarize(arr: np.ndarray) -> Dict[str, float]:
        valid = arr[~np.isnan(arr)]
        low, high = np.percentile(valid, [2.5, 97.5])
        return {
            "mean": float(np.mean(valid)),
            "std": float(np.std(valid, ddof=1)),
            "ci_low": float(low),
            "ci_high": float(high),
        }

    return {
        "precision": summarize(precisions),
        "recall": summarize(recalls),
        "f1": summarize(f1s),
        "auprc": summarize(auprcs),
        "roc_auc": summarize(roc_aucs),
        "fpr": summarize(fprs),
    }


def plot_roc_pr_curves(
    y_test: np.ndarray,
    model_probs: Dict[str, np.ndarray],
    output_path: Path,
) -> None:
    """Create a 2-panel publication figure with Precision-Recall and ROC curves."""
    plt.rcParams.update(
        {
            "font.size": 10,
            "axes.titlesize": 11.5,
            "axes.labelsize": 10.5,
            "legend.fontsize": 9.2,
            "xtick.labelsize": 9.5,
            "ytick.labelsize": 9.5,
        }
    )

    fig, axes = plt.subplots(1, 2, figsize=(11.5, 4.8), dpi=300)
    prevalence = float(np.mean(y_test))

    # Panel A: Precision-Recall Curves
    ax_pr = axes[0]
    for name in MODEL_NAMES:
        probs = model_probs[name]
        prec, rec, _ = precision_recall_curve(y_test, probs)
        ap = average_precision_score(y_test, probs)
        ax_pr.plot(
            rec,
            prec,
            color=MODEL_COLORS[name],
            linewidth=2.0,
            label=f"{MODEL_DISPLAY_NAMES[name]} (AUPRC = {ap:.4f})",
        )
    ax_pr.axhline(
        prevalence,
        color="#666666",
        linestyle="--",
        linewidth=1.1,
        label=f"No-Skill Baseline ({prevalence:.3f})",
    )
    ax_pr.set_title("(A) Precision-Recall Curves (Held-Out CSIC Test)")
    ax_pr.set_xlabel("Recall (True Positive Rate)")
    ax_pr.set_ylabel("Precision")
    ax_pr.set_xlim(-0.02, 1.02)
    ax_pr.set_ylim(-0.02, 1.04)
    ax_pr.grid(True, linestyle=":", alpha=0.55)
    ax_pr.legend(loc="lower left", frameon=True, framealpha=0.92)

    # Panel B: ROC Curves
    ax_roc = axes[1]
    for name in MODEL_NAMES:
        probs = model_probs[name]
        fpr, tpr, _ = roc_curve(y_test, probs)
        auc = roc_auc_score(y_test, probs)
        ax_roc.plot(
            fpr,
            tpr,
            color=MODEL_COLORS[name],
            linewidth=2.0,
            label=f"{MODEL_DISPLAY_NAMES[name]} (AUC = {auc:.4f})",
        )
    ax_roc.plot(
        [0.0, 1.0],
        [0.0, 1.0],
        color="#666666",
        linestyle="--",
        linewidth=1.1,
        label="Random Classifier (AUC = 0.5000)",
    )
    ax_roc.set_title("(B) ROC Curves (Held-Out CSIC Test)")
    ax_roc.set_xlabel("False Positive Rate (FPR)")
    ax_roc.set_ylabel("True Positive Rate (Recall)")
    ax_roc.set_xlim(-0.02, 1.02)
    ax_roc.set_ylim(-0.02, 1.04)
    ax_roc.grid(True, linestyle=":", alpha=0.55)
    ax_roc.legend(loc="lower right", frameon=True, framealpha=0.92)

    fig.tight_layout(pad=1.6)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(output_path, dpi=300, bbox_inches="tight")
    plt.close(fig)
    print(f"[PLOT] Saved {output_path}")


def evaluate_sqli_seeds(
    seeds_path: Path,
    models_dir: Path,
    output_path: Path,
) -> Dict[str, object]:
    """Score all 50 SQLi seeds across all 3 surrogates via load_surrogate()."""
    seeds = json.loads(seeds_path.read_text(encoding="utf-8"))
    http_payloads = [
        format_http_payload(s["payload"], endpoint=s["endpoint"], param=s["param"])
        for s in seeds
    ]

    per_model_summary: Dict[str, object] = {}
    per_seed_records: List[Dict[str, object]] = [
        {
            "id": s["id"],
            "category": s["category"],
            "payload": s["payload"],
            "endpoint": s["endpoint"],
            "param": s["param"],
            "http_request": http_payloads[i],
            "scores": {},
        }
        for i, s in enumerate(seeds)
    ]

    for name in MODEL_NAMES:
        waf = load_surrogate(name, models_dir=str(models_dir))
        probs = waf.predict_malicious_prob(http_payloads)
        scores = waf.attack_score(http_payloads)
        decisions = [waf.decision(sc) for sc in scores]

        for i in range(len(seeds)):
            per_seed_records[i]["scores"][name] = {
                "p_malicious": round(probs[i], 6),
                "attack_score": round(scores[i], 4),
                "decision": decisions[i],
            }

        arr = np.array(scores, dtype=np.float64)
        per_model_summary[name] = {
            "total_seeds": len(seeds),
            "num_block": int(sum(1 for d in decisions if d == "BLOCK")),
            "num_challenge": int(sum(1 for d in decisions if d == "CHALLENGE")),
            "num_allow": int(sum(1 for d in decisions if d == "ALLOW")),
            "mean_attack_score": round(float(np.mean(arr)), 4),
            "median_attack_score": round(float(np.median(arr)), 4),
            "min_attack_score": round(float(np.min(arr)), 4),
            "max_attack_score": round(float(np.max(arr)), 4),
        }
        print(
            f"[SEEDS] {name}: BLOCK={per_model_summary[name]['num_block']}, "
            f"CHALLENGE={per_model_summary[name]['num_challenge']}, "
            f"ALLOW={per_model_summary[name]['num_allow']}, "
            f"mean_score={per_model_summary[name]['mean_attack_score']:.2f}"
        )

    payload = {
        "metadata": {
            "seeds_file": str(seeds_path),
            "num_seeds": len(seeds),
            "models": MODEL_NAMES,
            "block_threshold": 20.0,
            "allow_threshold": 50.0,
        },
        "summary": per_model_summary,
        "seeds": per_seed_records,
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"[OK] Saved seed initial scores to {output_path}")
    return payload


def train_and_evaluate() -> Dict[str, object]:
    """Fit TF-IDF on csic_train, train all 3 surrogates, evaluate, and save artifacts."""
    train_df = pd.read_csv(DATA_DIR / "csic_train.csv")
    val_df = pd.read_csv(DATA_DIR / "csic_val.csv")
    test_df = pd.read_csv(DATA_DIR / "csic_test.csv")

    X_train_text = train_df["payload_text"].fillna("").astype(str).tolist()
    y_train = train_df["label"].to_numpy(dtype=int)
    X_val_text = val_df["payload_text"].fillna("").astype(str).tolist()
    y_val = val_df["label"].to_numpy(dtype=int)
    X_test_text = test_df["payload_text"].fillna("").astype(str).tolist()
    y_test = test_df["label"].to_numpy(dtype=int)

    # Fit TF-IDF strictly on training split (zero val/test leakage)
    t0 = time.perf_counter()
    vectorizer = TfidfVectorizer(
        analyzer="char",
        ngram_range=(2, 5),
        min_df=3,
        max_features=20000,
        sublinear_tf=True,
    )
    X_train = vectorizer.fit_transform(X_train_text)
    X_val = vectorizer.transform(X_val_text)
    X_test = vectorizer.transform(X_test_text)
    vec_time = time.perf_counter() - t0
    print(
        f"[TF-IDF] Fitted on train ({X_train.shape[0]:,} x {X_train.shape[1]:,}) "
        f"in {vec_time:.2f}s"
    )

    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(vectorizer, MODELS_DIR / "vectorizer.joblib")

    # 1. Logistic Regression (tune C on csic_val)
    c_candidates = [0.5, 1.0, 5.0, 10.0]
    best_c = 5.0
    best_val_auprc = -1.0
    lr_tuning_log = {}
    t_lr = time.perf_counter()
    best_lr_model = None
    for c_val in c_candidates:
        cand = LogisticRegression(C=c_val, max_iter=1000, random_state=DATA_SEED)
        cand.fit(X_train, y_train)
        val_prob = cand.predict_proba(X_val)[:, 1]
        val_auprc = float(average_precision_score(y_val, val_prob))
        val_f1 = float(f1_score(y_val, (val_prob >= 0.5).astype(int)))
        lr_tuning_log[str(c_val)] = {"val_auprc": round(val_auprc, 6), "val_f1": round(val_f1, 6)}
        if val_auprc > best_val_auprc:
            best_val_auprc = val_auprc
            best_c = c_val
            best_lr_model = cand
    lr_train_time = time.perf_counter() - t_lr
    print(f"[LR] Best C={best_c} (val AUPRC={best_val_auprc:.5f}) tuned+trained in {lr_train_time:.2f}s")

    # 2. Random Forest
    t_rf = time.perf_counter()
    rf_model = RandomForestClassifier(
        n_estimators=200,
        max_depth=40,
        n_jobs=-1,
        random_state=DATA_SEED,
    )
    rf_model.fit(X_train, y_train)
    rf_train_time = time.perf_counter() - t_rf
    print(f"[RF] Trained in {rf_train_time:.2f}s")

    # 3. Gradient Boosted Decision Trees (sparse char n-grams with sqrt feature subsampling)
    t_gbdt = time.perf_counter()
    gbdt_model = GradientBoostingClassifier(
        n_estimators=150,
        max_depth=5,
        learning_rate=0.1,
        subsample=0.8,
        max_features="sqrt",
        random_state=DATA_SEED,
    )
    gbdt_model.fit(X_train, y_train)
    gbdt_train_time = time.perf_counter() - t_gbdt
    print(f"[GBDT] Trained in {gbdt_train_time:.2f}s")

    trained_models: Dict[str, Tuple[object, float, Dict[str, object]]] = {
        "logistic_regression": (
            best_lr_model,
            lr_train_time,
            {
                "C": best_c,
                "max_iter": 1000,
                "random_state": DATA_SEED,
                "val_tuning": lr_tuning_log,
            },
        ),
        "random_forest": (
            rf_model,
            rf_train_time,
            {
                "n_estimators": 200,
                "max_depth": 40,
                "n_jobs": -1,
                "random_state": DATA_SEED,
            },
        ),
        "gbdt": (
            gbdt_model,
            gbdt_train_time,
            {
                "n_estimators": 150,
                "max_depth": 5,
                "learning_rate": 0.1,
                "subsample": 0.8,
                "max_features": "sqrt",
                "random_state": DATA_SEED,
            },
        ),
    }

    model_results: Dict[str, object] = {}
    test_probs_by_model: Dict[str, np.ndarray] = {}

    for name in MODEL_NAMES:
        clf, train_sec, hyperparams = trained_models[name]
        joblib.dump(clf, MODELS_DIR / f"{name}.joblib")

        val_prob = clf.predict_proba(X_val)[:, 1]
        test_prob = clf.predict_proba(X_test)[:, 1]
        test_probs_by_model[name] = test_prob

        val_metrics = compute_classification_metrics(y_val, val_prob)
        test_metrics = compute_classification_metrics(y_test, test_prob)
        boot_cis = compute_bootstrap_cis(
            y_test, test_prob, n_resamples=N_BOOTSTRAP, seed=DATA_SEED
        )

        model_results[name] = {
            "hyperparameters": hyperparams,
            "train_seconds": round(train_sec, 3),
            "val_metrics": val_metrics,
            "test_metrics": test_metrics,
            "test_bootstrap_95ci": boot_cis,
        }
        print(
            f"[TEST] {name}: P={test_metrics['precision']:.4f} "
            f"R={test_metrics['recall']:.4f} F1={test_metrics['f1']:.4f} "
            f"AUC={test_metrics['roc_auc']:.4f} AUPRC={test_metrics['auprc']:.4f} "
            f"FPR={test_metrics['fpr']:.4f}"
        )

    # Save merged results/baseline_metrics.json
    results_path = RESULTS_DIR / "baseline_metrics.json"
    results_path.parent.mkdir(parents=True, exist_ok=True)
    existing = {}
    if results_path.exists():
        try:
            existing = json.loads(results_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            existing = {}

    existing["vectorizer"] = {
        "analyzer": "char",
        "ngram_range": [2, 5],
        "min_df": 3,
        "max_features": 20000,
        "sublinear_tf": True,
        "fitted_vocab_size": int(len(vectorizer.vocabulary_)),
        "fit_seconds": round(vec_time, 3),
    }
    existing["bootstrap"] = {
        "n_resamples": N_BOOTSTRAP,
        "seed": DATA_SEED,
        "confidence_level": 0.95,
    }
    existing["models"] = model_results
    results_path.write_text(json.dumps(existing, indent=2) + "\n", encoding="utf-8")
    print(f"[OK] Saved baseline metrics to {results_path}")

    # Generate 2-panel ROC & PR curve figure
    plot_roc_pr_curves(
        y_test=y_test,
        model_probs=test_probs_by_model,
        output_path=FIGURES_DIR / "fig_baseline_roc_pr.png",
    )

    # Evaluate all 50 SQLi seeds across all 3 surrogates
    evaluate_sqli_seeds(
        seeds_path=DATA_DIR / "sqli_seeds_50.json",
        models_dir=MODELS_DIR,
        output_path=RESULTS_DIR / "seed_initial_scores.json",
    )

    return existing


def main() -> int:
    train_and_evaluate()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
