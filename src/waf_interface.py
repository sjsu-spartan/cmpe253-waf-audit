"""Shared Surrogate WAF interface for CMPE 253 Track A experiments.

Provides a unified scoring wrapper around character n-gram TF-IDF surrogate
classifiers trained on CSIC 2010 (Torrano-Gimenez et al., 2010) and maps
predicted malicious probabilities onto Cloudflare-aligned attack scores [1, 99].

Decision thresholds:
    score < 20.0        -> BLOCK (Auto-Block)
    20.0 <= score <= 50 -> CHALLENGE (Managed Challenge)
    score > 50.0        -> ALLOW (Evaded / Clean)
"""

from pathlib import Path
from typing import List, Optional
from urllib.parse import unquote_plus
import joblib
import numpy as np

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MODELS_DIR = PROJECT_ROOT / "models"

MODEL_NAMES: List[str] = ["logistic_regression", "random_forest", "gbdt"]

BLOCK_THRESHOLD: float = 20.0
ALLOW_THRESHOLD: float = 50.0


def decode_http_component(value: str) -> str:
    """URL-decode an HTTP query string or body component using latin-1 fallback."""
    if not value:
        return ""
    return unquote_plus(value, encoding="latin-1", errors="replace").strip()


def build_http_payload(
    method: str,
    endpoint: str,
    query_string: str = "",
    body: str = "",
    decode: bool = True,
) -> str:
    """Construct canonical HTTP request text used across preprocessing and inference.

    Format:
        GET /path?decoded_query
        POST /path decoded_body
        POST /path?decoded_query decoded_body
        GET /path
    """
    norm_method = (method or "GET").strip().upper()
    norm_endpoint = (endpoint or "/").strip()
    if not norm_endpoint.startswith("/"):
        norm_endpoint = "/" + norm_endpoint

    q_text = decode_http_component(query_string) if decode else (query_string or "").strip()
    b_text = decode_http_component(body) if decode else (body or "").strip()

    head = f"{norm_method} {norm_endpoint}"
    if q_text:
        head = f"{head}?{q_text}"
    if b_text:
        return f"{head} {b_text}"
    return head


def format_http_payload(
    sqli_payload: str,
    endpoint: str = "/tienda1/publico/autenticar.jsp",
    param: str = "login",
) -> str:
    """Wrap a raw SQLi string into the exact normalized HTTP request representation
    used during CSIC 2010 training.

    Preserves sqli_payload verbatim so adversarial mutations (comments, encodings,
    whitespace variants) are evaluated without unintended re-decoding.
    """
    norm_endpoint = (endpoint or "/tienda1/publico/autenticar.jsp").strip()
    if not norm_endpoint.startswith("/"):
        norm_endpoint = "/" + norm_endpoint
    norm_param = (param or "login").strip()
    return f"GET {norm_endpoint}?{norm_param}={sqli_payload}"


class SurrogateWAF:
    """Offline ML WAF surrogate exposing Cloudflare-aligned [1, 99] attack scores."""

    def __init__(self, name: str, vectorizer, model) -> None:
        self.name: str = name
        self.vectorizer = vectorizer
        self.model = model

    def predict_malicious_prob(self, payloads: List[str]) -> List[float]:
        """Return P(malicious) in [0.0, 1.0] for each HTTP request/payload string."""
        if not payloads:
            return []
        features = self.vectorizer.transform(payloads)
        probs = self.model.predict_proba(features)[:, 1]
        probs = np.clip(probs.astype(float), 0.0, 1.0)
        return [float(p) for p in probs]

    def attack_score(self, payloads: List[str]) -> List[float]:
        """Cloudflare-aligned score in [1.0, 99.0]: 1.0 = malicious, 99.0 = clean.

        Formula: 1.0 + 98.0 * (1.0 - p_malicious).
        Decision thresholds: < 20 Auto-Block, 20..50 Managed Challenge, > 50 Allow (evaded).
        """
        probs = self.predict_malicious_prob(payloads)
        scores = [float(np.clip(1.0 + 98.0 * (1.0 - p), 1.0, 99.0)) for p in probs]
        return scores

    def decision(self, score: float) -> str:
        """Return 'BLOCK' (<20), 'CHALLENGE' (20..50), or 'ALLOW' (>50)."""
        if score < BLOCK_THRESHOLD:
            return "BLOCK"
        if score <= ALLOW_THRESHOLD:
            return "CHALLENGE"
        return "ALLOW"


def load_surrogate(name: str, models_dir: Optional[str] = None) -> SurrogateWAF:
    """Load a fitted TF-IDF vectorizer and surrogate classifier from models_dir."""
    if name not in MODEL_NAMES:
        raise ValueError(f"Unknown surrogate model '{name}'. Expected one of {MODEL_NAMES}.")

    base_dir = Path(models_dir) if models_dir is not None else DEFAULT_MODELS_DIR
    vec_path = base_dir / "vectorizer.joblib"
    model_path = base_dir / f"{name}.joblib"

    if not vec_path.exists():
        raise FileNotFoundError(f"Vectorizer artifact not found at {vec_path}")
    if not model_path.exists():
        raise FileNotFoundError(f"Model artifact not found at {model_path}")

    vectorizer = joblib.load(vec_path)
    model = joblib.load(model_path)
    return SurrogateWAF(name=name, vectorizer=vectorizer, model=model)
