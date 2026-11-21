"""Stateful sliding-window telemetry detector for black-box WAF mutation probing.

Implements the edge telemetry defense specified in the CMPE 253 Track A audit:
1. Rolling temporal window (default W = 60.0s) with O(1) amortized deque eviction.
2. Volume threshold check (default MAX_REQ = 20 requests per window).
3. Pairwise token-set Jaccard similarity check (default J >= 0.85 across >= 5 pairs)
   triggering 'IOC: Reused Template / Mutation Probing'.
4. Dual-plane multi-signal clustering:
   - per_ip plane keyed by client_ip
   - multi_signal plane keyed by (endpoint, ja4_fingerprint) to defeat distributed
     rotating-IP proxy fuzzing.

Attribution:
- Stateful inter-query monitoring inspired by Juuti et al. (2019), PRADA.
- Evaluated against CSIC 2010 HTTP traffic (Torrano-Gimenez et al., 2010) and
  WAF-A-MoLE syntax-preserving SQLi mutations (Valenza et al., 2020).
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
import re
from typing import Deque, Dict, FrozenSet, Iterable, List, Optional, Set, Tuple
from urllib.parse import parse_qsl, unquote_plus, urlsplit


DEFAULT_JA4 = "t13d1516h2_8daaf6152771_e5627efa2ab1"
VALID_TOKENIZE_MODES = ("word", "word_and_char3", "char3")

_WORD_RE = re.compile(r"\w+", re.UNICODE)
_WS_RE = re.compile(r"\s+")
_PARAM_KEY_RE = re.compile(r"^[a-z_][a-z0-9_.\-]{0,31}$")
_HTTP_PROTO_TAIL_RE = re.compile(r"\s+HTTP/\d(?:\.\d)?$", re.IGNORECASE)
_HTTP_METHODS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}


@dataclass(frozen=True)
class TelemetryAlert:
    """Structured output returned for each inspected HTTP telemetry event."""

    triggered: bool
    reason: str
    matched_pairs: int
    max_jaccard: float
    window_count: int
    signal_plane: str
    per_ip_alert: bool = False
    multi_signal_alert: bool = False
    per_ip_matched_pairs: int = 0
    multi_signal_matched_pairs: int = 0
    per_ip_window_count: int = 0
    multi_signal_window_count: int = 0
    per_ip_max_jaccard: float = 0.0
    multi_signal_max_jaccard: float = 0.0


@dataclass(frozen=True)
class _WindowEntry:
    """Internal entry stored inside a rolling time-window deque."""

    entry_id: int
    timestamp: float
    raw_norm: str
    tokens: FrozenSet[str]


def _decode_twice(text: str) -> str:
    """Perform up to two passes of URL decoding to normalize percent-encoding."""
    once = unquote_plus(text)
    twice = unquote_plus(once)
    return twice


def parse_http_request(http_request: str) -> Tuple[str, str, str]:
    """Parse an HTTP request representation into (method, endpoint, payload_str).

    Supports all canonical formats from src/waf_interface.py as well as raw HTTP lines:
    - 'GET /path?decoded query with spaces'
    - 'GET /path?a=1 HTTP/1.1'
    - 'POST /path a=1&b=2' or 'POST /path\\na=1&b=2'
    - 'POST /path?q=1 a=1&b=2'
    - 'GET /path' (static resource with empty payload)
    - raw payload string fallback (returns endpoint '/').
    """
    raw = (http_request or "").strip()
    if not raw:
        return "GET", "/", ""

    lines = [line.strip() for line in raw.splitlines() if line.strip()]
    first_line = _HTTP_PROTO_TAIL_RE.sub("", lines[0]).strip()
    body_lines = lines[1:]

    method = "GET"
    remainder = first_line
    head_split = first_line.split(None, 1)
    if head_split and head_split[0].upper() in _HTTP_METHODS:
        method = head_split[0].upper()
        remainder = head_split[1].strip() if len(head_split) > 1 else ""
    elif not (
        first_line.startswith("/")
        or first_line.startswith("http://")
        or first_line.startswith("https://")
    ):
        # Raw payload string without HTTP framing
        return "GET", "/", raw

    if not remainder:
        return method, "/", ""

    # Locate the earliest boundary (? or whitespace) separating path from query/body
    q_idx = remainder.find("?")
    ws_match = _WS_RE.search(remainder)
    ws_idx = ws_match.start() if ws_match else -1

    if q_idx != -1 and (ws_idx == -1 or q_idx < ws_idx):
        path_part = remainder[:q_idx]
        first_payload = remainder[q_idx + 1 :].strip()
    elif ws_idx != -1:
        path_part = remainder[:ws_idx]
        first_payload = remainder[ws_idx + 1 :].strip()
    else:
        path_part = remainder
        first_payload = ""

    split = urlsplit(path_part)
    endpoint = split.path or "/"

    payload_segments: List[str] = []
    if first_payload:
        payload_segments.append(first_payload)
    if body_lines:
        non_header = [
            ln for ln in body_lines
            if not (":" in ln and "=" not in ln.split(":", 1)[0] and " " not in ln.split(":", 1)[0])
        ]
        if non_header:
            payload_segments.append("&".join(non_header))

    payload_str = "&".join(seg for seg in payload_segments if seg)
    return method, endpoint, payload_str


def _extract_char_ngrams(text: str, n: int = 3) -> Set[str]:
    """Extract character n-gram shingles from normalized whitespace-collapsed text."""
    collapsed = _WS_RE.sub(" ", text.strip())
    if not collapsed:
        return set()
    if len(collapsed) < n:
        return {f"c:{collapsed}"}
    return {f"c:{collapsed[i : i + n]}" for i in range(len(collapsed) - n + 1)}


def tokenize_request(
    http_request: str,
    mode: str = "word_and_char3",
    endpoint_override: Optional[str] = None,
) -> Tuple[str, str, FrozenSet[str]]:
    """Tokenize an HTTP request for Jaccard near-duplicate similarity analysis.

    Args:
        http_request: Raw or formatted HTTP request string.
        mode: One of 'word', 'word_and_char3', or 'char3'.
        endpoint_override: Optional explicit endpoint path.

    Returns:
        Tuple of (endpoint, normalized_raw_string, token_set).
        Requests with no query/body parameters return an empty frozenset so static
        resource GETs never trigger payload mutation alerts (while still counting
        toward the rolling volume check).
    """
    if mode not in VALID_TOKENIZE_MODES:
        raise ValueError(f"Unsupported tokenize_mode={mode!r}. Expected one of {VALID_TOKENIZE_MODES}.")

    _, parsed_endpoint, payload_str = parse_http_request(http_request)
    endpoint = endpoint_override or parsed_endpoint
    raw_norm = http_request.strip()

    if not payload_str.strip():
        return endpoint, raw_norm, frozenset()

    decoded_full = _decode_twice(payload_str).lower()
    tokens: Set[str] = set()

    # Parse key=value pairs when present so parameter names do not inflate char shingles
    pairs = parse_qsl(payload_str, keep_blank_values=True)
    if pairs and "=" in payload_str:
        keys: List[str] = []
        values: List[str] = []
        for k, v in pairs:
            k_norm = _decode_twice(k).lower().strip()
            v_norm = _decode_twice(v).lower().strip()
            if k_norm and _PARAM_KEY_RE.match(k_norm):
                keys.append(k_norm)
                if v_norm:
                    values.append(v_norm)
            else:
                if k_norm:
                    values.append(k_norm)
                if v_norm:
                    values.append(v_norm)
        values_joined = " ".join(values)
    else:
        keys = []
        values_joined = decoded_full

    if mode == "word":
        tokens.add(f"ep:{endpoint.lower()}")
        for k in keys:
            tokens.add(f"k:{k}")
        for w in _WORD_RE.findall(values_joined):
            tokens.add(f"w:{w}")
    elif mode == "word_and_char3":
        tokens.add(f"ep:{endpoint.lower()}")
        for k in keys:
            tokens.add(f"k:{k}")
        for w in _WORD_RE.findall(values_joined):
            tokens.add(f"w:{w}")
        tokens.update(_extract_char_ngrams(values_joined, n=3))
    elif mode == "char3":
        tokens.add(f"ep:{endpoint.lower()}")
        tokens.update(_extract_char_ngrams(decoded_full, n=3))

    return endpoint, raw_norm, frozenset(tokens)


def jaccard_similarity(tokens_a: FrozenSet[str], tokens_b: FrozenSet[str]) -> float:
    """Compute Jaccard similarity J(A, B) = |A & B| / |A | B| in [0.0, 1.0]."""
    if not tokens_a or not tokens_b:
        return 0.0
    union_len = len(tokens_a | tokens_b)
    if union_len == 0:
        return 0.0
    return len(tokens_a & tokens_b) / float(union_len)


class _SlidingWindowPlane:
    """Per-key sliding window maintaining incremental pairwise Jaccard counts."""

    def __init__(
        self,
        window_sec: float,
        max_req: int,
        jaccard_threshold: float,
        min_similar_pairs: int,
        ignore_exact_duplicates: bool = True,
    ) -> None:
        self.window_sec = window_sec
        self.max_req = max_req
        self.jaccard_threshold = jaccard_threshold
        self.min_similar_pairs = min_similar_pairs
        self.ignore_exact_duplicates = ignore_exact_duplicates

        self.entries: Deque[_WindowEntry] = deque()
        self._sim_adj: Dict[int, Set[int]] = {}
        self._pair_scores: Dict[int, Dict[int, float]] = {}
        self._sim_pair_count: int = 0

    def _evict_expired(self, current_ts: float) -> None:
        while self.entries and (current_ts - self.entries[0].timestamp) > self.window_sec:
            old = self.entries.popleft()
            old_id = old.entry_id
            neighbors = self._sim_adj.pop(old_id, set())
            for other_id in neighbors:
                other_set = self._sim_adj.get(other_id)
                if other_set is not None:
                    other_set.discard(old_id)
                self._sim_pair_count -= 1

            old_scores = self._pair_scores.pop(old_id, {})
            for other_id in old_scores:
                other_scores = self._pair_scores.get(other_id)
                if other_scores is not None:
                    other_scores.pop(old_id, None)

    def observe(self, entry: _WindowEntry) -> Tuple[bool, bool, bool, int, float, int]:
        """Insert a new entry and return (alert, vol_hit, sim_hit, pairs, max_j, count)."""
        self._evict_expired(entry.timestamp)

        new_id = entry.entry_id
        self._sim_adj[new_id] = set()
        self._pair_scores[new_id] = {}

        for prev in self.entries:
            if self.ignore_exact_duplicates and prev.raw_norm == entry.raw_norm:
                continue
            j_val = jaccard_similarity(prev.tokens, entry.tokens)
            if j_val > 0.0:
                self._pair_scores[new_id][prev.entry_id] = j_val
                self._pair_scores[prev.entry_id][new_id] = j_val
            if j_val >= self.jaccard_threshold:
                self._sim_adj[new_id].add(prev.entry_id)
                self._sim_adj[prev.entry_id].add(new_id)
                self._sim_pair_count += 1

        self.entries.append(entry)

        window_count = len(self.entries)
        max_j = 0.0
        for score_map in self._pair_scores.values():
            if score_map:
                local_max = max(score_map.values())
                if local_max > max_j:
                    max_j = local_max

        vol_hit = window_count > self.max_req
        sim_hit = self._sim_pair_count >= self.min_similar_pairs
        alert = vol_hit or sim_hit
        return alert, vol_hit, sim_hit, self._sim_pair_count, max_j, window_count


class StatefulTelemetryDetector:
    """Dual-plane stateful sliding-window telemetry detector.

    Tracks two rolling window planes simultaneously:
    1. 'per_ip': keyed by client_ip.
    2. 'multi_signal': keyed by (endpoint, ja4_fingerprint) to correlate rotating-IP
       proxy probing campaigns targeting the same endpoint with an automated TLS stack.
    """

    def __init__(
        self,
        window_sec: float = 60.0,
        max_req: int = 20,
        jaccard_threshold: float = 0.85,
        min_similar_pairs: int = 5,
        tokenize_mode: str = "word_and_char3",
        ignore_exact_duplicates: bool = True,
        enable_volume_on_multi_signal: bool = True,
    ) -> None:
        if window_sec <= 0:
            raise ValueError("window_sec must be positive")
        if max_req < 1:
            raise ValueError("max_req must be >= 1")
        if not (0.0 <= jaccard_threshold <= 1.0):
            raise ValueError("jaccard_threshold must lie in [0.0, 1.0]")
        if min_similar_pairs < 1:
            raise ValueError("min_similar_pairs must be >= 1")
        if tokenize_mode not in VALID_TOKENIZE_MODES:
            raise ValueError(f"Unsupported tokenize_mode={tokenize_mode!r}")

        self.window_sec = float(window_sec)
        self.max_req = int(max_req)
        self.jaccard_threshold = float(jaccard_threshold)
        self.min_similar_pairs = int(min_similar_pairs)
        self.tokenize_mode = tokenize_mode
        self.ignore_exact_duplicates = bool(ignore_exact_duplicates)
        self.enable_volume_on_multi_signal = bool(enable_volume_on_multi_signal)

        self._per_ip_planes: Dict[str, _SlidingWindowPlane] = {}
        self._multi_signal_planes: Dict[Tuple[str, str], _SlidingWindowPlane] = {}
        self._next_entry_id: int = 0

    def reset(self) -> None:
        """Clear all active sliding-window states."""
        self._per_ip_planes.clear()
        self._multi_signal_planes.clear()
        self._next_entry_id = 0

    def _new_plane(self, max_req: int) -> _SlidingWindowPlane:
        return _SlidingWindowPlane(
            window_sec=self.window_sec,
            max_req=max_req,
            jaccard_threshold=self.jaccard_threshold,
            min_similar_pairs=self.min_similar_pairs,
            ignore_exact_duplicates=self.ignore_exact_duplicates,
        )

    def observe(
        self,
        timestamp: float,
        client_ip: str,
        http_request: str,
        endpoint: Optional[str] = None,
        ja4_fingerprint: str = DEFAULT_JA4,
    ) -> TelemetryAlert:
        """Process one incoming HTTP request event and return a TelemetryAlert."""
        resolved_ep, raw_norm, tokens = tokenize_request(
            http_request=http_request,
            mode=self.tokenize_mode,
            endpoint_override=endpoint,
        )

        # Allocate distinct entry IDs for each plane so internal tables remain independent
        self._next_entry_id += 1
        ip_entry = _WindowEntry(
            entry_id=self._next_entry_id,
            timestamp=float(timestamp),
            raw_norm=raw_norm,
            tokens=tokens,
        )
        self._next_entry_id += 1
        ms_entry = _WindowEntry(
            entry_id=self._next_entry_id,
            timestamp=float(timestamp),
            raw_norm=raw_norm,
            tokens=tokens,
        )

        ip_plane = self._per_ip_planes.get(client_ip)
        if ip_plane is None:
            ip_plane = self._new_plane(max_req=self.max_req)
            self._per_ip_planes[client_ip] = ip_plane

        ms_key = (resolved_ep, ja4_fingerprint)
        ms_plane = self._multi_signal_planes.get(ms_key)
        if ms_plane is None:
            ms_max_req = self.max_req if self.enable_volume_on_multi_signal else 10**9
            ms_plane = self._new_plane(max_req=ms_max_req)
            self._multi_signal_planes[ms_key] = ms_plane

        ip_alert, ip_vol, ip_sim, ip_pairs, ip_max_j, ip_count = ip_plane.observe(ip_entry)
        ms_alert, ms_vol, ms_sim, ms_pairs, ms_max_j, ms_count = ms_plane.observe(ms_entry)

        triggered = ip_alert or ms_alert
        if ip_alert and ms_alert:
            signal_plane = "both"
        elif ip_alert:
            signal_plane = "per_ip"
        elif ms_alert:
            signal_plane = "multi_signal"
        else:
            signal_plane = "none"

        any_vol = ip_vol or ms_vol
        any_sim = ip_sim or ms_sim
        if any_vol and any_sim:
            reason = "IOC: Volume + Reused Template / Mutation Probing"
        elif any_sim:
            reason = "IOC: Reused Template / Mutation Probing"
        elif any_vol:
            reason = "IOC: Volume Threshold Exceeded"
        else:
            reason = "OK"

        matched_pairs = max(ip_pairs, ms_pairs)
        max_jaccard = max(ip_max_j, ms_max_j)
        window_count = max(ip_count, ms_count)

        return TelemetryAlert(
            triggered=triggered,
            reason=reason,
            matched_pairs=matched_pairs,
            max_jaccard=round(max_jaccard, 6),
            window_count=window_count,
            signal_plane=signal_plane,
            per_ip_alert=ip_alert,
            multi_signal_alert=ms_alert,
            per_ip_matched_pairs=ip_pairs,
            multi_signal_matched_pairs=ms_pairs,
            per_ip_window_count=ip_count,
            multi_signal_window_count=ms_count,
            per_ip_max_jaccard=round(ip_max_j, 6),
            multi_signal_max_jaccard=round(ms_max_j, 6),
        )


def evaluate_sequence_fast(
    timestamps: List[float],
    raw_norms: List[str],
    token_sets: List[FrozenSet[str]],
    window_sec: float,
    max_req: int,
    jaccard_threshold: float,
    min_similar_pairs: int,
    ignore_exact_duplicates: bool = True,
    pairwise_j: Optional[List[List[float]]] = None,
) -> Tuple[Optional[int], int]:
    """Fast single-plane sequence evaluator returning (first_alert_pos, total_alerts).

    Used by the 2D parameter sweep to evaluate precomputed pairwise Jaccard matrices
    across many (window_sec, jaccard_threshold) pairs with exact semantic equivalence
    to _SlidingWindowPlane.
    """
    n = len(timestamps)
    if n == 0:
        return None, 0

    first_alert_pos: Optional[int] = None
    total_alerts = 0
    left = 0

    # Maintain incremental similar pair count inside [left, right]
    sim_pairs = 0
    for right in range(n):
        ts_r = timestamps[right]
        # Evict expired indices from the left
        while left < right and (ts_r - timestamps[left]) > window_sec:
            # Subtract pairs between `left` and indices in (left, right)
            for k in range(left + 1, right):
                if ignore_exact_duplicates and raw_norms[left] == raw_norms[k]:
                    continue
                j_val = (
                    pairwise_j[left][k]
                    if pairwise_j is not None
                    else jaccard_similarity(token_sets[left], token_sets[k])
                )
                if j_val >= jaccard_threshold:
                    sim_pairs -= 1
            left += 1

        # Add pairs between `right` and active indices in [left, right)
        for k in range(left, right):
            if ignore_exact_duplicates and raw_norms[k] == raw_norms[right]:
                continue
            j_val = (
                pairwise_j[k][right]
                if pairwise_j is not None
                else jaccard_similarity(token_sets[k], token_sets[right])
            )
            if j_val >= jaccard_threshold:
                sim_pairs += 1

        win_count = right - left + 1
        if win_count > max_req or sim_pairs >= min_similar_pairs:
            total_alerts += 1
            if first_alert_pos is None:
                first_alert_pos = right

    return first_alert_pos, total_alerts


def precompute_pairwise_jaccard(
    token_sets: Iterable[FrozenSet[str]],
) -> List[List[float]]:
    """Precompute symmetric pairwise Jaccard similarity matrix for a request sequence."""
    toks = list(token_sets)
    n = len(toks)
    mat: List[List[float]] = [[0.0] * n for _ in range(n)]
    for i in range(n):
        ti = toks[i]
        if not ti:
            continue
        for j in range(i + 1, n):
            tj = toks[j]
            if not tj:
                continue
            val = jaccard_similarity(ti, tj)
            mat[i][j] = val
            mat[j][i] = val
    return mat
