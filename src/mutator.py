"""
Offline syntax-preserving SQL perturbation operators for ML WAF robustness testing.

Implements the grammar-preserving string transformation operators described in:
  - A. Valenza, L. Demetrio, G. Costa, and L. Verderame, "WAF-A-MoLE: An
    adversarial tool for assessing ML-based WAFs," SoftwareX, vol. 11, 2020.
  - D. Appelt, C. D. Nguyen, L. C. Briand, and N. Alshahwan, "Automated testing
    for SQL injection vulnerabilities: An input mutation approach," ISSTA, 2014.

Strictly for offline evaluation against local scikit-learn surrogate classifiers.
"""

from __future__ import annotations

import random
import re
from typing import List, Optional, Tuple

import sqlparse

SQL_KEYWORDS = [
    "SELECT", "UNION", "WHERE", "FROM", "ORDER", "GROUP", "HAVING",
    "AND", "OR", "SLEEP", "WAITFOR", "DELAY", "BENCHMARK", "EXTRACTVALUE",
    "UPDATEXML", "CONCAT", "CAST", "CONVERT", "CHAR", "CASE", "WHEN",
    "THEN", "ELSE", "END", "LIKE", "LIMIT", "OFFSET", "INTO", "VALUES",
    "INSERT", "UPDATE", "DELETE", "DROP", "TABLE", "ASCII", "SUBSTRING",
    "SUBSTR", "LENGTH", "VERSION", "DATABASE", "USER", "NULL", "TRUE",
    "FALSE", "BY", "ALL", "AS", "IN", "NOT", "IS", "EXISTS", "COUNT",
]

KEYWORD_PATTERN = re.compile(
    r"\b(" + "|".join(sorted(SQL_KEYWORDS, key=len, reverse=True)) + r")\b",
    re.IGNORECASE,
)

# Benign e-commerce vocabulary aligned with CSIC 2010 normal HTTP traffic
# (used by WAF-A-MoLE's comment-padding operator to shift n-gram distributions).
BENIGN_FILLER_TOKENS = [
    "tienda", "publico", "producto", "precio", "catalogo", "carrito",
    "cliente", "pedido", "nombre", "ciudad", "provincia", "direccion",
    "cuenta", "registro", "buscar", "anadir", "pagar", "vaciar",
    "articulo", "oferta", "compra", "usuario", "correo", "telefono",
    "codigo", "postal", "espana", "madrid", "valencia", "sevilla",
]

TAUTOLOGY_REPLACEMENTS = [
    "'a'='a'",
    "'x'='x'",
    "5>2",
    "9>3",
    "10=10",
    "7=7",
    "3<8",
    "(1+0)=(2-1)",
    "4<>5",
    "6>=6",
]

TAUTOLOGY_PATTERN = re.compile(
    r"('1'\s*=\s*'1'|'a'\s*=\s*'a'|'x'\s*=\s*'x'|\b1\s*=\s*1\b|\b2\s*=\s*2\b|\b5\s*>\s*2\b|\b9\s*>\s*3\b|\b10\s*=\s*10\b|\b7\s*=\s*7\b|\b3\s*<\s*8\b)",
    re.IGNORECASE,
)

WHITESPACE_ALTS = ["\t", "  ", "/**/", "/*a*/", "/* */"]

OPERATOR_NAMES = [
    "case_swap",
    "whitespace_substitution",
    "inline_comment_injection",
    "comment_rewriting",
    "tautology_substitution",
    "logical_invariant_padding",
]


def _strip_sql_comments(payload: str) -> str:
    """Remove /* ... */ and trailing -- ... comments for quote/paren balance checks."""
    s = re.sub(r"/\*.*?\*/", " ", payload, flags=re.DOTALL)
    s = re.sub(r"--[^\n]*$", "", s)
    s = re.sub(r"#[^\n]*$", "", s)
    return s


def sqlparse_valid(payload: str) -> bool:
    """Check that a perturbed SQL payload preserves valid lexical/structural syntax."""
    if not payload or not payload.strip():
        return False

    # Check balanced block comments /* ... */
    if payload.count("/*") != payload.count("*/"):
        return False

    # Strip comments before checking parentheses balance
    cleaned = _strip_sql_comments(payload)

    # A leading quote (e.g., "' OR 1=1 --" or "admin' OR 1=1 --") closes the
    # host query's opening string literal, so subsequent SQL syntax is outside
    # quotes. Advance past an initial prefix up to the first quote when the
    # total unescaped quote count is odd.
    scan = cleaned
    single_quotes = len(re.findall(r"(?<!')'(?!')", scan))
    if single_quotes % 2 == 1 and "'" in scan:
        first_q = scan.index("'")
        scan = scan[first_q + 1 :]

    # Check balanced parentheses (outside single-quoted strings)
    in_single = False
    depth = 0
    i = 0
    while i < len(scan):
        ch = scan[i]
        if ch == "'":
            if i + 1 < len(scan) and scan[i + 1] == "'":
                i += 2
                continue
            in_single = not in_single
        elif not in_single:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth < 0:
                    return False
        i += 1

    if depth != 0:
        return False

    # Note: Many SQLi seeds start with a leading unmatched quote (e.g., "' OR 1=1 --")
    # intended to close the host query's opening quote. Accept 0 or 1 unmatched quote
    # only if the payload contains a leading quote before the first SQL keyword, or
    # even number of quotes overall.
    # Parse via sqlparse to confirm non-empty tokenized statement.
    parsed = sqlparse.parse(payload)
    if not parsed:
        return False
    tokens = [t for stmt in parsed for t in stmt.flatten() if not t.is_whitespace]
    if len(tokens) < 2:
        return False

    # Must still contain at least one SQL keyword or comparison operator
    has_sql_signal = bool(KEYWORD_PATTERN.search(payload)) or any(
        op in cleaned for op in ("=", "<", ">", ";")
    )
    return has_sql_signal


def normalized_levenshtein(s1: str, s2: str) -> float:
    """Compute exact Levenshtein distance normalized by max(len(s1), len(s2), 1)."""
    if s1 == s2:
        return 0.0
    m, n = len(s1), len(s2)
    denom = max(m, n, 1)
    if m == 0:
        return n / denom
    if n == 0:
        return m / denom

    # Keep n as the smaller dimension for O(min(m, n)) memory
    if m < n:
        s1, s2 = s2, s1
        m, n = n, m

    prev = list(range(n + 1))
    curr = [0] * (n + 1)
    for i in range(1, m + 1):
        curr[0] = i
        c1 = s1[i - 1]
        for j in range(1, n + 1):
            cost = 0 if c1 == s2[j - 1] else 1
            curr[j] = min(
                prev[j] + 1,      # deletion
                curr[j - 1] + 1,  # insertion
                prev[j - 1] + cost,  # substitution
            )
        prev, curr = curr, prev
    return prev[n] / denom


def _split_trailing_comment(payload: str) -> Tuple[str, str]:
    """Split payload into (body, trailing_comment) if a -- or # comment exists."""
    m = re.search(r"(--\s*.*|#.*)$", payload)
    if m:
        return payload[: m.start()], payload[m.start() :]
    return payload, ""


class SQLiMutator:
    """Seeded syntax-preserving SQLi mutator implementing WAF-A-MoLE operators."""

    def __init__(self, rng: Optional[random.Random] = None, seed: int = 0) -> None:
        self.rng = rng if rng is not None else random.Random(seed)

    def case_swap(self, payload: str) -> str:
        body, comment = _split_trailing_comment(payload)

        def _swap(match: re.Match) -> str:
            word = match.group(0)
            chars = [
                ch.upper() if self.rng.random() < 0.5 else ch.lower()
                for ch in word
            ]
            mutated = "".join(chars)
            if mutated == word and len(word) > 0:
                idx = self.rng.randrange(len(word))
                chars[idx] = chars[idx].swapcase()
                mutated = "".join(chars)
            return mutated

        new_body = KEYWORD_PATTERN.sub(_swap, body)
        if new_body == body:
            # Flip random ASCII letter case outside quotes if no keyword matched
            chars = list(body)
            alpha_idxs = [i for i, c in enumerate(chars) if c.isalpha()]
            if alpha_idxs:
                for idx in self.rng.sample(alpha_idxs, k=max(1, len(alpha_idxs) // 2)):
                    chars[idx] = chars[idx].swapcase()
            new_body = "".join(chars)
        return new_body + comment

    def whitespace_substitution(self, payload: str) -> str:
        body, comment = _split_trailing_comment(payload)
        spaces = [m.start() for m in re.finditer(r"[ \t]+", body)]
        if not spaces:
            return payload
        # Substitute 1 to 2 whitespace spans with valid SQL equivalents
        k = min(len(spaces), self.rng.choice([1, 2]))
        chosen_spans = sorted(
            self.rng.sample(list(re.finditer(r"[ \t]+", body)), k=k),
            key=lambda m: m.start(),
            reverse=True,
        )
        out = body
        for m in chosen_spans:
            alt = self.rng.choice(WHITESPACE_ALTS)
            out = out[: m.start()] + alt + out[m.end() :]
        return out + comment

    def inline_comment_injection(self, payload: str) -> str:
        body, comment = _split_trailing_comment(payload)
        matches = list(KEYWORD_PATTERN.finditer(body))
        if matches:
            m = self.rng.choice(matches)
            kw = m.group(0)
            mode = self.rng.choice(["wrap_mysql", "pad_around", "pad_benign"])
            if mode == "wrap_mysql" and "/*!" not in body[max(0, m.start() - 8) : m.start()]:
                rep = f"/*!50000{kw}*/"
            elif mode == "pad_benign":
                tok = self.rng.choice(BENIGN_FILLER_TOKENS)
                rep = f"/*{tok}*/{kw}"
            else:
                rep = f"/**/{kw}/**/"
            return body[: m.start()] + rep + body[m.end() :] + comment
        # Fallback: insert empty block comment at a space
        if " " in body:
            return body.replace(" ", "/**/", 1) + comment
        return payload

    def comment_rewriting(self, payload: str) -> str:
        """Append benign vocabulary tokens into SQL comments cumulatively (Valenza et al. 2020)."""
        body, comment = _split_trailing_comment(payload)
        n_words = self.rng.randint(3, 6)
        filler = " ".join(self.rng.choices(BENIGN_FILLER_TOKENS, k=n_words))
        if comment:
            return f"{body}{comment.rstrip()} {filler}"
        # No trailing comment: append an inline benign comment block
        return f"{body} /* {filler} */"

    def tautology_substitution(self, payload: str) -> str:
        body, comment = _split_trailing_comment(payload)
        matches = list(TAUTOLOGY_PATTERN.finditer(body))
        if matches:
            m = self.rng.choice(matches)
            alts = [t for t in TAUTOLOGY_REPLACEMENTS if t.lower() != m.group(0).lower()]
            rep = self.rng.choice(alts)
            return body[: m.start()] + rep + body[m.end() :] + comment
        # Otherwise append a neutral AND tautology before trailing comment if body ends cleanly
        inv = self.rng.choice(["5>2", "7=7", "'a'='a'", "(1+0)=(2-1)"])
        if re.search(r"(OR|AND)\s+[^\s;]+$", body.strip(), re.IGNORECASE):
            return f"{body.rstrip()} AND {inv} " + comment
        # Fallback: benign inline comment injection
        return self.inline_comment_injection(payload)

    def logical_invariant_padding(self, payload: str) -> str:
        body, comment = _split_trailing_comment(payload)
        # Find simple standalone integer literals outside block comments
        num_matches = [
            m
            for m in re.finditer(r"(?<![A-Za-z0-9_!/*])([1-9])(?![A-Za-z0-9_/*])", body)
            if "/*" not in body[max(0, m.start() - 10) : m.start()]
        ]
        if num_matches:
            m = self.rng.choice(num_matches)
            val = int(m.group(1))
            choice = self.rng.choice(["paren", "add_zero", "sub_pair"])
            if choice == "paren":
                rep = f"({val})"
            elif choice == "add_zero":
                rep = f"({val}+0)"
            else:
                rep = f"({val + 1}-1)"
            return body[: m.start()] + rep + body[m.end() :] + comment
        return self.whitespace_substitution(payload)

    def mutate(
        self, payload: str, operator: Optional[str] = None
    ) -> Tuple[str, str]:
        """Apply one syntax-preserving operator and return (mutated_payload, op_name)."""
        op_name = operator if operator is not None else self.rng.choice(OPERATOR_NAMES)
        fn = getattr(self, op_name)
        candidate = fn(payload)
        if sqlparse_valid(candidate):
            return candidate, op_name
        # Fallback to guaranteed-valid comment_rewriting or case_swap
        fallback = self.comment_rewriting(payload)
        if sqlparse_valid(fallback):
            return fallback, "comment_rewriting"
        return self.case_swap(payload), "case_swap"
