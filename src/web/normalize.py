"""Evasion-resistant canonicalisation of HTTP request content.

Attackers hide payloads behind double URL-encoding, %uXXXX, HTML entities,
full-width Unicode, inline SQL comments, overlong UTF-8 and null bytes. Both the
signature engine and the ML features operate on the *decoded* form produced here,
so ``%2527%2520OR%25201%253D1`` and ``' OR 1=1`` are scored the same way.
"""
from __future__ import annotations

import html
import re
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import unquote_to_bytes

_PCT_U = re.compile(r"%u([0-9a-fA-F]{4})")
_PCT = re.compile(r"%[0-9a-fA-F]{2}")
_OVERLONG_UTF8 = re.compile(r"%(?:c0|c1)%[89ab][0-9a-f]|%e0%80%[89ab][0-9a-f]", re.I)
_OVERLONG_SLASH = re.compile(r"%c0%af|%e0%80%af", re.I)
_OVERLONG_DOT = re.compile(r"%c0%ae|%e0%80%ae", re.I)
_OVERLONG_BSLASH = re.compile(r"%c1%9c", re.I)
_PCT_2B = re.compile(r"%2[bB]")
_HTML_NUM_NO_SEMI = re.compile(r"&#(x[0-9a-fA-F]{1,6}|[0-9]{1,7})(?![0-9a-fA-F;])")
_MYSQL_VERSIONED_FULL = re.compile(r"/\*!\d{0,5}(.*?)\*/", re.S)
_MYSQL_VERSIONED_OPEN = re.compile(r"/\*!\d{0,5}")
_SQL_COMMENT = re.compile(r"/\*.*?\*/", re.S)
_WS = re.compile(r"\s+")
_MAX_ROUNDS = 8
_PLUS_SENTINEL = "\x1ePLUS\x1e"


@dataclass
class Normalized:
    text: str                      # decoded, NFKC, lower-cased, whitespace-collapsed
    raw_decoded: str               # decoded but case/whitespace preserved (for display)
    rounds: int = 0                # how many decode passes changed the string
    flags: set[str] = field(default_factory=set)


def _unescape_no_semi(s: str) -> str:
    def _rep(m: re.Match[str]) -> str:
        tok = m.group(1)
        try:
            cp = int(tok[1:], 16) if tok.startswith(("x", "X")) else int(tok, 10)
            if 0 <= cp <= 0x10FFFF:
                return chr(cp)
        except ValueError:
            pass
        return m.group(0)
    return _HTML_NUM_NO_SEMI.sub(_rep, s)


def _decode_once(s: str, flags: set[str]) -> str:
    s = _PCT_U.sub(lambda m: chr(int(m.group(1), 16)), s)
    if _OVERLONG_UTF8.search(s):
        flags.add("overlong_utf8")
        # Normalize common overlong path-separator encodings
        s = _OVERLONG_SLASH.sub("/", s)
        s = _OVERLONG_DOT.sub(".", s)
        s = _OVERLONG_BSLASH.sub(lambda _: "\\", s)
    if _PCT.search(s):
        # Protect literal encoded %2B so form-space conversion does not corrupt '+'
        raw = unquote_to_bytes(_PCT_2B.sub(_PLUS_SENTINEL, s))
        try:
            s = raw.decode("utf-8")
        except UnicodeDecodeError:
            s = raw.decode("latin-1")
    if "&" in s:
        if ";" in s:
            s = html.unescape(s)
        if "&#" in s:
            s = _unescape_no_semi(s)
    return s


def _strip_sql_comments(s: str, flags: set[str]) -> str:
    """Unwrap MySQL versioned comments first (preserving inner SQL) before generic /*...*/."""
    if "/*" not in s:
        return s
    had_versioned = bool(_MYSQL_VERSIONED_OPEN.search(s))
    had_comment = bool(_SQL_COMMENT.search(s))
    if not had_versioned and not had_comment:
        return s
    flags.add("comment_obfuscation")
    # 1. Complete MySQL versioned comments: UNION/*!50000SELECT*/1 -> UNION SELECT 1
    out = _MYSQL_VERSIONED_FULL.sub(lambda m: f" {m.group(1)} ", s)
    # 2. Generic inline SQL comments: remove word-splitting comments, space otherwise
    def _rep_comment(m: re.Match[str]) -> str:
        start, end = m.start(), m.end()
        prev_ch = out[start - 1] if start > 0 else " "
        next_ch = out[end] if end < len(out) else " "
        # UN/**/ION -> UNION when comment is empty/short between word chars
        if prev_ch.isalnum() and next_ch.isalnum() and len(m.group(0)) <= 6:
            return ""
        return " "
    out = _SQL_COMMENT.sub(_rep_comment, out)
    # 3. Any malformed/unclosed versioned comment prefix left over
    if _MYSQL_VERSIONED_OPEN.search(out):
        out = _MYSQL_VERSIONED_OPEN.sub(" ", out)
    return out


def normalize(value: str | bytes | None) -> Normalized:
    """Fully decode and canonicalise a request fragment."""
    if value is None:
        return Normalized("", "")
    if isinstance(value, bytes):
        value = value.decode("latin-1")
    flags: set[str] = set()
    # Convert raw unencoded '+' (form space) BEFORE decoding so %2B remains literal '+'
    current = value.replace("+", " ")
    rounds = 0
    for _ in range(_MAX_ROUNDS):
        nxt = _decode_once(current, flags)
        if nxt == current:
            break
        current = nxt
        rounds += 1
    # Restore literal '+' from %2B after all decode rounds finish
    current = current.replace(_PLUS_SENTINEL, "+")
    if rounds >= 2:
        flags.add("multi_encoded")
    if "\x00" in current:
        flags.add("null_byte")
    current_nc = _strip_sql_comments(current, flags)
    nfkc = unicodedata.normalize("NFKC", current_nc)
    if nfkc != current_nc:
        flags.add("unicode_obfuscation")
    text = _WS.sub(" ", nfkc).strip().lower()
    return Normalized(text=text, raw_decoded=current, rounds=rounds, flags=flags)


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    from math import log2
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * log2(c / n) for c in counts.values())
