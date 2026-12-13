"""Evasion-resistant canonicalisation of HTTP request content.

Attackers hide payloads behind double URL-encoding, %uXXXX, HTML entities,
full-width Unicode, inline SQL comments and null bytes. Both the signature
engine and the ML features operate on the *decoded* form produced here, so
``%2527%2520OR%25201%253D1`` and ``' OR 1=1`` are scored the same way.
"""
from __future__ import annotations

import html
import re
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import unquote_to_bytes

_PCT_U = re.compile(r"%u([0-9a-fA-F]{4})")
_PCT = re.compile(r"%[0-9a-fA-F]{2}")
_SQL_COMMENT = re.compile(r"/\*.*?\*/", re.S)
_MYSQL_VERSIONED = re.compile(r"/\*!\d{0,5}")
_WS = re.compile(r"\s+")
_MAX_ROUNDS = 5


@dataclass
class Normalized:
    text: str                      # decoded, NFKC, lower-cased, whitespace-collapsed
    raw_decoded: str               # decoded but case/whitespace preserved (for display)
    rounds: int = 0                # how many decode passes changed the string
    flags: set[str] = field(default_factory=set)


def _decode_once(s: str) -> str:
    s = _PCT_U.sub(lambda m: chr(int(m.group(1), 16)), s)
    if _PCT.search(s):
        # percent-decode as bytes so %F3 / %C3%B3 both survive, then best-effort text
        raw = unquote_to_bytes(s)
        try:
            s = raw.decode("utf-8")
        except UnicodeDecodeError:
            s = raw.decode("latin-1")
    if "&" in s and ";" in s:
        s = html.unescape(s)
    return s


def normalize(value: str | bytes | None) -> Normalized:
    """Fully decode and canonicalise a request fragment."""
    if value is None:
        return Normalized("", "")
    if isinstance(value, bytes):
        value = value.decode("latin-1")
    flags: set[str] = set()
    current = value
    rounds = 0
    for _ in range(_MAX_ROUNDS):
        nxt = _decode_once(current)
        if nxt == current:
            break
        current = nxt
        rounds += 1
    if rounds >= 2:
        flags.add("multi_encoded")
    if "\x00" in current:
        flags.add("null_byte")
    if _MYSQL_VERSIONED.search(current) or _SQL_COMMENT.search(current):
        flags.add("comment_obfuscation")
        current_nc = _SQL_COMMENT.sub(" ", _MYSQL_VERSIONED.sub(" ", current))
    else:
        current_nc = current
    nfkc = unicodedata.normalize("NFKC", current_nc)
    if nfkc != current_nc:
        flags.add("unicode_obfuscation")
    plus_fixed = nfkc.replace("+", " ")
    text = _WS.sub(" ", plus_fixed).strip().lower()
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
