"""Shared cached local-identity PII scrubber for core runtime modules (Layer 3)."""

from __future__ import annotations

import functools
import getpass
import os
import pathlib
import re
import socket

_ENV_ID_KEYS: tuple[str, ...] = (
    "USERNAME",
    "USER",
    "COMPUTERNAME",
    "HOSTNAME",
    "USERDOMAIN",
)
_SEP_RE = re.compile(r"([\s._-]+)")
ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?")
DISALLOWED_CTRL_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u061c\u200b\u200e\u200f\u2028-\u202e\u2066-\u2069\ud800-\udfff\ufeff]+"
)
SERIAL_KV_RE = re.compile(
    r"""(?i)(?<![A-Za-z0-9])(?:serial(?:[\s_-]?(?:no|num|number))?|s/n|sn)\s*[:=#]\s*"""
    r"""(?:"(?:\\[^\r\n]|[^"\\\r\n])*(?:"|\\?(?=\r|\n|$))"""
    r"""|'(?:\\[^\r\n]|[^'\\\r\n])*(?:'|\\?(?=\r|\n|$))|[^\s"'<>|,;)]+)"""
)
_AMBIGUOUS_ENGLISH_WORDS: frozenset[str] = frozenset(
    {
        "will", "may", "can", "mark", "bill", "pat", "art", "max", "grant", "grace",
        "hope", "joy", "rob", "ray", "don", "kit", "van", "wade", "ward", "chase",
        "clay", "dale", "dean", "drew", "ford", "gene", "gray", "grey", "jack",
        "jade", "june", "lane", "link", "long", "miles", "nick", "page", "reed",
        "rich", "rose", "ruby", "rush", "sage", "shaw", "west", "wood", "amber",
        "angel", "april", "august", "brook", "cliff", "dawn", "faith", "frank",
        "hazel", "holly", "iris", "ivory", "lance", "lily", "mason", "mercy",
        "olive", "pearl", "penny", "robin", "roman", "sandy", "stone", "storm",
        "sunny", "victor", "violet", "winter",
    }
)


@functools.lru_cache(maxsize=16)
def _identity_re(items: tuple[str, ...]) -> re.Pattern[str] | None:
    toks: set[str] = set()
    for raw in items:
        if len(c := raw.strip()) >= 2:
            toks.add(c)
        parts = _SEP_RE.split(c)
        for w in parts[::2]:
            if len(w) >= 4 or (
                len(w) >= 3
                and any(x.isalpha() for x in w)
                and any(x.isdigit() for x in w)
            ):
                toks.add(w)
        toks.update(
            p
            for i in range(0, len(parts) - 2, 2)
            if len(p := "".join(parts[i : i + 3]).strip()) >= 4
        )
    if not toks:
        return None
    alts = "|".join(re.escape(t) for t in sorted(toks, key=len, reverse=True))
    return re.compile(rf"(?i)(?<![A-Za-z0-9])(?:{alts})(?![A-Za-z0-9])")


def get_local_identity_re() -> re.Pattern[str] | None:
    """Return a cached case-insensitive regex matching local user/host identity tokens."""
    raw = [v for k in _ENV_ID_KEYS if (v := os.environ.get(k))]
    for fn in (getpass.getuser, socket.gethostname, lambda: pathlib.Path.home().name):
        try:
            if v := fn():
                raw.append(v)
        except (OSError, RuntimeError):
            continue
    return _identity_re(tuple(raw))


def scrub_local_identity(text: str, replacement: str = "<redacted>") -> str:
    """Scrub local username, hostname, domain, and home-dir basename tokens from text."""
    if not text:
        return text
    id_re = get_local_identity_re()
    if id_re is None:
        return text

    def _repl(match: re.Match[str]) -> str:
        tok = match.group(0)
        return tok if (tok.islower() and tok in _AMBIGUOUS_ENGLISH_WORDS) else replacement

    return id_re.sub(_repl, text)
