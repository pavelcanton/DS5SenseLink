"""Pure-stdlib leaf IPv6 validation, escape/colon peeling, port & MAC-chain disambiguator."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable

IPV6_BODY = (
    r"(?:[0-9A-Fa-f]{0,4}:){2,8}"
    r"(?:(?:\d{1,3}\.){3}\d{1,3}(?::(?:\d{1,4}|[0-5]\d{4}|6[0-4]\d{3}|65[0-4]\d{2}|655[0-2]\d|6553[0-5]))?"
    r"|[0-9A-Fa-f]{0,4})"
)
_HEX_CHARS: frozenset[str] = frozenset("0123456789abcdefABCDEF")
_HYPHEN_MAC_TAIL_RE = re.compile(r"(?:-[0-9A-Fa-f]{2}){5}(?![0-9A-Fa-f])")
_LONG_HEX_COLON_RUN_RE = re.compile(
    r"(?:(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{2}:){9,}+[0-9A-Fa-f]{0,2}(?![0-9A-Fa-f:])"
    r"|(?:[0-9A-Fa-f]{1,4}:){16,}+[0-9A-Fa-f]{0,4})"
)


def _parse_ipv6_with_trim(addr_text: str, raw: str) -> tuple[ipaddress.IPv6Address | None, str]:
    try:
        return ipaddress.IPv6Address(addr_text), ""
    except ValueError:
        if raw.endswith(":") and not raw.endswith("::") and addr_text.endswith(":"):
            try:
                return ipaddress.IPv6Address(addr_text[:-1]), ":"
            except ValueError:
                return None, ""
        return None, ""


def _is_unicast_ipv6_lead(g0: str) -> bool:
    lo = g0.lower()
    return len(lo) == 4 and (
        lo[0] in "23" or lo[:2] in ("fc", "fd") or lo[:3] in ("fe8", "fe9", "fea", "feb")
    )


def _peel_leading_colons(raw: str, addr_text: str) -> tuple[str, str, str]:
    col_n = len(raw) - len(raw.lstrip(":"))
    if col_n == 0:
        return "", raw, addr_text
    if col_n == 1:
        return ":", raw[1:], addr_text[1:]
    rest = addr_text[col_n:]
    if "::" in rest or rest.count(":") >= 7:
        return raw[:col_n], raw[col_n:], rest
    if col_n > 2:
        return raw[: col_n - 2], raw[col_n - 2 :], addr_text[col_n - 2 :]
    return "", raw, addr_text


def _split_ipv6_port(
    addr_text: str, *, require_unicast: bool = True
) -> tuple[ipaddress.IPv6Address | None, str]:
    if ":" not in addr_text or addr_text.startswith(":"):
        return None, ""
    trail = ":" if (addr_text.endswith(":") and not addr_text.endswith("::")) else ""
    base_a = addr_text[:-1] if trail else addr_text
    rcol = base_a.rfind(":")
    if rcol == -1:
        return None, ""
    head, port_s = base_a[:rcol], base_a[rcol + 1 :]
    is_full_8 = "::" not in head and head.count(":") == 7
    is_v4_tail = "." in head
    is_port = port_s.isdigit() and 0 <= int(port_s) <= 65535
    lead_g0 = head.partition(":")[0]
    is_mcast_8 = is_full_8 and len(lead_g0) == 4 and lead_g0.lower().startswith("ff")
    is_hex_word = (
        is_full_8 and 1 <= len(port_s) <= 4 and not is_port
        and (_is_unicast_ipv6_lead(lead_g0) or is_mcast_8)
    )
    if not (is_port or is_hex_word):
        return None, ""
    if (
        is_port and require_unicast and not is_v4_tail and len(port_s) < 5
        and not (_is_unicast_ipv6_lead(lead_g0) or is_mcast_8)
    ):
        return None, ""
    fa, _ = _parse_ipv6_with_trim(head, head)
    return (fa, f":{port_s}{trail}") if fa is not None else (None, "")


def _peel_ipv6_esc(raw: str, addr_text: str, text: str, start: int) -> tuple[str, str, str]:
    if raw.startswith(":"):
        return _peel_leading_colons(raw, addr_text)
    bs, k = 0, start - 1
    while k >= 0 and text[k] == "\\":
        bs, k = bs + 1, k - 1
    if bs % 2 == 0 or raw[:1] not in ("f", "b") or len(raw) < 3:
        return "", raw, addr_text
    esc_ch, r1, a1 = raw[0], raw[1:], addr_text[1:]
    cpref, r2, a2 = _peel_leading_colons(r1, a1)
    if (
        _parse_ipv6_with_trim(a2, r2)[0] is not None
        or _split_ipv6_port(a2, require_unicast=False)[0] is not None
    ):
        return esc_ch + cpref, r2, a2
    return "", raw, addr_text


def _is_pure_2hex_chain(text: str, start: int, end: int) -> bool:
    lo, hi = start, end
    while lo > 0 and (text[lo - 1] == ":" or text[lo - 1] in _HEX_CHARS) and start - lo < 120:
        lo -= 1
    while hi < len(text) and (text[hi] == ":" or text[hi] in _HEX_CHARS) and hi - end < 120:
        hi += 1
    chain = text[lo:hi]
    if "::" in chain:
        return False
    parts = [p for p in chain.split(":") if p]
    return len(parts) >= 10 and all(len(p) == 2 for p in parts)


def _peel_mid_chain_mac(raw: str, addr_text: str, text: str, start: int) -> str | None:
    lo = start
    if start > 0 and text[start - 1] == ":":
        while lo > 0 and (text[lo - 1] == ":" or text[lo - 1] in _HEX_CHARS) and start - lo < 32:
            lo -= 1
    full_left = text[lo:start] + raw
    parts = full_left.split(":")
    if len(parts) < 8 or not all(len(p) == 2 for p in parts[:6]):
        return None
    rem_raw, cut = full_left[18:], 18 - (start - lo)
    if cut <= 0 or cut >= len(raw) or not _is_unicast_ipv6_lead(rem_raw.partition(":")[0]):
        return None
    rem_addr = addr_text[cut:]
    addr, suf = _parse_ipv6_with_trim(rem_addr, rem_raw)
    if addr is None:
        addr, suf = _split_ipv6_port(rem_addr, require_unicast=True)
    return None if addr is None else f"{raw[:cut]}<ip>{suf}"


def _has_trailing_mac_after_ipv6(text: str, start: int, end: int) -> bool:
    if (
        end >= start + 3 and end < len(text) and text[end] == "-"
        and text[end - 3] == ":" and text[end - 2] in _HEX_CHARS and text[end - 1] in _HEX_CHARS
        and _HYPHEN_MAC_TAIL_RE.match(text, end) is not None
    ):
        return True
    lo, hi = start, end
    while lo > 0 and (text[lo - 1] == ":" or text[lo - 1] in _HEX_CHARS) and start - lo < 120:
        lo -= 1
    while hi < len(text) and (text[hi] == ":" or text[hi] in _HEX_CHARS) and hi - end < 120:
        hi += 1
    chain = text[lo:hi]
    if (
        (rc := chain.rfind(":")) >= 20 and (p := chain[rc + 1 :]).isdigit()
        and int(p) <= 65535 and chain[rc - 18] == ":"
    ):
        tm_p = chain[rc - 17 : rc].split(":")
        if len(tm_p) == 6 and all(len(x) == 2 for x in tm_p):
            chain = chain[:rc]
    if len(chain) < 20 or chain[-18] != ":":
        return False
    tail_mac = chain[-17:].split(":")
    if len(tail_mac) != 6 or not all(len(p) == 2 for p in tail_mac):
        return False
    return _parse_ipv6_with_trim(chain[:-18], chain[:-18])[0] is not None


def scrub_ipv6_candidate(raw: str, addr_text: str, text: str, start: int) -> str:
    """Validate and scrub IPv6 candidate, handling \\f/\\b escapes, ports, hex labels & chains."""
    end = start + len(raw)
    if _is_pure_2hex_chain(text, start, end) or _has_trailing_mac_after_ipv6(text, start, end):
        return raw
    if (mac_split := _peel_mid_chain_mac(raw, addr_text, text, start)) is not None:
        return mac_split
    pref, raw, addr_text = _peel_ipv6_esc(raw, addr_text, text, start)
    addr, suffix = _parse_ipv6_with_trim(addr_text, raw)
    if addr is None:
        addr, suffix = _split_ipv6_port(addr_text, require_unicast=(not pref))
    if addr is None and not pref and ":" in addr_text and not addr_text.startswith(":"):
        col = addr_text.find(":")
        rem_a, rem_r = addr_text[col + 1 :], raw[col + 1 :]
        if _is_unicast_ipv6_lead(rem_a.partition(":")[0]) or rem_a.startswith("::"):
            addr, suffix = _parse_ipv6_with_trim(rem_a, rem_r)
            if addr is None:
                addr, suffix = _split_ipv6_port(rem_a, require_unicast=True)
            if addr is not None:
                pref, raw = raw[: col + 1], rem_r
    if addr is None or addr.is_loopback or addr.is_unspecified or (
        addr.ipv4_mapped is not None and addr.ipv4_mapped.is_loopback
    ):
        return pref + raw
    return f"{pref}<ip>{suffix}"


def scrub_ipv6_text(
    text: str, pat: re.Pattern[str], repl: Callable[[re.Match[str]], str]
) -> str:
    """Linear-time IPv6 scrubber skipping long colon-hex dumps without regex backtracking."""
    if _LONG_HEX_COLON_RUN_RE.search(text) is None:
        return pat.sub(repl, text)
    out: list[str] = []
    pos, n = 0, len(text)
    for m in _LONG_HEX_COLON_RUN_RE.finditer(text):
        s, e = m.start(), m.end()
        if e < n and text[e] == ":":
            e = max(s, e - 16)
        if s > pos:
            out.append(pat.sub(repl, text[pos:s]))
        out.append(text[s:e])
        pos = e
    if pos < n:
        out.append(pat.sub(repl, text[pos:]))
    return "".join(out)


__all__ = ["IPV6_BODY", "scrub_ipv6_candidate", "scrub_ipv6_text"]
