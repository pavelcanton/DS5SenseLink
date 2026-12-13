"""Passive Win32 iphlpapi.dll TCP/UDP table inspection helpers (100% stdlib, zero binds)."""

from __future__ import annotations

import ctypes
import functools
import socket
import sys
from ctypes import wintypes
from typing import Any

_NO_ERROR = 0
_ERROR_NOT_SUPPORTED = 50
_ERROR_INSUFFICIENT_BUFFER = 122
_ERROR_NO_DATA = 232
_AF_INET = 2
_AF_INET6 = 23
_TCP_TABLE_OWNER_PID_LISTENER = 3
_UDP_TABLE_OWNER_PID = 1
_MAX_NET_TABLE_BYTES = 64 * 1024 * 1024
_RETRY_HEADROOM_BYTES = 4096
_IPV4_ANY_ADDR = 0
_IPV4_LOOPBACK_ADDR = int.from_bytes(socket.inet_aton("127.0.0.1"), sys.byteorder)
_IPV6_LOCAL_ADDRS: frozenset[bytes] = frozenset(
    {
        b"\x00" * 16,
        b"\x00" * 15 + b"\x01",
        socket.inet_pton(socket.AF_INET6, "::ffff:127.0.0.1"),
        socket.inet_pton(socket.AF_INET6, "::ffff:0.0.0.0"),
    }
)
_LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x00000800
_ORIG_WINDLL: Any = getattr(ctypes, "WinDLL", None)


class _MibTcpRowOwnerPid(ctypes.Structure):
    _fields_ = [
        ("dwState", wintypes.DWORD),
        ("dwLocalAddr", wintypes.DWORD),
        ("dwLocalPort", wintypes.DWORD),
        ("dwRemoteAddr", wintypes.DWORD),
        ("dwRemotePort", wintypes.DWORD),
        ("dwOwningPid", wintypes.DWORD),
    ]


class _MibTcp6RowOwnerPid(ctypes.Structure):
    _fields_ = [
        ("ucLocalAddr", ctypes.c_ubyte * 16),
        ("dwLocalScopeId", wintypes.DWORD),
        ("dwLocalPort", wintypes.DWORD),
        ("ucRemoteAddr", ctypes.c_ubyte * 16),
        ("dwRemoteScopeId", wintypes.DWORD),
        ("dwRemotePort", wintypes.DWORD),
        ("dwState", wintypes.DWORD),
        ("dwOwningPid", wintypes.DWORD),
    ]


class _MibUdpRowOwnerPid(ctypes.Structure):
    _fields_ = [
        ("dwLocalAddr", wintypes.DWORD),
        ("dwLocalPort", wintypes.DWORD),
        ("dwOwningPid", wintypes.DWORD),
    ]


class _MibUdp6RowOwnerPid(ctypes.Structure):
    _fields_ = [
        ("ucLocalAddr", ctypes.c_ubyte * 16),
        ("dwLocalScopeId", wintypes.DWORD),
        ("dwLocalPort", wintypes.DWORD),
        ("dwOwningPid", wintypes.DWORD),
    ]


def _configure_iphlpapi(iphlpapi: Any) -> Any:
    sig: list[Any] = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.BOOL,
        wintypes.ULONG,
        ctypes.c_int,
        wintypes.ULONG,
    ]
    iphlpapi.GetExtendedTcpTable.argtypes = sig
    iphlpapi.GetExtendedTcpTable.restype = wintypes.DWORD
    iphlpapi.GetExtendedUdpTable.argtypes = sig
    iphlpapi.GetExtendedUdpTable.restype = wintypes.DWORD
    return iphlpapi


@functools.lru_cache(maxsize=1)
def _get_cached_iphlpapi() -> Any:
    iphlpapi = ctypes.WinDLL(
        "iphlpapi",
        use_last_error=True,
        winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32,
    )
    return _configure_iphlpapi(iphlpapi)


def _get_iphlpapi() -> Any:
    windll_cls: Any = getattr(ctypes, "WinDLL", None)
    if windll_cls is None:
        raise OSError("ctypes.WinDLL is unavailable on this platform")
    if windll_cls is _ORIG_WINDLL:
        return _get_cached_iphlpapi()
    iphlpapi = windll_cls(
        "iphlpapi",
        use_last_error=True,
        winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32,
    )
    return _configure_iphlpapi(iphlpapi)


def _is_empty_iphlpapi_result(ret: int, family: int) -> bool:
    return ret == _ERROR_NO_DATA or (family == _AF_INET6 and ret == _ERROR_NOT_SUPPORTED)


def _fetch_iphlpapi_table(
    query_fn: Any, family: int, table_class: int
) -> tuple[ctypes.Array[ctypes.c_char], int] | None:
    size = wintypes.DWORD(0)
    ret = int(query_fn(None, ctypes.byref(size), False, family, table_class, 0))
    if _is_empty_iphlpapi_result(ret, family):
        return (ctypes.create_string_buffer(4), 4)
    if ret not in (_NO_ERROR, _ERROR_INSUFFICIENT_BUFFER) or not (
        4 <= size.value <= _MAX_NET_TABLE_BYTES
    ):
        return None
    buf = ctypes.create_string_buffer(size.value)
    for _ in range(3):
        ret = int(query_fn(buf, ctypes.byref(size), False, family, table_class, 0))
        if _is_empty_iphlpapi_result(ret, family):
            return (ctypes.create_string_buffer(4), 4)
        if ret == _NO_ERROR:
            valid_bytes = min(len(buf), int(size.value))
            return (buf, valid_bytes) if valid_bytes >= 4 else None
        if ret == _ERROR_INSUFFICIENT_BUFFER and 4 <= size.value <= _MAX_NET_TABLE_BYTES:
            alloc_size = min(int(size.value) + _RETRY_HEADROOM_BYTES, _MAX_NET_TABLE_BYTES)
            size = wintypes.DWORD(alloc_size)
            buf = ctypes.create_string_buffer(alloc_size)
            continue
        return None
    return None


def _try_query_windows_tcp_listener_ports(
    family: int, *, iphlpapi: Any | None = None
) -> set[int] | None:
    """Passively read local listening TCP ports; return None if query fails or unsupported."""
    if family not in (_AF_INET, _AF_INET6):
        return None
    if iphlpapi is None and sys.platform != "win32":
        return None
    dll = iphlpapi if iphlpapi is not None else _get_iphlpapi()
    fetched = _fetch_iphlpapi_table(dll.GetExtendedTcpTable, family, _TCP_TABLE_OWNER_PID_LISTENER)
    if fetched is None:
        return None
    buf, valid_bytes = fetched
    row_cls: type[ctypes.Structure] = (
        _MibTcp6RowOwnerPid if family == _AF_INET6 else _MibTcpRowOwnerPid
    )
    row_size = ctypes.sizeof(row_cls)
    num_entries = int(wintypes.DWORD.from_buffer(buf, 0).value)
    max_entries = max(0, (valid_bytes - 4) // row_size)
    if num_entries > max_entries:
        return None
    ports: set[int] = set()
    for idx in range(num_entries):
        off = 4 + idx * row_size
        if family == _AF_INET6:
            raw_port = int(_MibTcp6RowOwnerPid.from_buffer(buf, off).dwLocalPort) & 0xFFFF
        else:
            raw_port = int(_MibTcpRowOwnerPid.from_buffer(buf, off).dwLocalPort) & 0xFFFF
        port = socket.ntohs(raw_port)
        if port != 0:
            ports.add(port)
    return ports


def _query_windows_tcp_listener_ports(
    family: int, *, iphlpapi: Any | None = None
) -> set[int]:
    """Passively read local listening TCP ports from iphlpapi.dll!GetExtendedTcpTable."""
    ports = _try_query_windows_tcp_listener_ports(family, iphlpapi=iphlpapi)
    return set() if ports is None else ports


def _extract_udp_row_port(buf: ctypes.Array[ctypes.c_char], off: int, family: int) -> int:
    if family == _AF_INET6:
        row6 = _MibUdp6RowOwnerPid.from_buffer(buf, off)
        if bytes(row6.ucLocalAddr) in _IPV6_LOCAL_ADDRS:
            return int(socket.ntohs(int(row6.dwLocalPort) & 0xFFFF))
        return 0
    row4 = _MibUdpRowOwnerPid.from_buffer(buf, off)
    if int(row4.dwLocalAddr) in (_IPV4_ANY_ADDR, _IPV4_LOOPBACK_ADDR):
        return int(socket.ntohs(int(row4.dwLocalPort) & 0xFFFF))
    return 0


def _query_udp_family_ports(dll: Any, family: int) -> set[int] | None:
    fetched = _fetch_iphlpapi_table(dll.GetExtendedUdpTable, family, _UDP_TABLE_OWNER_PID)
    if fetched is None:
        return None
    buf, valid_bytes = fetched
    row_cls: type[ctypes.Structure] = (
        _MibUdp6RowOwnerPid if family == _AF_INET6 else _MibUdpRowOwnerPid
    )
    row_size = ctypes.sizeof(row_cls)
    num_entries = int(wintypes.DWORD.from_buffer(buf, 0).value)
    max_entries = max(0, (valid_bytes - 4) // row_size)
    if num_entries > max_entries:
        return None
    ports: set[int] = set()
    for idx in range(num_entries):
        port = _extract_udp_row_port(buf, 4 + idx * row_size, family)
        if port != 0:
            ports.add(port)
    return ports


def _query_windows_udp_loopback_bound_ports(*, iphlpapi: Any | None = None) -> set[int] | None:
    """Passively read IPv4+IPv6 loopback/any UDP ports via GetExtendedUdpTable."""
    if iphlpapi is None and sys.platform != "win32":
        return None
    dll = iphlpapi if iphlpapi is not None else _get_iphlpapi()
    v4_ports = _query_udp_family_ports(dll, _AF_INET)
    v6_ports = _query_udp_family_ports(dll, _AF_INET6)
    if v4_ports is None or v6_ports is None:
        return None
    return v4_ports | v6_ports


__all__ = [
    "_AF_INET",
    "_AF_INET6",
    "_ERROR_INSUFFICIENT_BUFFER",
    "_ERROR_NOT_SUPPORTED",
    "_ERROR_NO_DATA",
    "_IPV4_LOOPBACK_ADDR",
    "_MAX_NET_TABLE_BYTES",
    "_NO_ERROR",
    "_TCP_TABLE_OWNER_PID_LISTENER",
    "_UDP_TABLE_OWNER_PID",
    "_MibTcp6RowOwnerPid",
    "_MibTcpRowOwnerPid",
    "_MibUdp6RowOwnerPid",
    "_MibUdpRowOwnerPid",
    "_get_iphlpapi",
    "_query_windows_tcp_listener_ports",
    "_query_windows_udp_loopback_bound_ports",
    "_try_query_windows_tcp_listener_ports",
]
