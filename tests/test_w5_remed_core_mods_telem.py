"""Wave 5 remediation branch-coverage & mutation-killer tests for core mods & telemetry.

Covers missed branches across:
- mods/_installer_overlap.py
- mods/_installer_update_tx.py
- telemetry/dsu_server.py
- mods/downloader.py
- mods/_dsx_transport.py
- telemetry/receivers.py
- mods/_installer_archive.py
Plus exact mutation killers for mods/_http_safe.py and protocol/reports.py.
"""

from __future__ import annotations

import _winapi
import asyncio
import contextlib
import ctypes
import hashlib
import io
import ipaddress
import json
import os
import pathlib
import socket
import struct
import threading
import time
import uuid
import zipfile
import zlib
from collections.abc import Callable, Sequence
from typing import Any, cast

import pytest
from aiohttp.abc import AbstractResolver, ResolveResult

from dualsense_bridge.mods._dsx_transport import (
    _MAX_PENDING_DATAGRAM_BYTES,
    _CrossLoopGate,
    _DsxDatagramProtocol,
    _GateWaiter,
    _teardown_foreign_loop,
    _teardown_same_loop,
    cancel_loop_task,
    cancel_stale_task,
    teardown_transport,
)
from dualsense_bridge.mods._dsx_transport import (
    _close_raw_socket as dsx_close_raw_socket,
)
from dualsense_bridge.mods._http_safe import (
    HttpResponseData,
    _SafeIpResolver,
    _validate_positive_int,
    _validate_positive_timeout,
    is_global_ip_address,
)
from dualsense_bridge.mods._installer_archive import (
    _clean_short_tag,
    _copy_staged_zip_atomic_impl,
    _extract_leaf_label,
    _extract_members_atomic_impl,
    _handoff_overlapping_uninstall_locked,
    _list_installed_manifests_impl,
    _rollback_changes,
    _validate_stage_manifest_meta,
    inspect_zip_members,
)
from dualsense_bridge.mods._installer_overlap import (
    OverlapHandoffPlan,
    _collect_handoff_entries,
    _compute_planned_created_files,
    _find_zip_cd_offset,
    _PeerModState,
    _plan_created_handoff,
    _resolve_peer_files_root,
    _rollback_handoff_commit,
    _stage_handoff_backup_copies,
    _str_list_field,
    _unlink_stale_handoff_backups,
    _validate_relpath_syntax,
    _verify_rel_no_symlink,
    collect_preserved_backup_rels,
    commit_overlapping_uninstall_plan,
    manifest_order_key,
    plan_overlapping_uninstall_locked,
    prepare_install_backup_dir_locked,
    restore_unreferenced_preserved,
    verify_orphan_backup_affinity_locked,
)
from dualsense_bridge.mods._installer_paths import _MAX_ZIP_COMPONENT_LEN, _MAX_ZIP_PATH_DEPTH
from dualsense_bridge.mods._installer_update_tx import (
    _abort_download_phase_locked,
    _await_worker_or_drain,
    _cleanup_v2_pending_created_files,
    _drain_future,
    _parse_tx_dir_hint,
    _prepare_download_phase_locked,
    _record_swap_ctx,
    _recover_failed_update_tx,
    _recover_single_orphan_tx,
    _remove_live_commit_marker,
    _restore_peer_snapshots_locked,
    _rollback_live_v2_state_locked,
    _safe_manifest_ts,
    _shielded_abort_download,
    _snapshot_and_swap_v1_locked,
    _swap_uninstall_prepared_tx_locked,
    _UpdateTxContext,
    assert_auto_updatable,
    execute_atomic_reinstall_staged_zip,
    install_bundle_atomic,
    restore_update_snapshot_locked,
    rollback_game_mods,
)
from dualsense_bridge.mods.catalog import ModCatalog, ModCatalogEntry
from dualsense_bridge.mods.downloader import (
    ModDownloader,
    _clean_version_tag,
    _extract_catalog_nexus_num_id,
    _is_multifile_checksum_manifest,
    _is_primary_sidecar_checksum,
    _select_github_checksum_asset,
    _validate_nexus_api_key,
    match_nexus_mod_id_from_filename,
)
from dualsense_bridge.mods.installer import ModInstaller
from dualsense_bridge.protocol.reports import InputState, _parse_semver_prefix
from dualsense_bridge.telemetry.dsu_server import (
    DSU_MSG_PORTS_INFO,
    DSU_MSG_VERSION,
    DSU_PROTOCOL_VERSION,
    DsuMotionServer,
    _DsuDatagramProtocol,
    _validate_server_config,
    _wake_future,
    parse_dsu_client_packet,
)
from dualsense_bridge.telemetry.receivers import (
    AC_PHYSICS_MIN_LEN,
    AC_SHM_NAME,
    TelemetryManager,
    _is_task_live,
    _PersistentWin32ShmView,
    _wait_foreign_task_done,
)

# ---------------------------------------------------------------------------
# Shared mock-free helpers & lightweight protocol-conforming test doubles
# ---------------------------------------------------------------------------


def _create_junction(target: pathlib.Path, link: pathlib.Path) -> None:
    _winapi.CreateJunction(str(target), str(link))


def _remove_junction(link: pathlib.Path) -> None:
    if os.path.lexists(link):
        link.rmdir()


def _make_zip_bytes(entries: dict[str, bytes], *, comment: bytes = b"") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
        if comment:
            zf.comment = comment
    return buf.getvalue()


def _build_dsuc_packet(msg_type: int, payload: bytes, client_id: int = 0x11223344) -> bytes:
    body_len = 4 + len(payload)
    buf = bytearray(20 + len(payload))
    struct.pack_into(
        "<4sHHIII", buf, 0, b"DSUC", DSU_PROTOCOL_VERSION, body_len, 0, client_id, msg_type
    )
    buf[20:] = payload
    struct.pack_into("<I", buf, 8, zlib.crc32(buf) & 0xFFFFFFFF)
    return bytes(buf)


def _make_github_entry(
    *,
    mod_id: str = "demo_gh_mod",
    sha_pattern: str | None = None,
    page_url: str = "https://github.com/example/demo-mod",
    release_api_url: str = "https://api.github.com/repos/example/demo-mod/releases/latest",
    requires_manual_exec: bool = False,
) -> ModCatalogEntry:
    return ModCatalogEntry(
        id=mod_id, name="Demo GitHub Mod", tier="github_release", category="game_mod",
        games=("demo_game",), repo="example/demo-mod", version="1.0.0", license="MIT",
        stars=100, trust="community", bridge_mode="game_asset", asset_type="zip",
        release_api_url=release_api_url, page_url=page_url,
        sha256_asset_pattern=sha_pattern, requires_manual_exec=requires_manual_exec,
    )


class _FlipEvent(threading.Event):
    """Real Event subclass returning False for `flip_after` checks, then True."""

    def __init__(self, flip_after: int) -> None:
        super().__init__()
        self._remaining = flip_after

    def is_set(self) -> bool:
        if self._remaining > 0:
            self._remaining -= 1
            return False
        self.set()
        return True


class _StaticResolver(AbstractResolver):
    """Real AbstractResolver subclass returning preconfigured ResolveResult rows."""

    def __init__(self, rows: list[ResolveResult]) -> None:
        self._rows = rows
        self.closed = False

    async def resolve(
        self,
        host: str,
        port: int = 0,
        family: socket.AddressFamily = socket.AF_UNSPEC,
    ) -> list[ResolveResult]:
        del host, port, family
        return list(self._rows)

    async def close(self) -> None:
        self.closed = True


class _StaticFetcher:
    """Real AsyncHttpFetcher implementation serving static in-memory responses."""

    def __init__(self, responses: dict[str, HttpResponseData]) -> None:
        self._responses = responses

    async def get(
        self, url: str, *, headers: dict[str, str], max_bytes: int
    ) -> HttpResponseData:
        del headers, max_bytes
        resp = self._responses.get(url)
        if resp is None:
            return HttpResponseData(status=404, headers={}, body=b"")
        return resp


class _CaseCatalog(ModCatalog):
    """Real ModCatalog subclass exercising KeyError fallback and null nexus id branches."""

    def __init__(self, entries: Sequence[ModCatalogEntry]) -> None:
        super().__init__(entries=entries)
        self._custom_entries = list(entries)

    def get(self, mod_id: str) -> ModCatalogEntry:
        if not mod_id.strip():
            raise KeyError(mod_id)
        return super().get(mod_id)

    def list_entries(
        self,
        *,
        game_id: str | None = None,
        tier: str | None = None,
        bridge_mode: str | None = None,
        role: str | None = None,
    ) -> list[ModCatalogEntry]:
        del game_id, bridge_mode, role
        if tier == "nexusmods":
            return list(self._custom_entries)
        return super().list_entries()


class _FakeDatagramTransport(asyncio.DatagramTransport):
    """Real asyncio.DatagramTransport subclass for deterministic unit tests."""

    def __init__(
        self, *, closing: bool = False, extra_socket: Any = None,
        on_sendto: Callable[[bytes, Any], None] | None = None,
        on_close: Callable[[], None] | None = None,
    ) -> None:
        super().__init__()
        self._closing, self._extra_socket = closing, extra_socket
        self._on_sendto, self._on_close = on_sendto, on_close
        self.sent: list[tuple[bytes, Any]] = []
        self.closed_calls = 0

    def is_closing(self) -> bool:
        return self._closing

    def close(self) -> None:
        self._closing = True
        self.closed_calls += 1
        if self._on_close is not None:
            self._on_close()

    def sendto(self, data: bytes | bytearray | memoryview, addr: Any = None) -> None:
        raw = bytes(data)
        self.sent.append((raw, addr))
        if self._on_sendto is not None:
            self._on_sendto(raw, addr)

    def get_extra_info(self, name: str, default: Any = None) -> Any:
        if name == "socket":
            return self._extra_socket
        return default


class _FakeDsxOwner:
    """Real _DsxTransportOwner implementation for _dsx_transport tests."""

    def __init__(
        self,
        *,
        bound_port: int | None = 6969,
        handler: Callable[[bytes, tuple[Any, ...]], bytes | None] | None = None,
    ) -> None:
        self._bound_port = bound_port
        self._handler = handler
        self.closed_transports: list[asyncio.DatagramTransport | None] = []
        self.received: list[tuple[bytes, tuple[Any, ...]]] = []

    @property
    def bound_port(self) -> int | None:
        return self._bound_port

    def handle_datagram(self, data: bytes, addr: tuple[Any, ...]) -> bytes | None:
        self.received.append((data, addr))
        if self._handler is not None:
            return self._handler(data, addr)
        return b"ack"

    def _on_transport_closed(self, transport: asyncio.DatagramTransport | None) -> None:
        self.closed_transports.append(transport)


class _BrokenPopInstaller(ModInstaller):
    """Real ModInstaller subclass whose first token pop raises a configured exception."""

    def __init__(
        self, *, staging_root: pathlib.Path, backup_root: pathlib.Path, exc: Exception
    ) -> None:
        super().__init__(staging_root=staging_root, backup_root=backup_root)
        self._pop_exc = exc
        self._pop_calls = 0

    def _pop_update_token_locked(self, safe_id: str, tx_token: str) -> None:
        self._pop_calls += 1
        if self._pop_calls == 1:
            raise self._pop_exc
        super()._pop_update_token_locked(safe_id, tx_token)


class _RollbackStubInstaller(ModInstaller):
    """Real ModInstaller subclass exercising rollback_game_mods bool count & error branches."""

    def __init__(
        self,
        *,
        staging_root: pathlib.Path,
        backup_root: pathlib.Path,
        manifests: list[dict[str, object]],
    ) -> None:
        super().__init__(staging_root=staging_root, backup_root=backup_root)
        self._manifests = manifests

    def list_installed(self) -> list[dict[str, object]]:
        return list(self._manifests)

    def uninstall_mod(self, mod_id: str, *, force: bool = False) -> dict[str, object]:
        _ = force
        if mod_id == "mod_fail":
            raise ValueError("simulated uninstall error")
        return {"mod_id": mod_id, "restored_files": True}


class _FailBeforePreparedInstaller(ModInstaller):
    """Real ModInstaller subclass whose snapshot fails before marking tx_ctx prepared."""

    def _snapshot_and_uninstall_for_update(
        self,
        safe_id: str,
        target_game_dir: pathlib.Path | None,
        catalog: ModCatalog | None,
        tx_ctx: Any = None,
    ) -> tuple[pathlib.Path, pathlib.Path, list[str], bool, str, str]:
        del safe_id, target_game_dir, catalog, tx_ctx
        raise RuntimeError("snapshot failed before prepare")


class _MutatingCloseSocket:
    """Real socket-like helper bumping TelemetryManager._lifecycle_gen on close()."""

    def __init__(self, manager: TelemetryManager) -> None:
        self._manager = manager
        self.closed = False

    def close(self) -> None:
        self.closed = True
        self._manager._lifecycle_gen += 1


class _SpawnInactiveTelemetryManager(TelemetryManager):
    """Real TelemetryManager subclass returning True from install while leaving _running False."""

    def _install_sockets_for_gen(
        self,
        my_gen: int,
        effective_hz: float,
        allowed: frozenset[str] | None,
        done_evt: threading.Event,
    ) -> bool:
        del my_gen, effective_hz, allowed, done_evt
        self._running = False
        return True


class _SpawnRaceTelemetryManager(TelemetryManager):
    """Real TelemetryManager subclass advancing _lifecycle_gen during _is_run_active check."""

    def __init__(self) -> None:
        super().__init__(forza_port=-1, f1_port=-1, beamng_port=-1, codemasters_port=-1)
        self.bumped = False
        self.spawned_tasks: list[asyncio.Task[None]] = []

    def _is_run_active(self, run_gen: int | None) -> bool:
        if not self.bumped and run_gen is not None:
            self.bumped = True
            self._lifecycle_gen += 1
            return True
        return super()._is_run_active(run_gen)


# ---------------------------------------------------------------------------
# Section 1: Exact Mutation Killers (_http_safe.py & protocol/reports.py)
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_w5_mut_is_global_ip_address_scope_teredo_and_ipv6_ranges() -> None:
    """Kill mutations in is_global_ip_address for IPv6 scope IDs, Teredo, ORCHID, ULA, etc."""
    assert is_global_ip_address("2606:4700:4700::1111%eth0") is False
    assert is_global_ip_address("2606:4700:4700::1111") is True

    # Teredo RFC 4380 address: server 65.54.227.120 (public), client 192.0.2.45 (TEST-NET-1).
    teredo_doc = "2001:0000:4136:e378:8000:63bf:3fff:fdd2"
    doc_pair = ipaddress.IPv6Address(teredo_doc).teredo
    assert doc_pair == (
        ipaddress.IPv4Address("65.54.227.120"),
        ipaddress.IPv4Address("192.0.2.45"),
    )
    assert is_global_ip_address(teredo_doc) is False

    # Teredo with public server 8.8.8.8 + private client 10.0.0.1 (~0a000001 == f5fffffe).
    teredo_priv_client = "2001:0000:0808:0808:0000:0000:f5ff:fffe"
    assert ipaddress.IPv6Address(teredo_priv_client).teredo == (
        ipaddress.IPv4Address("8.8.8.8"),
        ipaddress.IPv4Address("10.0.0.1"),
    )
    assert is_global_ip_address(teredo_priv_client) is False

    # Teredo with private server 10.0.0.1 + public client 8.8.8.8 (~08080808 == f7f7f7f7).
    teredo_priv_server = "2001:0000:0a00:0001:0000:0000:f7f7:f7f7"
    assert ipaddress.IPv6Address(teredo_priv_server).teredo == (
        ipaddress.IPv4Address("10.0.0.1"),
        ipaddress.IPv4Address("8.8.8.8"),
    )
    assert is_global_ip_address(teredo_priv_server) is False

    assert is_global_ip_address("2001:20::1") is False  # ORCHIDv2
    assert is_global_ip_address("fc00::1") is False  # ULA
    assert is_global_ip_address("::1") is False  # loopback
    assert is_global_ip_address("fe80::1") is False  # link-local
    assert is_global_ip_address("ff02::1") is False  # multicast
    assert is_global_ip_address("100.64.0.1") is False  # CGNAT
    assert is_global_ip_address("192.88.99.1") is False  # 6to4 relay
    assert is_global_ip_address("::ffff:127.0.0.1") is False
    assert is_global_ip_address("::ffff:8.8.8.8") is True
    assert is_global_ip_address("8.8.8.8") is True


@pytest.mark.unit
def test_w5_mut_validate_positive_int_and_timeout() -> None:
    """Kill boundary & bool mutations in _validate_positive_int and _validate_positive_timeout."""
    for bad_int in (0, True, -1):
        with pytest.raises(ValueError, match="positive integer"):
            _validate_positive_int(bad_int, "x")
    assert _validate_positive_int(1, "x") == 1

    for bad_timeout in (0.0, True, float("nan"), -0.5):
        with pytest.raises(ValueError, match="finite positive"):
            _validate_positive_timeout(bad_timeout)
    assert _validate_positive_timeout(0.01) == 0.01


@pytest.mark.unit
def test_w5_mut_safe_ip_resolver_and_parse_semver_prefix() -> None:
    """Kill port-3240 resolver mutations and reports._parse_semver_prefix Or->And mutation."""

    async def _resolve_3240() -> None:
        resolver = _SafeIpResolver()
        try:
            await resolver.resolve("example.com", 3240)
        finally:
            await resolver.close()

    with pytest.raises(ValueError, match="3240"):
        asyncio.run(_resolve_3240())

    async def _check_static_resolver() -> None:
        empty_res = _SafeIpResolver(_StaticResolver([]))
        with pytest.raises(ValueError, match="no addresses"):
            await empty_res.resolve("example.com", 443)

        port_row: ResolveResult = {
            "hostname": "example.com", "host": "2606:4700:4700::1111", "port": 3240,
            "family": socket.AF_INET6, "proto": 0, "flags": 0,
        }
        with pytest.raises(ValueError, match="3240"):
            await _SafeIpResolver(_StaticResolver([port_row])).resolve("example.com", 443)

        ok_row: ResolveResult = {
            "hostname": "example.com", "host": "2606:4700:4700::1111", "port": 443,
            "family": socket.AF_INET6, "proto": 0, "flags": 0,
        }
        resolved = await _SafeIpResolver(_StaticResolver([ok_row])).resolve("example.com", 443)
        assert len(resolved) == 1
        assert resolved[0]["host"] == "2606:4700:4700::1111"

    asyncio.run(_check_static_resolver())

    assert _parse_semver_prefix("1.0+meta 2") is None
    assert _parse_semver_prefix("v1.2.3+meta") == (1, 2, 3, 1)
    assert _parse_semver_prefix("1.2-rc1") == (1, 2, 0, 0)


# ---------------------------------------------------------------------------
# Section 2: mods/_installer_overlap.py
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_w5_overlap_find_zip_cd_offset_fake_eocd_in_comment() -> None:
    """_find_zip_cd_offset skips short and bad-comment-len EOCD signatures inside comments."""
    base_zip = _make_zip_bytes({"a.txt": b"hello"})
    with zipfile.ZipFile(io.BytesIO(base_zip), "r") as zf:
        expected_cd_offset = zf.start_dir

    # Case 1: comment ends with short PK\x05\x06 (<22 bytes from tail end) -> [58, 65].
    short_comment = b"PK\x05\x06short"
    raw_short = base_zip[:-2] + struct.pack("<H", len(short_comment)) + short_comment
    assert _find_zip_cd_offset(io.BytesIO(raw_short)) == expected_cd_offset

    # Case 2: comment contains 22-byte fake EOCD whose comment_len mismatches -> [60, 65].
    fake_eocd = b"PK\x05\x06" + b"\x00" * 16 + struct.pack("<H", 99)
    raw_bad_len = base_zip[:-2] + struct.pack("<H", len(fake_eocd)) + fake_eocd
    assert _find_zip_cd_offset(io.BytesIO(raw_bad_len)) == expected_cd_offset


@pytest.mark.unit
def test_w5_overlap_collect_preserved_and_restore_unreferenced(tmp_path: pathlib.Path) -> None:
    """Cover symlink child guard and missing/moved backup branches in preserved-backup helpers."""
    target = tmp_path / "game"
    target.mkdir()
    bkp_files = tmp_path / "bkp" / "files"
    bkp_files.mkdir(parents=True)
    evil = bkp_files / "evil.txt"
    evil.write_bytes(b"x")

    with pytest.raises(ValueError, match="symlink/junction inside orphaned backup files"):
        collect_preserved_backup_rels(
            bkp_files, target, max_files=16, is_sym=lambda p: p.name == "evil.txt"
        )

    keep_file = bkp_files / "move_me.txt"
    keep_file.write_bytes(b"vanilla")
    preserved = {
        "missing.txt": pathlib.Path("missing.txt"),
        "move_me.txt": pathlib.Path("move_me.txt"),
    }
    restored_rels: list[str] = []

    def _move_restore(
        bkp: pathlib.Path, t_root: pathlib.Path, rel: pathlib.Path, dest: pathlib.Path
    ) -> None:
        del t_root
        dest.write_bytes(bkp.read_bytes())
        bkp.unlink()
        restored_rels.append(rel.as_posix())

    restore_unreferenced_preserved(
        preserved,
        backed_up=[],
        backup_files_dir=bkp_files,
        target_root=target,
        restore_fn=_move_restore,
    )
    assert restored_rels == ["move_me.txt"]
    assert (target / "move_me.txt").read_bytes() == b"vanilla"
    assert not keep_file.exists()


@pytest.mark.unit
def test_w5_overlap_orphan_affinity_pending_and_prepare_guards(tmp_path: pathlib.Path) -> None:
    """Cover symlink pending marker, missing target, non-list planned_created, and order key."""
    target = tmp_path / "game"
    target.mkdir()
    backup_dir = tmp_path / "backups" / "mod1"
    backup_dir.mkdir(parents=True)
    backup_files = backup_dir / "files"
    manifest_path = backup_dir / "install_manifest.json"
    pending_path = backup_dir / "pending_install.json"
    pending_path.write_text('{"planned_created_files": "not-a-list"}', encoding="utf-8")

    with pytest.raises(ValueError, match="pending install marker"):
        verify_orphan_backup_affinity_locked(
            "mod1", target, backup_dir, {}, set(),
            is_sym=lambda p: p.name == "pending_install.json", read_manifest_fn=lambda p, lbl: {},
        )

    pending_path.unlink()
    with pytest.raises(ValueError, match="lacks target metadata for target dir"):
        verify_orphan_backup_affinity_locked(
            "mod1", target, backup_dir, {"a.txt": pathlib.Path("a.txt")}, {"a.txt"},
            is_sym=lambda _: False, read_manifest_fn=lambda p, lbl: {},
        )

    pending_path.write_text("{}", encoding="utf-8")
    zip_bytes = _make_zip_bytes({"new.txt": b"123"})
    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
        members = inspect_zip_members(zf, target)
    planned = _compute_planned_created_files(
        "mod1", target, members, {}, pending_path,
        lambda _p, _lbl: {"planned_created_files": "not-a-list"},
    )
    assert planned == ["new.txt"]

    with pytest.raises(ValueError, match="symlink/junction in backup dir"):
        prepare_install_backup_dir_locked(
            "mod1", target, io.BytesIO(zip_bytes), backup_dir, backup_files, manifest_path,
            max_uncompressed_bytes=1024 * 1024, inspect_fn=inspect_zip_members,
            collect_preserved_fn=lambda _b, _t: {},
            is_sym=lambda p: p.name == "install_manifest.json",
            rmtree_fn=lambda _p: None, write_json=lambda _p, _d: None,
            read_manifest_fn=lambda _p, _lbl: {},
        )

    assert manifest_order_key({"installed_at": True, "mod_id": "m1"}, "fb") == (0, 0.0, "m1")
    assert manifest_order_key({"installed_at": "invalid"}, "fb") == (0, 0.0, "fb")


@pytest.mark.unit
def test_w5_overlap_validate_relpath_syntax_all_guards() -> None:
    """Cover every syntax validation branch in _validate_relpath_syntax and _str_list_field."""
    assert _validate_relpath_syntax("sub/ok.ini") == pathlib.Path("sub", "ok.ini")
    assert _str_list_field({"files": "not-a-list"}, "files") == []

    bad_inputs = [
        ("ctrl\x01char.txt", "Control character"),
        ("illegal*char.txt", "Illegal Windows"),
        ("/leading_slash.txt", "Unsafe manifest relative path"),
        ("a/../b.txt", "Path traversal"),
        ("/".join(["d"] * (_MAX_ZIP_PATH_DEPTH + 1)), "max depth"),
        ("a" * (_MAX_ZIP_COMPONENT_LEN + 1), "component exceeds max length"),
        ("CON.txt", "Unsafe Windows filename"),
        ("/".join(["a" * 80] * 5), "exceeds max length"),
    ]
    for raw, pattern in bad_inputs:
        with pytest.raises(ValueError, match=pattern):
            _validate_relpath_syntax(raw)


@pytest.mark.unit
def test_w5_overlap_resolve_peer_files_root_and_verify_rel_no_symlink(
    tmp_path: pathlib.Path,
) -> None:
    """Cover every branch in _resolve_peer_files_root and _verify_rel_no_symlink."""
    backup_root = (tmp_path / "backups").resolve()
    backup_root.mkdir()
    peer_dir = backup_root / "peer1"
    peer_dir.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()

    with pytest.raises(ValueError, match="symlink/junction in peer mod backup directory"):
        _resolve_peer_files_root(
            backup_root, peer_dir, create=False, is_sym=lambda p: p == peer_dir
        )

    with pytest.raises(ValueError, match="escaped backup root"):
        _resolve_peer_files_root(backup_root, outside, create=False, is_sym=lambda _: False)

    # Absent files dir with create=False -> returns uncreated path.
    resolved_absent = _resolve_peer_files_root(
        backup_root, peer_dir, create=False, is_sym=lambda _: False
    )
    assert resolved_absent == peer_dir / "files"

    # Absent files dir with create=True and post-mkdir symlink race detected on 2nd check.
    calls = 0

    def _race_sym(path: pathlib.Path) -> bool:
        nonlocal calls
        if path.name == "files":
            calls += 1
            return calls >= 2
        return False

    peer_race = backup_root / "peer_race"
    peer_race.mkdir()
    with pytest.raises(ValueError, match="peer mod backup/files directory"):
        _resolve_peer_files_root(backup_root, peer_race, create=True, is_sym=_race_sym)

    # Absent files dir with create=True succeeding.
    peer_ok = backup_root / "peer_ok"
    peer_ok.mkdir()
    created_files = _resolve_peer_files_root(
        backup_root, peer_ok, create=True, is_sym=lambda _: False
    )
    assert created_files.is_dir()

    # Corrupt files path (regular file instead of dir).
    peer_corrupt = backup_root / "peer_corrupt"
    peer_corrupt.mkdir()
    (peer_corrupt / "files").write_bytes(b"not-a-dir")
    with pytest.raises(ValueError, match="Corrupt peer mod backup/files"):
        _resolve_peer_files_root(backup_root, peer_corrupt, create=False, is_sym=lambda _: False)

    # Escape check via real Windows junction when is_sym returns False.
    peer_junc = backup_root / "peer_junc"
    peer_junc.mkdir()
    junc_files = peer_junc / "files"
    _create_junction(outside, junc_files)
    try:
        with pytest.raises(ValueError, match="escaped backup root"):
            _resolve_peer_files_root(backup_root, peer_junc, create=False, is_sym=lambda _: False)
    finally:
        _remove_junction(junc_files)

    # _verify_rel_no_symlink nested traversal, verified_dirs cache hit, dir sym, leaf sym.
    vdirs: set[pathlib.Path] = set()
    p1 = _verify_rel_no_symlink(created_files, pathlib.Path("a/b/c.txt"), vdirs, lambda _: False)
    assert p1 == created_files / "a" / "b" / "c.txt"
    assert (created_files / "a" / "b") in vdirs
    p2 = _verify_rel_no_symlink(created_files, pathlib.Path("a/b/d.txt"), vdirs, lambda _: False)
    assert p2 == created_files / "a" / "b" / "d.txt"

    with pytest.raises(ValueError, match="symlink/junction inside peer"):
        _verify_rel_no_symlink(
            created_files, pathlib.Path("sub/file.txt"), set(), lambda p: p.name == "sub"
        )
    with pytest.raises(ValueError, match="symlink/junction inside peer"):
        _verify_rel_no_symlink(
            created_files, pathlib.Path("leaf.txt"), set(), lambda p: p.name == "leaf.txt"
        )


@pytest.mark.unit
def test_w5_overlap_handoff_plan_commit_rollback_and_stale_mismatch(
    tmp_path: pathlib.Path,
) -> None:
    """Cover _plan_created_handoff early return, self_files sym guard, stage reuse & rollback."""
    backup_root = (tmp_path / "backups").resolve()
    backup_root.mkdir()
    target = (tmp_path / "game").resolve()
    target.mkdir()

    # Peer owns "shared.ini" in created_files (not backed_up_files) -> _plan_created_handoff no-op.
    peer_dir = backup_root / "mod_b"
    peer_files = peer_dir / "files"
    peer_files.mkdir(parents=True)
    peer_state = _PeerModState(
        mod_id="mod_b",
        backup_dir=peer_dir,
        manifest={"mod_id": "mod_b"},
        created={"shared.ini": "shared.ini"},
        backed_up={},
    )
    stale: list[tuple[pathlib.Path, pathlib.Path, pathlib.Path]] = []
    _plan_created_handoff("shared.ini", peer_state, backup_root, stale, lambda _: False)
    assert peer_state.dirty is False
    assert stale == []

    self_dir = backup_root / "mod_a"
    self_files = self_dir / "files"
    self_files.mkdir(parents=True)
    dc, db, bc, sb, touched = _collect_handoff_entries(
        ["shared.ini"], [], {"shared.ini": peer_state}, self_files, backup_root, lambda _: False
    )
    assert dc == [] and db == [] and bc == [] and sb == [] and touched == {}

    # plan_overlapping_uninstall_locked rejects symlink self_files_dir.
    newer_mf: dict[str, object] = {
        "mod_id": "mod_b",
        "target_dir": str(target),
        "install_seq": 10,
        "installed_at": 100.0,
        "created_files": ["shared.ini"],
        "backed_up_files": [],
    }
    with pytest.raises(ValueError, match="symlink/junction backup files directory"):
        plan_overlapping_uninstall_locked(
            backup_root,
            "mod_a",
            self_dir,
            target,
            ["shared.ini"],
            [],
            (1, 50.0, "mod_a"),
            installed_manifests=[newer_mf],
            prevalidate_fn=lambda *_a, **_kw: None,
            is_sym=lambda p: p == self_files,
        )

    # Commit with 2 overwritten + 1 new backup copy into same peer_files_root, failing on write_json
    # to trigger _stage_handoff_backup_copies cached-root & undo-holder reuse + full rollback!
    src1 = self_files / "f1.txt"
    src2 = self_files / "f2.txt"
    src3 = self_files / "f3.txt"
    src1.write_bytes(b"new1")
    src2.write_bytes(b"new2")
    src3.write_bytes(b"new3")
    dst1 = peer_files / "f1.txt"
    dst2 = peer_files / "f2.txt"
    dst3 = peer_files / "f3.txt"
    dst1.write_bytes(b"old1")
    dst2.write_bytes(b"old2")
    peer_mf_path = peer_dir / "install_manifest.json"
    peer_mf_path.write_text('{"orig": true}', encoding="utf-8")

    plan = OverlapHandoffPlan(
        backup_root=backup_root,
        direct_created=[],
        direct_backed_up=[],
        backup_copies=(
            (src1, peer_files, pathlib.Path("f1.txt")),
            (src2, peer_files, pathlib.Path("f2.txt")),
            (src3, peer_files, pathlib.Path("f3.txt")),
        ),
        updated_manifests=((peer_mf_path, {"orig": False}),),
    )

    def _copy_fn(src: pathlib.Path, root: pathlib.Path, rel: pathlib.Path) -> None:
        (root / rel).write_bytes(src.read_bytes())

    def _fail_write_json(path: pathlib.Path, data: dict[str, object]) -> None:
        path.write_text(json.dumps(data), encoding="utf-8")
        raise OSError("disk full during manifest write")

    with pytest.raises(OSError, match="disk full"):
        commit_overlapping_uninstall_plan(
            plan, backup_copy_fn=_copy_fn, write_json=_fail_write_json, is_sym=lambda _: False
        )
    assert dst1.read_bytes() == b"old1"
    assert dst2.read_bytes() == b"old2"
    assert not dst3.exists()
    assert json.loads(peer_mf_path.read_text(encoding="utf-8")) == {"orig": True}

    # Direct _stage_handoff_backup_copies check & _rollback_handoff_commit missing-file branches.
    saved_files: list[tuple[pathlib.Path, pathlib.Path | None]] = []
    undo_holder: list[pathlib.Path] = []
    _stage_handoff_backup_copies(plan, _copy_fn, lambda _: False, saved_files, undo_holder)
    assert len(saved_files) == 3
    if undo_holder and undo_holder[0].exists():
        for child in undo_holder[0].iterdir():
            child.unlink()
        undo_holder[0].rmdir()
    _rollback_handoff_commit(
        [
            (peer_files / "nonexistent_new.txt", None),
            (dst1, peer_files / "missing_saved_copy.bak"),
        ],
        [],
        lambda _: False,
    )

    # _unlink_stale_handoff_backups detects unexpected stale_path mismatch.
    bad_stale_plan = OverlapHandoffPlan(
        backup_root=backup_root,
        direct_created=[],
        direct_backed_up=[],
        stale_backups=((peer_files, pathlib.Path("f1.txt"), peer_files / "different.txt"),),
    )
    with pytest.raises(ValueError, match="Stale handoff backup path changed"):
        _unlink_stale_handoff_backups(bad_stale_plan, lambda _: False)


# ---------------------------------------------------------------------------
# Section 3: mods/_installer_update_tx.py
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_w5_tx_drain_future_await_worker_and_pure_helpers(tmp_path: pathlib.Path) -> None:
    """Cover _drain_future exception completion, _await_worker_or_drain, and small pure guards."""

    async def _run() -> None:
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[int] = loop.create_future()
        loop.call_soon(fut.set_exception, RuntimeError("boom"))
        await _drain_future(fut)
        assert fut.done()

        def _raise_cancelled() -> None:
            raise asyncio.CancelledError

        with pytest.raises(asyncio.CancelledError):
            await _await_worker_or_drain(_raise_cancelled)

    asyncio.run(_run())

    empty_dir = tmp_path / "empty_bkp"
    empty_dir.mkdir()
    _remove_live_commit_marker(empty_dir)
    assert not (empty_dir / "install_manifest.json").exists()
    assert _safe_manifest_ts(True) == 0.0
    assert _safe_manifest_ts("bad") == 0.0
    _record_swap_ctx(None, tmp_path, empty_dir, False, "g1", [])
    assert _parse_tx_dir_hint("not_an_update_tx") == ("", "")


@pytest.mark.unit
def test_w5_tx_prepare_abort_swap_and_recover_guards(tmp_path: pathlib.Path) -> None:
    """Cover abort failure, prepare rollback, swap guards, recover shortcuts & shielded abort."""
    staging = (tmp_path / "staging").resolve()
    backups = (tmp_path / "backups").resolve()
    game = (tmp_path / "game").resolve()
    staging.mkdir()
    backups.mkdir()
    game.mkdir()

    # 1. _abort_download_phase_locked catches ValueError, logs via _log_tx_error, skips cleanup.
    broken_host = _BrokenPopInstaller(
        staging_root=staging, backup_root=backups, exc=ValueError("pop failed")
    )
    tx_dir = backups / ".update_tx_mod1_tok1"
    tx_dir.mkdir()
    ok = _abort_download_phase_locked(
        broken_host, "mod1", tx_dir, False, "tok1", cleanup_tx_dir=True
    )
    assert ok is False
    assert tx_dir.exists()

    # 2. _shielded_abort_download handles RuntimeError from worker and cancellation.
    runtime_host = _BrokenPopInstaller(
        staging_root=staging, backup_root=backups, exc=RuntimeError("unexpected")
    )

    async def _check_shielded_and_recover() -> None:
        res = await _shielded_abort_download(
            runtime_host, "mod1", tx_dir, False, "tok1", cleanup_tx_dir=False
        )
        assert res is False

        gate = threading.Event()
        entered = threading.Event()

        class _BlockingAbortInstaller(ModInstaller):
            def _pop_update_token_locked(self, safe_id: str, tx_token: str) -> None:
                entered.set()
                gate.wait(timeout=2.0)
                super()._pop_update_token_locked(safe_id, tx_token)

        blk_host = _BlockingAbortInstaller(staging_root=staging, backup_root=backups)
        task = asyncio.create_task(
            _shielded_abort_download(blk_host, "mod1", tx_dir, False, "tok1")
        )
        try:
            await asyncio.to_thread(entered.wait, 2.0)
            task.cancel()
            gate.set()
            with pytest.raises(asyncio.CancelledError):
                await task
        finally:
            gate.set()

        # _recover_failed_update_tx shortcuts for already restored and missing tx_dir.
        tok_r = uuid.uuid4().hex
        tok_m = uuid.uuid4().hex
        ctx_restored = _UpdateTxContext(tx_token=tok_r, restored=True)
        assert await _recover_failed_update_tx(blk_host, "mod1", ctx_restored) is True
        ctx_missing = _UpdateTxContext(tx_token=tok_m, tx_dir=None, target_root=None)
        assert await _recover_failed_update_tx(blk_host, "mod1", ctx_missing) is False

    asyncio.run(_check_shielded_and_recover())

    # 3. Install real mod1 so we can test prepare failure, pre-existing v1_marker & swap guards.
    installer = ModInstaller(staging_root=staging, backup_root=backups)
    zip_v1 = _make_zip_bytes({"mod.txt": b"v1"})
    installer.stage_local_zip("mod1", "mod1.zip", zip_v1)
    installer.install_staged_zip("mod1", game, game_id="g1")

    # _prepare_download_phase_locked fails copying staging when a junction sits in stage_dir.
    outside = tmp_path / "outside"
    outside.mkdir()
    stage_junc = staging / "mod1" / "bad_link"
    _create_junction(outside, stage_junc)
    try:
        with pytest.raises(ValueError, match="symlink or junction"):
            _prepare_download_phase_locked(installer, "mod1", game, None)
    finally:
        _remove_junction(stage_junc)

    # _swap_uninstall_prepared_tx_locked rejects inactive token.
    swap_tx_dir = backups / ".update_tx_mod1_swap1"
    swap_tx_dir.mkdir()
    wrong_tok = uuid.uuid4().hex
    swap_ctx = _UpdateTxContext(tx_token=wrong_tok)
    with pytest.raises(RuntimeError, match="no longer active"):
        _swap_uninstall_prepared_tx_locked(
            installer, "mod1", game, swap_tx_dir, True, wrong_tok, swap_ctx
        )

    # _swap_uninstall_prepared_tx_locked fails before swapped=True when old_backup is a file.
    active_tok = uuid.uuid4().hex
    installer._active_update_tokens["mod1"] = active_tok
    (swap_tx_dir / "old_backup").write_bytes(b"block-mkdir")
    swap_ctx2 = _UpdateTxContext(tx_token=active_tok)
    with pytest.raises(OSError):
        _swap_uninstall_prepared_tx_locked(
            installer, "mod1", game, swap_tx_dir, False, active_tok, swap_ctx2
        )
    assert swap_ctx2.swapped is False
    installer._active_update_tokens.pop("mod1", None)

    # _snapshot_and_swap_v1_locked when v1_uninstalling.flag already exists.
    swap_tx_dir2 = backups / ".update_tx_mod1_swap2"
    swap_tx_dir2.mkdir()
    (swap_tx_dir2 / "v1_uninstalling.flag").write_text("mod1", encoding="utf-8")
    snap_rels, _had_st, swapped_ok = _snapshot_and_swap_v1_locked(
        installer,
        "mod1",
        backups / "mod1",
        game,
        ["mod.txt"],
        [],
        swap_tx_dir2,
        False,
        "g1",
        None,
        snapshot_staging=False,
    )
    assert swapped_ok is True
    assert snap_rels == ["mod.txt"]


@pytest.mark.unit
def test_w5_tx_orphan_recovery_rollback_bundle_and_auto_updatable(
    tmp_path: pathlib.Path,
) -> None:
    """Cover _recover_single_orphan_tx, rollback_game_mods, install_bundle_atomic & reinstall."""
    staging = (tmp_path / "staging").resolve()
    backups = (tmp_path / "backups").resolve()
    game = (tmp_path / "game").resolve()
    staging.mkdir()
    backups.mkdir()
    game.mkdir()
    installer = ModInstaller(staging_root=staging, backup_root=backups)

    # 1. tx_dir outside installer._backup_root -> returns None.
    outside_tx = tmp_path / ".update_tx_modx_tok"
    outside_tx.mkdir()
    assert _recover_single_orphan_tx(installer, outside_tx) is None

    # 2. tx_dir missing old_backup/install_manifest.json -> cleaned up & returns None.
    empty_tx = backups / ".update_tx_modx_empty"
    empty_tx.mkdir()
    assert _recover_single_orphan_tx(installer, empty_tx) is None
    assert not empty_tx.exists()

    # 3. tx_dir hint differs from manifest mod_id which is active -> returns None.
    active_tx = backups / ".update_tx_alias_tok9"
    (active_tx / "old_backup").mkdir(parents=True)
    (active_tx / "old_backup" / "install_manifest.json").write_text(
        json.dumps(
            {
                "mod_id": "real_active",
                "target_dir": str(game),
                "created_files": [],
                "backed_up_files": [],
            }
        ),
        encoding="utf-8",
    )
    installer._active_update_tokens["real_active"] = "live_tok"
    try:
        assert _recover_single_orphan_tx(installer, active_tx) is None
    finally:
        installer._active_update_tokens.pop("real_active", None)

    # 4. tx_dir for an already-installed mod -> cleaned up & returns None.
    live_dir = backups / "real_active"
    live_dir.mkdir()
    (live_dir / "install_manifest.json").write_text("{}", encoding="utf-8")
    assert _recover_single_orphan_tx(installer, active_tx) is None
    assert not active_tx.exists()

    # 5. rollback_game_mods blank game_id, bool restored_files, and failing uninstall.
    with pytest.raises(ValueError, match="non-empty identifier"):
        rollback_game_mods(installer, "   ")

    stub = _RollbackStubInstaller(
        staging_root=staging,
        backup_root=backups,
        manifests=[
            {"mod_id": "mod_ok", "game_id": "g1", "install_seq": 1, "installed_at": 1.0},
            {"mod_id": "mod_fail", "game_id": "g1", "install_seq": 2, "installed_at": 2.0},
        ],
    )
    rb = rollback_game_mods(stub, "g1")
    assert rb["rolled_back"] == ["mod_ok"]
    assert rb["restored_files"] == 0
    assert len(rb["failed"]) == 1
    assert rb["failed"][0]["mod_id"] == "mod_fail"

    # 6. install_bundle_atomic skips duplicate mod_id already installed in the same bundle.
    zip_a = _make_zip_bytes({"bundle_a.txt": b"a"})
    installer.stage_local_zip("bundle_a", "bundle_a.zip", zip_a)
    recs = install_bundle_atomic(installer, ["bundle_a", "bundle_a"], game, game_id="g1")
    assert len(recs) == 1
    assert recs[0].mod_id == "bundle_a"

    # 7. assert_auto_updatable with catalog raising KeyError on whitespace id.
    assert_auto_updatable("   ", _CaseCatalog([_make_github_entry()]))

    # 8. execute_atomic_reinstall_staged_zip when snapshot fails before tx_ctx.prepared.
    fail_inst = _FailBeforePreparedInstaller(staging_root=staging, backup_root=backups)
    with pytest.raises(RuntimeError, match="snapshot failed before prepare"):
        asyncio.run(execute_atomic_reinstall_staged_zip(fail_inst, "bundle_a", game))


@pytest.mark.unit
def test_w5_tx_cleanup_v2_pending_rollback_live_and_peer_snapshots(
    tmp_path: pathlib.Path,
) -> None:
    """Cover _cleanup_v2_pending_created_files, _rollback_live_v2_state_locked & peer restore."""
    staging = (tmp_path / "staging").resolve()
    backups = (tmp_path / "backups").resolve()
    game = (tmp_path / "game").resolve()
    staging.mkdir()
    backups.mkdir()
    game.mkdir()
    installer = ModInstaller(staging_root=staging, backup_root=backups)

    backup_dir = backups / "mod1"
    backup_dir.mkdir()
    pending = backup_dir / "pending_install.json"
    pending.write_text("{}", encoding="utf-8")

    # _cleanup_v2_pending_created_files guards.
    with pytest.raises(ValueError, match="symlink/junction pending"):
        _cleanup_v2_pending_created_files(
            "mod1", backup_dir, game, {}, lambda p: p.name == "pending_install.json"
        )

    pending.write_text(json.dumps({"mod_id": "other", "target_dir": str(game)}), encoding="utf-8")
    with pytest.raises(ValueError, match="mod_id mismatch"):
        _cleanup_v2_pending_created_files("mod1", backup_dir, game, {}, lambda _: False)

    other_game = (tmp_path / "other_game").resolve()
    other_game.mkdir()
    pending.write_text(
        json.dumps({"mod_id": "mod1", "target_dir": str(other_game)}), encoding="utf-8"
    )
    with pytest.raises(ValueError, match="target_dir mismatch"):
        _cleanup_v2_pending_created_files("mod1", backup_dir, game, {}, lambda _: False)

    pending.write_text(
        json.dumps({"mod_id": "mod1", "target_dir": str(game), "planned_created_files": "bad"}),
        encoding="utf-8",
    )
    _cleanup_v2_pending_created_files("mod1", backup_dir, game, {}, lambda _: False)

    pending.write_text(
        json.dumps({
            "mod_id": "mod1",
            "target_dir": str(game),
            "planned_created_files": [123, "kept.txt", "absent.txt"],
        }),
        encoding="utf-8",
    )
    _cleanup_v2_pending_created_files(
        "mod1", backup_dir, game, {"kept.txt": pathlib.Path("kept.txt")}, lambda _: False
    )

    # _rollback_live_v2_state_locked guards & empty preserved branch.
    with pytest.raises(ValueError, match="symlink/junction backup directory"):
        _rollback_live_v2_state_locked("mod1", backup_dir, game, lambda p: p == backup_dir)

    live_mf = backup_dir / "install_manifest.json"
    live_mf.write_text(json.dumps({"mod_id": "wrong", "target_dir": str(game)}), encoding="utf-8")
    with pytest.raises(ValueError, match="symlink/junction install manifest"):
        _rollback_live_v2_state_locked(
            "mod1", backup_dir, game, lambda p: p.name == "install_manifest.json"
        )
    with pytest.raises(ValueError, match="Corrupt live v2 install manifest"):
        _rollback_live_v2_state_locked("mod1", backup_dir, game, lambda _: False)

    live_mf.unlink()
    pending.unlink()
    _rollback_live_v2_state_locked("mod1", backup_dir, game, lambda _: False)

    # _restore_peer_snapshots_locked guards & pre-existing peer_flag without live_peer_dir.
    tx_dir = backups / ".update_tx_mod1_peers"
    old_peers = tx_dir / "old_peers"
    old_peers.mkdir(parents=True)
    tx_resolved = tx_dir.resolve()

    with pytest.raises(ValueError, match="resolves outside transaction dir"):
        _restore_peer_snapshots_locked(
            installer, tx_dir, tmp_path / "wrong_root", lambda _: False, lambda _p: None
        )

    stray_file = old_peers / "not_a_dir.txt"
    stray_file.write_bytes(b"x")
    with pytest.raises(ValueError, match="Unsafe peer snapshot"):
        _restore_peer_snapshots_locked(
            installer, tx_dir, tx_resolved, lambda _: False, lambda _p: None
        )
    stray_file.unlink()

    peer_snap = old_peers / "peer_a"
    peer_snap.mkdir()
    with pytest.raises(ValueError, match="Missing or unsafe install_manifest.json"):
        _restore_peer_snapshots_locked(
            installer, tx_dir, tx_resolved, lambda _: False, lambda _p: None
        )

    (peer_snap / "install_manifest.json").write_text('{"mod_id": "peer_a"}', encoding="utf-8")
    with pytest.raises(ValueError, match="symlink/junction peer marker"):
        _restore_peer_snapshots_locked(
            installer, tx_dir, tx_resolved,
            lambda p: p.name.startswith("restoring_peer_"), lambda _p: None,
        )

    # Live peer absent AND flag absent -> skipped.
    _restore_peer_snapshots_locked(installer, tx_dir, tx_resolved, lambda _: False, lambda _p: None)
    assert not (backups / "peer_a").exists()

    # Flag pre-exists AND live peer absent -> restores peer cleanly & removes flag.
    peer_flag = tx_dir / "restoring_peer_peer_a.flag"
    peer_flag.write_text("peer_a", encoding="utf-8")
    _restore_peer_snapshots_locked(installer, tx_dir, tx_resolved, lambda _: False, lambda _p: None)
    assert (backups / "peer_a" / "install_manifest.json").is_file()
    assert not peer_flag.exists()

    # restore_update_snapshot_locked rejects real junction v1_uninstalling.flag.
    v1_tx = backups / ".update_tx_mod1_juncflag"
    (v1_tx / "old_backup").mkdir(parents=True)
    (v1_tx / "old_backup" / "install_manifest.json").write_text(
        json.dumps({"mod_id": "mod1"}), encoding="utf-8"
    )
    outside = tmp_path / "outside_junc"
    outside.mkdir()
    v1_flag = v1_tx / "v1_uninstalling.flag"
    _create_junction(outside, v1_flag)
    try:
        with pytest.raises(ValueError, match="v1 phase marker"):
            restore_update_snapshot_locked(installer, "mod1", game, v1_tx, [], False)
    finally:
        _remove_junction(v1_flag)


# ---------------------------------------------------------------------------
# Section 4: telemetry/dsu_server.py
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_w5_dsu_config_bytearray_properties_and_validation() -> None:
    """Cover max_clients_per_ip config, bytearray parse, compat props & push validation."""
    cfg = _validate_server_config("127.0.0.1", 26761, False, 8, 5.0, max_clients_per_ip=2)
    assert cfg == ("127.0.0.1", 26761, 8, 5.0, 2)

    for bad_per_ip in (0, True, 9):
        with pytest.raises(ValueError, match="max_clients_per_ip"):
            _validate_server_config(
                "127.0.0.1", 26761, False, 8, 5.0, max_clients_per_ip=bad_per_ip
            )

    raw_pkt = _build_dsuc_packet(DSU_MSG_VERSION, b"")
    parsed = parse_dsu_client_packet(bytearray(raw_pkt))
    assert parsed.msg_type == DSU_MSG_VERSION

    srv = DsuMotionServer(host="127.0.0.1", port=26761)
    srv._connected = True
    assert srv._connected is True
    assert srv._packet_counter == 0
    srv._state_seq = 7
    assert srv._state_seq == 7
    srv._last_emitted_seq = 5
    assert srv._last_emitted_seq == 5

    for bad_slot in (4, True):
        with pytest.raises(ValueError, match="slot_id"):
            srv.push_input_state(InputState(), slot_id=bad_slot)
    with pytest.raises(TypeError, match="calibrated_sample"):
        srv.push_input_state(InputState(), calibrated_sample=cast(Any, "not-a-sample"))


@pytest.mark.unit
def test_w5_dsu_wake_future_protocol_abort_and_drain() -> None:
    """Cover _wake_future, protocol unready mid-reply, _track_abort_close & _close_and_drain."""

    async def _run() -> None:
        loop = asyncio.get_running_loop()
        srv = DsuMotionServer(host="127.0.0.1", port=26762)

        # _wake_future already done & same-loop pending.
        done_fut: asyncio.Future[None] = loop.create_future()
        done_fut.set_result(None)
        _wake_future(loop, done_fut)
        pending_fut: asyncio.Future[None] = loop.create_future()
        _wake_future(loop, pending_fut)
        assert pending_fut.done()

        # Protocol datagram_received breaks mid-reply when transport marks protocol unready.
        proto = _DsuDatagramProtocol(srv, ready=True)
        tr = _FakeDatagramTransport(on_sendto=lambda _d, _a: proto.mark_unready())
        proto.connection_made(tr)
        ports_payload = struct.pack("<iBB", 2, 0, 1)
        proto.datagram_received(
            _build_dsuc_packet(DSU_MSG_PORTS_INFO, ports_payload), ("127.0.0.1", 51000)
        )
        assert len(tr.sent) == 1

        # connection_lost with transport already None.
        proto_empty = _DsuDatagramProtocol(srv, ready=False)
        proto_empty.connection_lost(None)

        # _track_abort_close with tx=None (unset, already set, flip race).
        c_unset = threading.Event()
        srv._track_abort_close(proto_empty, loop, c_unset, tx=None)
        await asyncio.sleep(0)
        assert c_unset.is_set()

        c_set = threading.Event()
        c_set.set()
        srv._track_abort_close(proto_empty, loop, c_set, tx=None)

        c_flip = _FlipEvent(flip_after=1)
        srv._track_abort_close(proto_empty, loop, c_flip, tx=None)
        await asyncio.sleep(0)

        # _track_abort_close with real socket extra + open loop + c_sync already set.
        sock_tx = _FakeDatagramTransport(extra_socket=object())
        srv._track_abort_close(proto_empty, loop, c_set, tx=sock_tx)

        # _track_abort_close with closed loop.
        closed_loop = asyncio.new_event_loop()
        closed_loop.close()
        c_closed = threading.Event()
        srv._track_abort_close(proto_empty, closed_loop, c_closed, tx=_FakeDatagramTransport())
        assert c_closed.is_set()

        # _publish_or_invalidate with stale gen & already-set c_sync.
        inv = srv._publish_or_invalidate(
            srv._lifecycle_gen + 99,
            _FakeDatagramTransport(),
            proto_empty,
            loop,
            "127.0.0.1",
            26762,
            asyncio.Event(),
            c_set,
        )
        assert inv is c_set

        # _close_and_drain with already-set pending event and unset pending event (p_tx=None).
        soon_evt = threading.Event()
        loop.call_soon(soon_evt.set)
        await srv._close_and_drain(
            None,
            None,
            loop,
            None,
            None,
            None,
            ((c_set, None, loop), (soon_evt, None, loop)),
        )
        assert soon_evt.is_set()

        # _close_and_drain cancelled while waiting on closed_evt -> keep_live=True branch.
        never_evt = asyncio.Event()
        live_sync = threading.Event()
        drain_task = asyncio.create_task(
            srv._close_and_drain(
                _FakeDatagramTransport(), loop, loop, never_evt, live_sync, live_sync, ()
            )
        )
        await asyncio.sleep(0)
        drain_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await drain_task
        assert not live_sync.is_set()

    asyncio.run(_run())


@pytest.mark.unit
def test_w5_dsu_reply_budget_bucket_cap_and_version_rate_limit() -> None:
    """Cover per-IP bucket cap eviction, cap-full denial, and DSU_MSG_VERSION rate-limit drop."""
    srv = DsuMotionServer(host="127.0.0.1", port=26763, allow_non_loopback=True, max_clients=16)
    now = time.monotonic()
    for i in range(256):
        srv._peer_reply_buckets[f"198.51.100.{i}"] = (32.0, now - (300 - i))

    # Global tokens plenty -> evicts oldest bucket on new IP.
    assert srv._consume_reply_budget_locked("203.0.113.10", 1, now) is True
    assert "198.51.100.0" not in srv._peer_reply_buckets
    assert "203.0.113.10" in srv._peer_reply_buckets

    # Exhaust global tokens with bucket table full -> denied without adding new bucket.
    srv._global_reply_tokens = 0.0
    srv._global_reply_ts = now
    assert srv._consume_reply_budget_locked("203.0.113.11", 1, now) is False
    assert "203.0.113.11" not in srv._peer_reply_buckets

    # DSU_MSG_VERSION hits rate-limit return [] branch.
    ver_pkt = _build_dsuc_packet(DSU_MSG_VERSION, b"")
    assert srv._handle_datagram(ver_pkt, ("203.0.113.12", 52000)) == []


# ---------------------------------------------------------------------------
# Section 5: mods/downloader.py
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_w5_dl_helpers_checksums_nexus_and_filename_matching() -> None:
    """Cover pure helper missed branches in downloader.py."""
    assert _clean_version_tag("v1.0\x00bad") is None
    assert _is_primary_sidecar_checksum("mod.zip.sig", "mod.zip") is False

    assert _is_multifile_checksum_manifest("other.zip.sha256", "sha256") is False
    assert _is_multifile_checksum_manifest("sha256sums.sha256", "sums") is True
    assert _is_multifile_checksum_manifest("notes.sha256", "notes") is False
    assert _is_multifile_checksum_manifest("release_checksums.txt", "checksums") is True

    entry = _make_github_entry(sha_pattern="sha256")
    primary = {"name": "mod.zip"}
    sidecar = {"name": "mod.zip.sha256.txt", "browser_download_url": "https://github.com/a/b"}
    assert _select_github_checksum_asset(entry, [primary, sidecar], primary) == sidecar

    with pytest.raises(ValueError, match="Invalid NexusMods API key"):
        _validate_nexus_api_key(entry, cast(Any, 12345))

    gh_with_mods_page = _make_github_entry(page_url="https://github.com/org/mods/12345")
    assert _extract_catalog_nexus_num_id(gh_with_mods_page) == "12345"
    gh_plain = _make_github_entry(page_url="https://github.com/org/repo")
    assert _extract_catalog_nexus_num_id(gh_plain) is None

    case_cat = _CaseCatalog([gh_plain])
    assert match_nexus_mod_id_from_filename("nodash.zip", case_cat) is None
    assert match_nexus_mod_id_from_filename("MyMod-v1.2.zip", case_cat) is None
    assert match_nexus_mod_id_from_filename("MyMod-999-1-0.zip", case_cat) is None


@pytest.mark.unit
def test_w5_dl_staging_paths_locks_cancel_batch_and_list_staged(tmp_path: pathlib.Path) -> None:
    """Cover _get_mod_lock reuse, _resolve_staging_paths, prune, cancel_event & allow_unverified."""
    staging = (tmp_path / "staging").resolve()
    staging.mkdir()
    entry = _make_github_entry(mod_id="gh_unverified")
    zip_payload = _make_zip_bytes({"readme.txt": b"hi"})
    asset_url = "https://github.com/example/demo-mod/releases/download/v1.0/mod.zip"
    release_json = json.dumps(
        {
            "tag_name": "v1.0",
            "assets": [{"name": "mod.zip", "browser_download_url": asset_url}],
        }
    ).encode("utf-8")
    fetcher = _StaticFetcher(
        {
            entry.release_api_url: HttpResponseData(status=200, headers={}, body=release_json),
            asset_url: HttpResponseData(status=200, headers={}, body=zip_payload),
        }
    )
    catalog = ModCatalog(entries=[entry])
    dl = ModDownloader(catalog=catalog, staging_root=staging, fetcher=fetcher)

    async def _run() -> None:
        lock1 = dl._get_mod_lock("gh_unverified")
        lock2 = dl._get_mod_lock("GH_UNVERIFIED")
        assert lock1 is lock2

        batch = await dl.download_batch(["gh_unverified"], allow_unverified=True)
        assert len(batch["staged"]) == 1
        assert batch["errors"] == []

    asyncio.run(_run())

    # _resolve_staging_paths traversal and symlink/junction artifact checks.
    with pytest.raises(ValueError, match="Path traversal detected in staging directory"):
        dl._resolve_staging_paths("../escape", "a.zip")
    with pytest.raises(ValueError, match="Path traversal detected in staged artifact"):
        dl._resolve_staging_paths("gh_unverified", "../escape.zip")

    outside = tmp_path / "outside_dl"
    outside.mkdir()
    junc_artifact = staging / "gh_unverified" / "link.zip"
    _create_junction(outside, junc_artifact)
    try:
        with pytest.raises(ValueError, match="staged artifact path"):
            dl._resolve_staging_paths("gh_unverified", "link.zip")
    finally:
        _remove_junction(junc_artifact)

    # _prune_superseded_staged_files skips nested directories.
    sub_dir = staging / "gh_unverified" / "keep_subdir"
    sub_dir.mkdir()
    dl._prune_superseded_staged_files(staging / "gh_unverified", "mod.zip")
    assert sub_dir.is_dir()

    # _write_staged_artifact pre-cancelled & flip-cancelled after commit.
    pre_cancel = threading.Event()
    pre_cancel.set()
    digest = hashlib.sha256(zip_payload).hexdigest()
    with pytest.raises(RuntimeError, match="cancelled before commit"):
        dl._write_staged_artifact(
            entry=entry, filename="mod.zip", content=zip_payload, digest=digest,
            expected_sha=None, sha_verified=None, source_url=asset_url, cancel_event=pre_cancel,
        )

    old_extra = staging / "gh_unverified" / "old.zip"
    old_extra.write_bytes(b"old")
    rec = dl._write_staged_artifact(
        entry=entry, filename="mod.zip", content=zip_payload, digest=digest,
        expected_sha=None, sha_verified=None, source_url=asset_url,
        cancel_event=_FlipEvent(flip_after=1),
    )
    assert rec.filename == "mod.zip"
    assert old_extra.exists()

    # list_staged parent mismatch skip on unnormalized _root.
    unnorm_dl = ModDownloader(catalog=catalog, staging_root=staging, fetcher=fetcher)
    unnorm_dl._root = tmp_path / "x" / ".." / "staging"
    assert unnorm_dl.list_staged() == []


# ---------------------------------------------------------------------------
# Section 6: mods/_dsx_transport.py
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_w5_dsx_close_raw_socket_activate_and_worker_loop() -> None:
    """Cover _close_raw_socket non-callable close, activate guards & deterministic worker loop."""
    tr_noclose = _FakeDatagramTransport(extra_socket=object())
    dsx_close_raw_socket(tr_noclose)
    assert tr_noclose.closed_calls == 0

    owner = _FakeDsxOwner()
    proto = _DsxDatagramProtocol(owner, active=False)
    proto.activate(bound_port=None)
    assert proto._active is True
    assert proto._bound_port is None

    # _join_worker with no live thread.
    proto._join_worker(0.05)

    # activate() after closed_sync_evt is set stays inactive.
    proto.deactivate()
    proto.closed_sync_evt.set()
    proto.activate(bound_port=6969)
    assert proto._active is False

    # _enqueue_datagram while _worker_closed=True returns immediately.
    loop = asyncio.new_event_loop()
    try:
        proto._enqueue_datagram(loop, _FakeDatagramTransport(), b"x", ("127.0.0.1", 50000), 6969)
        assert not proto._pending_datagrams
    finally:
        loop.close()

    # Deterministic _datagram_worker_loop covering closing transport, handler error,
    # loop=None reply skip, and _worker_thread is not current_thread.
    calls: list[bytes] = []

    def _mixed_handler(data: bytes, _addr: tuple[Any, ...]) -> bytes | None:
        calls.append(data)
        if data == b"err":
            raise RuntimeError("handler boom")
        proto2._worker_closed = True
        return b"reply"

    proto2 = _DsxDatagramProtocol(_FakeDsxOwner(handler=_mixed_handler), active=True)
    proto2._worker_loop = None
    proto2._worker_thread = None
    proto2._pending_datagrams.append(
        (_FakeDatagramTransport(closing=True), b"skip", ("127.0.0.1", 50001), 6969)
    )
    proto2._pending_datagrams.append(
        (_FakeDatagramTransport(closing=False), b"err", ("127.0.0.1", 50002), 6969)
    )
    proto2._pending_datagrams.append(
        (_FakeDatagramTransport(closing=False), b"ok", ("127.0.0.1", 50003), 6969)
    )
    proto2._datagram_worker_loop()
    assert calls == [b"err", b"ok"]


@pytest.mark.unit
def test_w5_dsx_worker_queue_eviction_and_live_join() -> None:
    """Cover _enqueue_datagram queue eviction and teardown_transport live worker join."""
    entered = threading.Event()
    release = threading.Event()

    def _blocking_handler(data: bytes, _addr: tuple[Any, ...]) -> bytes | None:
        if data == b"first":
            entered.set()
            release.wait(timeout=2.0)
        return None

    async def _run() -> None:
        loop = asyncio.get_running_loop()
        owner = _FakeDsxOwner(handler=_blocking_handler)
        proto = _DsxDatagramProtocol(owner, active=True)
        tr = _FakeDatagramTransport()
        proto.connection_made(tr)
        try:
            proto._enqueue_datagram(loop, tr, b"first", ("127.0.0.1", 50010), 6969)
            assert await asyncio.to_thread(entered.wait, 2.0)
            with proto._worker_cond:
                proto._pending_datagrams.append((tr, b"stale", ("127.0.0.1", 50011), 6969))
                proto._pending_bytes = _MAX_PENDING_DATAGRAM_BYTES
            # Triggers eviction of b"stale" due to byte cap.
            proto._enqueue_datagram(loop, tr, b"fresh", ("127.0.0.1", 50012), 6969)
            assert proto._has_live_worker() is True
            # Brief non-blocking-style join while worker is still alive hits thread.join branch.
            proto._join_worker(0.01)
            release.set()
            await teardown_transport(None, proto, loop, loop, timeout_s=2.0)
            assert proto._has_live_worker() is False
        finally:
            release.set()
            proto._join_worker(2.0)

    asyncio.run(_run())


@pytest.mark.integration
def test_w5_dsx_teardown_same_and_foreign_loop() -> None:
    """Cover _teardown_same_loop & _teardown_foreign_loop closed/detached/cancelled branches."""
    foreign_loop = asyncio.new_event_loop()
    loop_ready = threading.Event()

    def _run_foreign() -> None:
        asyncio.set_event_loop(foreign_loop)
        foreign_loop.call_soon(loop_ready.set)
        foreign_loop.run_forever()

    bg = threading.Thread(target=_run_foreign, name="w5-dsx-foreign-loop")
    bg.start()
    try:
        assert loop_ready.wait(timeout=2.0)

        async def _check() -> None:
            closed_loop = asyncio.new_event_loop()
            closed_loop.close()
            tr_closed = _FakeDatagramTransport()
            await _teardown_same_loop(
                tr_closed, None, closed_loop, proto_attached=False, timeout_s=0.1
            )

            tr_detached = _FakeDatagramTransport()
            await _teardown_same_loop(
                tr_detached, None, asyncio.get_running_loop(), proto_attached=False, timeout_s=0.1
            )
            assert tr_detached.closed_calls == 1

            # _teardown_foreign_loop with proto_attached=False schedules close & returns.
            closed_on_foreign = threading.Event()
            tr_foreign = _FakeDatagramTransport(on_close=closed_on_foreign.set)
            await _teardown_foreign_loop(
                tr_foreign, None, foreign_loop, proto_attached=False, timeout_s=0.5
            )
            assert await asyncio.to_thread(closed_on_foreign.wait, 2.0)

            # _teardown_foreign_loop cancelled while waiting on closed_sync_evt.
            proto_stuck = _DsxDatagramProtocol(_FakeDsxOwner(), active=True)
            tr_stuck = _FakeDatagramTransport()
            proto_stuck.connection_made(tr_stuck)
            td_task = asyncio.create_task(
                _teardown_foreign_loop(
                    tr_stuck, proto_stuck, foreign_loop, proto_attached=True, timeout_s=5.0
                )
            )
            await asyncio.sleep(0)
            td_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await td_task
            proto_stuck.closed_sync_evt.set()

        asyncio.run(_check())
    finally:
        foreign_loop.call_soon_threadsafe(foreign_loop.stop)
        bg.join(timeout=2.0)
        foreign_loop.close()


@pytest.mark.unit
def test_w5_dsx_cross_loop_gate_and_closed_loop_task_cancel() -> None:
    """Cover _CrossLoopGate wake/handoff/cancel-after-handoff and closed-loop task helpers."""
    lock = threading.Lock()
    gate = _CrossLoopGate(lock)

    # _handoff_locked outside a running loop with done waiter & broken loop waiter.
    closed_loop = asyncio.new_event_loop()
    done_fut: asyncio.Future[None] = closed_loop.create_future()
    done_fut.set_result(None)
    closed_loop.close()
    w_done = _GateWaiter(loop=closed_loop, fut=done_fut, settled=True)
    gate._wake_waiter(w_done)

    class _ClosedButAppearsRunningLoop(asyncio.SelectorEventLoop):
        def __init__(self) -> None:
            self._spoof = False
            super().__init__()

        def is_closed(self) -> bool:
            return False if self._spoof else super().is_closed()

        def is_running(self) -> bool:
            return True if self._spoof else super().is_running()

    err_loop = _ClosedButAppearsRunningLoop()
    err_loop.close()
    err_loop._spoof = True
    open_loop = asyncio.new_event_loop()
    try:
        pending_fut: asyncio.Future[None] = open_loop.create_future()
        w_done2 = _GateWaiter(loop=closed_loop, fut=done_fut)
        w_err = _GateWaiter(loop=err_loop, fut=pending_fut)
        with lock:
            gate._busy = True
            gate._waiters.append(w_done2)
            gate._waiters.append(w_err)
            gate._handoff_locked()
        assert w_done2.settled is True
        assert w_err.settled is True
        assert gate._busy is False
    finally:
        open_loop.close()

    # Pending task on an already-closed foreign loop for cancel_stale_task & cancel_loop_task.
    dead_loop = asyncio.new_event_loop()
    never_ev = asyncio.Event()

    async def _park() -> None:
        await never_ev.wait()

    stale_task: asyncio.Task[None] = dead_loop.create_task(_park())
    dead_loop.call_soon(dead_loop.stop)
    dead_loop.run_forever()
    dead_loop.close()
    cancel_stale_task(stale_task)

    # acquire() cancelled after handoff passes ownership to third waiter.
    async def _check_cancel_after_handoff() -> None:
        loop = asyncio.get_running_loop()
        g2 = _CrossLoopGate(threading.Lock())
        await g2.acquire()
        t_b = asyncio.create_task(g2.acquire())
        t_c = asyncio.create_task(g2.acquire())
        await asyncio.sleep(0)
        with g2._lock:
            g2._handoff_locked()
        # Schedule cancel after _wake_waiter resolves fut so t_b hits handed_off & not settled.
        loop.call_soon(t_b.cancel)
        with pytest.raises(asyncio.CancelledError):
            await t_b
        await t_c
        with g2._lock:
            g2._handoff_locked()
        assert g2._busy is False

        await cancel_loop_task(threading.Lock(), lambda: stale_task)
        assert stale_task.get_loop().is_closed()

    asyncio.run(_check_cancel_after_handoff())


# ---------------------------------------------------------------------------
# Section 7: telemetry/receivers.py
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_w5_receivers_persistent_shm_counter_and_read_i32_off4() -> None:
    """Cover _is_counter_unchanged_locked fallback and read_i32_off4 non-cached branches."""
    buf = ctypes.create_string_buffer(32)
    struct.pack_into("<ii", buf, 0, 1, 42)
    addr = ctypes.addressof(buf)

    v_scs = _PersistentWin32ShmView(r"Local\w5_test_scs", 32, seqlock_slice=(8, 16))
    assert v_scs._is_counter_unchanged_locked(addr, 0, scs_active_check=False) is False

    # seqlock_slice=(0, 4) makes _c_i32_off4 None -> read_i32_off4 falls back to _read_view_bytes.
    v_seq = _PersistentWin32ShmView(r"Local\w5_test_seq", 16, seqlock_slice=(0, 4))
    v_seq._view = addr
    try:
        assert v_seq.read_i32_off4() == 42
    finally:
        v_seq._view = None

    # size=4 makes _c_i32_off4 None and len(raw) < 8 -> returns None.
    v_small = _PersistentWin32ShmView(r"Local\w5_test_small", 4)
    v_small._view = addr
    try:
        assert v_small.read_i32_off4() is None
    finally:
        v_small._view = None


@pytest.mark.unit
def test_w5_receivers_task_helpers_and_manager_lifecycle() -> None:
    """Cover task live/wait helpers, source validation, socket cleanup race & AC None parser."""
    assert _is_task_live(None) is False

    mgr = TelemetryManager(forza_port=-1, f1_port=-1, beamng_port=-1, codemasters_port=-1)
    assert mgr._is_run_active(None) is False
    assert mgr._install_sockets_for_gen(999, 60.0, None, threading.Event()) is False

    with pytest.raises(ValueError, match="frozenset"):
        TelemetryManager._validate_sources(cast(Any, ["forza"]))
    with pytest.raises(ValueError, match="Unsupported telemetry source"):
        TelemetryManager._validate_sources(frozenset({"bogus"}))

    # _close_sockets closes real UDP socket cleanly.
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", 0))
    mgr._sockets["forza"] = udp
    mgr._bound_ports["forza"] = int(udp.getsockname()[1])
    mgr._close_sockets()
    assert mgr._sockets == {}
    assert mgr.bound_ports == {}

    # _cleanup_resources skips SHM close when _lifecycle_gen advances during socket close.
    mut_sock = _MutatingCloseSocket(mgr)
    mgr._sockets["forza"] = cast(socket.socket, mut_sock)
    gen_before = mgr._lifecycle_gen
    mgr._cleanup_resources(expected_gen=gen_before)
    assert mut_sock.closed is True
    assert mgr._lifecycle_gen == gen_before + 1

    # _poll_ac_source when parser returns None for valid-length buffer with pkt_id > 0.
    ac_raw = bytearray(AC_PHYSICS_MIN_LEN)
    struct.pack_into("<i", ac_raw, 0, 7)
    mgr_ac = TelemetryManager(
        forza_port=-1,
        f1_port=-1,
        beamng_port=-1,
        codemasters_port=-1,
        shm_reader=lambda _name, _sz: bytes(ac_raw),
    )
    assert mgr_ac._poll_ac_source("ac_evo", AC_SHM_NAME, lambda _raw: None) is None
    assert mgr_ac._last_ac_pkt_id["ac_evo"] == -1

    # _wait_foreign_task_done timeout branch & _spawn_poll_task inactive/race branches.
    async def _run_async() -> None:
        loop = asyncio.get_running_loop()
        hold = asyncio.Event()

        async def _wait_hold() -> None:
            await hold.wait()

        task = asyncio.create_task(_wait_hold())
        try:
            _wait_foreign_task_done(task, loop, threading.Event(), timeout_s=0.0)
            assert not task.done()
        finally:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

        inactive_mgr = _SpawnInactiveTelemetryManager(
            forza_port=-1, f1_port=-1, beamng_port=-1, codemasters_port=-1
        )
        inactive_mgr._spawn_poll_task(0, 60.0, None)
        assert inactive_mgr._task is None

        race_mgr = _SpawnRaceTelemetryManager()
        race_mgr._spawn_poll_task(0, 60.0, None)
        await asyncio.sleep(0)
        assert race_mgr.bumped is True
        assert race_mgr._task is None

    asyncio.run(_run_async())


# ---------------------------------------------------------------------------
# Section 8: mods/_installer_archive.py
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_w5_archive_leaf_label_clean_tag_and_stage_manifest_meta() -> None:
    """Cover _extract_leaf_label, _clean_short_tag & _validate_stage_manifest_meta guards."""
    assert _extract_leaf_label(cast(Any, 123)) == ""
    assert _extract_leaf_label("   ") == ""
    assert _extract_leaf_label("././.") == ""
    assert _extract_leaf_label("C:") == ""
    assert _extract_leaf_label("games/..") == ""
    assert _extract_leaf_label("D:/Games/Cyberpunk") == "Cyberpunk"

    assert _clean_short_tag("bad\x01tag") == ""
    assert _clean_short_tag(" v1.2 ") == "v1.2"

    with pytest.raises(ValueError, match="Corrupt stage manifest sha256"):
        _validate_stage_manifest_meta({"sha256": "not-a-hex-sha"}, "mod1")
    with pytest.raises(ValueError, match="Corrupt stage manifest"):
        _validate_stage_manifest_meta({"staged_path": 999}, "mod1")


@pytest.mark.unit
def test_w5_archive_rollback_extract_copy_staged_list_and_handoff(
    tmp_path: pathlib.Path,
) -> None:
    """Cover rollback missing-bkp, junction backup dir, rollback_state=None, traversal & handoff."""
    target = (tmp_path / "game").resolve()
    staging = (tmp_path / "staging").resolve()
    backups = (tmp_path / "backups").resolve()
    target.mkdir()
    staging.mkdir()
    backups.mkdir()

    # _rollback_changes with require_backups=False & absent backup file -> (0, 0).
    empty_bkp_files = backups / "m_empty" / "files"
    empty_bkp_files.mkdir(parents=True)
    rb_empty = _rollback_changes(
        target, empty_bkp_files, [], ["missing.txt"], require_backups=False
    )
    assert rb_empty == (0, 0)

    # _extract_members_atomic_impl rejects real Windows junction backup_files_dir.
    zip_bytes = _make_zip_bytes({"sub/file.txt": b"data"})
    outside = tmp_path / "outside_arch"
    outside.mkdir()
    junc_bkp = backups / "junc_files"
    _create_junction(outside, junc_bkp)
    try:
        with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
            members = inspect_zip_members(zf, target)
            with pytest.raises(ValueError, match="symlink/junction backup files directory"):
                _extract_members_atomic_impl(zf, members, target, junc_bkp, 1024 * 1024)
    finally:
        _remove_junction(junc_bkp)

    # _extract_members_atomic_impl failure with rollback_state=None (target is a directory).
    (target / "sub" / "file.txt").mkdir(parents=True)
    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
        members = inspect_zip_members(zf, target)
        with pytest.raises(ValueError, match="target is a directory"):
            _extract_members_atomic_impl(
                zf, members, target, empty_bkp_files, 1024 * 1024, rollback_state=None
            )

    # _copy_staged_zip_atomic_impl path traversal guard on safe_name.
    with pytest.raises(ValueError, match="Path traversal detected in staged ZIP destination"):
        _copy_staged_zip_atomic_impl(staging, "mod1", "../escape.zip", zip_bytes)

    # _list_installed_manifests_impl parent mismatch on unnormalized backup_root.
    m1_dir = backups / "m1"
    m1_dir.mkdir()
    (m1_dir / "install_manifest.json").write_text(
        json.dumps({"mod_id": "m1", "target_dir": str(target)}), encoding="utf-8"
    )
    unnorm_backups = tmp_path / "x" / ".." / "backups"
    assert _list_installed_manifests_impl(unnorm_backups) == []

    # _handoff_overlapping_uninstall_locked wrapper delegates cleanly.
    dc, db = _handoff_overlapping_uninstall_locked(
        backups, "m1", m1_dir, target, ["a.txt"], [], (1, 1.0, "m1")
    )
    assert dc == ["a.txt"]
    assert db == []
