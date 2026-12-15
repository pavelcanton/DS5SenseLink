"""Tier-1 TDD regression proofs for Stage 2A Phase 4.1B (P41B_DOCTOR_PII, 12 Spec IDs)."""

from __future__ import annotations

import collections
import contextlib
import ctypes
import json
import logging
import os
import pathlib
import sys
import threading
import time
from collections.abc import Iterator
from typing import Any

import pytest

from dualsense_bridge.doctor import (
    DiagnosticItem,
    DiagnosticReport,
    _diag_log,
    _fs_primitives,
    _scrub,
    report_export,
)


@contextlib.contextmanager
def _ntfs_junction(link_path: pathlib.Path, target_dir: pathlib.Path) -> Iterator[pathlib.Path]:
    import _winapi

    target_dir.mkdir(parents=True, exist_ok=True)
    _winapi.CreateJunction(str(target_dir.resolve()), str(link_path))
    try:
        yield link_path
    finally:
        with contextlib.suppress(OSError):
            os.rmdir(link_path)


def _open_shared_read_handle(path: pathlib.Path) -> int:
    k32 = ctypes.windll.kernel32
    k32.CreateFileW.restype = ctypes.c_void_p
    handle = int(
        k32.CreateFileW(
            str(path),
            0x80000000,  # GENERIC_READ
            0x00000001 | 0x00000002,  # FILE_SHARE_READ | FILE_SHARE_WRITE (no DELETE!)
            None,
            3,  # OPEN_EXISTING
            0x80,
            None,
        )
    )
    if handle in (0, -1, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF):
        raise OSError(f"CreateFileW failed for {path}")
    return handle


def _close_win32_handle(handle: int) -> None:
    ctypes.windll.kernel32.CloseHandle(ctypes.c_void_p(handle))


# ---------------------------------------------------------------------------
# CONCURRENCY-004 (P0): Atomic install_diagnostic_logging prevents FD leaks & self-hook recursion
# ---------------------------------------------------------------------------
def test_p41b_concurrency_004_atomic_install_no_leaked_handlers_or_self_hook(
    tmp_path: pathlib.Path,
) -> None:
    pkg_logger = logging.getLogger("dualsense_bridge")
    _diag_log.shutdown_diagnostic_logging()
    baseline_handlers = list(pkg_logger.handlers)
    orig_sys = sys.excepthook
    orig_thr = threading.excepthook
    try:
        for i in range(20):
            barrier = threading.Barrier(2)
            errors: list[BaseException] = []
            d1 = tmp_path / f"run_{i}_a"
            d2 = tmp_path / f"run_{i}_b"

            def _worker(
                target_dir: pathlib.Path,
                bar: threading.Barrier,
                err_out: list[BaseException],
            ) -> None:
                try:
                    bar.wait(timeout=3.0)
                    _diag_log.install_diagnostic_logging(data_dir=target_dir, debug_log=False)
                except BaseException as exc:
                    err_out.append(exc)

            t1 = threading.Thread(target=_worker, args=(d1, barrier, errors))
            t2 = threading.Thread(target=_worker, args=(d2, barrier, errors))
            t1.start()
            t2.start()
            t1.join(timeout=5.0)
            t2.join(timeout=5.0)
            assert not errors, f"install_diagnostic_logging raised: {errors}"
            assert _diag_log._ORIG_SYS_HOOK is not _diag_log._sys_crash_hook
            assert _diag_log._ORIG_THREAD_HOOK is not _diag_log._thread_crash_hook
            added = [h for h in pkg_logger.handlers if h not in baseline_handlers]
            assert len(added) <= 2, f"Leaked handlers during concurrent install: {len(added)}"
            _diag_log.shutdown_diagnostic_logging()
            leaked = [h for h in pkg_logger.handlers if h not in baseline_handlers]
            assert leaked == [], f"Leaked handlers after shutdown: {leaked}"
    finally:
        _diag_log.shutdown_diagnostic_logging()
        sys.excepthook = orig_sys
        threading.excepthook = orig_thr


# ---------------------------------------------------------------------------
# CONCURRENCY-012 (P1): _GuardedRotatingFileHandler unified lock & closed guard
# ---------------------------------------------------------------------------
def test_p41b_concurrency_012_guarded_rotating_handler_unified_lock_and_closed_guard(
    tmp_path: pathlib.Path,
) -> None:
    log_path = tmp_path / "logs" / "bridge.log"
    gh = _diag_log._GuardedRotatingFileHandler(log_path, level=logging.INFO)
    assert gh.lock is gh._inner.lock
    rec = logging.LogRecord(
        "dualsense_bridge.test", logging.WARNING, __file__, 1, "post-close check", (), None
    )
    gh.close()
    gh.emit(rec)
    assert gh._inner.stream is None
    assert not log_path.exists()

    # Barrier-synchronized concurrent emit() vs close() MUST never leak an open stream
    for idx in range(20):
        lp = tmp_path / "race" / f"b_{idx}.log"
        h = _diag_log._GuardedRotatingFileHandler(lp, level=logging.INFO)
        barrier = threading.Barrier(2)

        def _do_emit(handler: Any = h, b: threading.Barrier = barrier) -> None:
            b.wait(timeout=2.0)
            handler.emit(rec)

        t = threading.Thread(target=_do_emit)
        t.start()
        barrier.wait(timeout=2.0)
        h.close()
        t.join(timeout=2.0)
        assert h._inner.stream is None


# ---------------------------------------------------------------------------
# BUG-010 (P1): read_last_crash handles BOM, rejects NaN/Inf/deep JSON/bad schema_version
# ---------------------------------------------------------------------------
def test_p41b_bug_010_read_last_crash_strict_json_bom_depth_and_schema(
    tmp_path: pathlib.Path,
) -> None:
    logs_dir = tmp_path / "logs"
    logs_dir.mkdir()
    crash_file = logs_dir / "last_crash.json"

    # 1. Deep nested JSON must return None (NOT raise RecursionError)
    crash_file.write_text("[" * 5000 + "]" * 5000, encoding="utf-8")
    assert _diag_log.read_last_crash(data_dir=tmp_path) is None

    crash_file.write_text('{"a":' * 40 + "1" + "}" * 40, encoding="utf-8")
    assert _diag_log.read_last_crash(data_dir=tmp_path) is None

    # 2. Non-finite JSON constants and overflow float must return None
    for bad_json in (
        '{"schema_version": 1, "metric": NaN}',
        '{"schema_version": 1, "metric": Infinity}',
        '{"schema_version": 1, "metric": -Infinity}',
        '{"schema_version": 1, "metric": 1e500}',
        '{"schema_version": 999, "message": "future"}',
        '{"schema_version": true, "message": "bool"}',
    ):
        crash_file.write_text(bad_json, encoding="utf-8")
        assert _diag_log.read_last_crash(data_dir=tmp_path) is None, f"Accepted bad: {bad_json}"

    # 3. UTF-8 BOM valid JSON must succeed
    crash_file.write_bytes(
        "\ufeff".encode()
        + json.dumps({"schema_version": 1, "message": "bom ok"}).encode("utf-8")
    )
    parsed = _diag_log.read_last_crash(data_dir=tmp_path)
    assert isinstance(parsed, dict) and parsed["message"] == "bom ok"


# ---------------------------------------------------------------------------
# BUG-055 (P1): Bounded UTF-8 last_crash, Windows rollover retry/share & clean log tail
# ---------------------------------------------------------------------------
def test_p41b_bug_055_bounded_cyrillic_crash_rollover_and_clean_log_tail(
    tmp_path: pathlib.Path,
) -> None:
    # 1. Cyrillic traceback must stay <= _MAX_CRASH_BYTES and reload cleanly via read_last_crash
    huge_cyrillic = "\n".join(f"Строка ошибки {i}: " + ("Ж" * 450) for i in range(45))
    try:
        raise RuntimeError(huge_cyrillic)
    except RuntimeError as exc:
        _diag_log.record_unhandled_exception(
            type(exc), exc, exc.__traceback__, data_dir=tmp_path
        )
    crash_path = tmp_path / "logs" / "last_crash.json"
    assert crash_path.exists()
    assert crash_path.stat().st_size <= _diag_log._MAX_CRASH_BYTES
    reloaded = _diag_log.read_last_crash(data_dir=tmp_path)
    assert isinstance(reloaded, dict) and reloaded["exception_type"] == "RuntimeError"

    # 2. read_bounded_log_tail: max_lines=0 returns [], and mid-line seek drops chopped fragment
    log_path = tmp_path / "logs" / "bridge.log"
    secret_line = r"D:\AliceSecret\private_notes.txt " + ("X" * 800) + "\n"
    log_path.write_text(secret_line * 200, encoding="utf-8")
    assert _diag_log.read_bounded_log_tail(data_dir=tmp_path, max_lines=0) == []
    assert _diag_log.read_bounded_log_tail(data_dir=tmp_path, max_lines=-5) == []
    tail = _diag_log.read_bounded_log_tail(data_dir=tmp_path, max_lines=200)
    assert len(tail) > 0
    for line in tail:
        assert "AliceSecret" not in line, f"Chopped seek fragment leaked PII: {line[:80]!r}"
        assert line.startswith("<path> "), f"Chopped mid-line prefix returned: {line[:60]!r}"

    # 3. Rollover retry on Windows when a transient lock releases quickly
    roll_dir = tmp_path / "roll"
    roll_log = roll_dir / "bridge.log"
    roll_dir.mkdir()
    roll_log.write_text("A" * (_diag_log.DIAG_LOG_MAX_BYTES + 100), encoding="utf-8")
    gh = _diag_log._GuardedRotatingFileHandler(roll_log, level=logging.INFO)
    h_lock = _open_shared_read_handle(roll_log)
    rel_ev = threading.Event()

    def _release_soon() -> None:
        rel_ev.wait(timeout=0.04)
        _close_win32_handle(h_lock)

    releaser = threading.Thread(target=_release_soon, daemon=True)
    releaser.start()
    try:
        rec = logging.LogRecord(
            "dualsense_bridge.roll", logging.WARNING, __file__, 1, "rollover line", (), None
        )
        gh.emit(rec)
    finally:
        rel_ev.set()
        releaser.join(timeout=2.0)
        gh.close()
    assert (roll_dir / "bridge.log.1").exists()

    # 4. Second rollover when existing bridge.log.1 is transiently locked MUST retry & succeed
    roll_log.write_text("B" * (_diag_log.DIAG_LOG_MAX_BYTES + 100), encoding="utf-8")
    gh2 = _diag_log._GuardedRotatingFileHandler(roll_log, level=logging.INFO)
    h_lock2 = _open_shared_read_handle(roll_dir / "bridge.log.1")
    rel_ev2 = threading.Event()

    def _release_soon2() -> None:
        rel_ev2.wait(timeout=0.04)
        _close_win32_handle(h_lock2)

    releaser2 = threading.Thread(target=_release_soon2, daemon=True)
    releaser2.start()
    try:
        rec2 = logging.LogRecord(
            "dualsense_bridge.roll", logging.WARNING, __file__, 2, "second rollover ok", (), None
        )
        gh2.emit(rec2)
    finally:
        rel_ev2.set()
        releaser2.join(timeout=2.0)
        gh2.close()
    assert "second rollover ok" in roll_log.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# SEC-027 (P1): _diag_log._has_reparse_ancestor inspects raw components before '..' collapse
# ---------------------------------------------------------------------------
def test_p41b_sec_027_has_reparse_ancestor_before_dotdot_collapse(tmp_path: pathlib.Path) -> None:
    assert sys.platform == "win32"
    real_dir = tmp_path / "real_target"
    real_dir.mkdir()
    (real_dir / "logs").mkdir()
    junc_path = tmp_path / "junc_dir"
    prev_cwd = os.getcwd()
    with _ntfs_junction(junc_path, real_dir):
        try:
            os.chdir(tmp_path)
            rel_dotdot = pathlib.Path("junc_dir") / ".." / "real_target" / "logs"
            assert _diag_log._has_reparse_ancestor(rel_dotdot) is True
        finally:
            os.chdir(prev_cwd)


# ---------------------------------------------------------------------------
# SEC-002 (P0): stage_artifact_commit_atomic checks dest.parent junctions & preserves huge manifest
# ---------------------------------------------------------------------------
def test_p41b_sec_002_stage_artifact_commit_parent_junction_and_oversized_manifest(
    tmp_path: pathlib.Path,
) -> None:
    assert sys.platform == "win32"
    mod_dir = tmp_path / "mod_stage"
    mod_dir.mkdir()
    outside = tmp_path / "outside_victim"
    outside.mkdir()
    junc_parent = tmp_path / "junc_parent"

    # 1. NTFS junction as dest.parent MUST be rejected before writing outside
    with _ntfs_junction(junc_parent, outside):
        with pytest.raises(ValueError):
            _fs_primitives.stage_artifact_commit_atomic(
                mod_dir, junc_parent / "escaped.bin", b"ESCAPED_PAYLOAD", {"ver": "1.0"}
            )
        assert not (outside / "escaped.bin").exists()

    # 2. Pre-existing oversized stage_manifest.json MUST fail closed and NOT be deleted on failure
    mod_dir2 = tmp_path / "mod_oversized"
    mod_dir2.mkdir()
    mf_path = mod_dir2 / "stage_manifest.json"
    oversized_bytes = b'{"x":"' + (b"A" * (_fs_primitives.MAX_MANIFEST_BYTES + 200)) + b'"}'
    mf_path.write_bytes(oversized_bytes)
    dest_dir_collision = tmp_path / "dest_is_dir"
    dest_dir_collision.mkdir()
    with pytest.raises(ValueError, match="Oversized"):
        _fs_primitives.stage_artifact_commit_atomic(
            mod_dir2, dest_dir_collision, b"NEW_DATA", {"ver": "2.0"}
        )
    assert mf_path.exists()
    assert mf_path.read_bytes() == oversized_bytes


# ---------------------------------------------------------------------------
# SEC-003 (P0): scrub_url_secrets strips URL query/fragment before extra_secrets & handles IPv6
# ---------------------------------------------------------------------------
def test_p41b_sec_003_scrub_url_secrets_order_ipv6_and_percent_variants() -> None:
    # 1. extra_secrets inserting <redacted> MUST NOT terminate _URL_SECRET_RE early
    out1 = _fs_primitives.scrub_url_secrets(
        "https://api.example.com/v1/mod?token=ABC&sig=LEAKED_SIG_999&user=alice_priv#frag_secret",
        extra_secrets=("?token=ABC",),
    )
    assert "LEAKED_SIG_999" not in out1
    assert "alice_priv" not in out1
    assert "frag_secret" not in out1

    # 2. Short-before-long extra_secrets MUST NOT leak suffix
    out2 = _fs_primitives.scrub_url_secrets(
        "https://ex.com/abcdef?z=TAIL_SECRET",
        extra_secrets=("ab", "abcdef"),
    )
    assert "cdef" not in out2
    assert "TAIL_SECRET" not in out2

    # 3. IPv6 bracketed hosts (including RFC6874 zone IDs) & bracketed query keys
    out3 = _fs_primitives.scrub_url_secrets("https://[::1]:8080/callback#session_bearer_SECRET999")
    assert "SECRET999" not in out3
    out4 = _fs_primitives.scrub_url_secrets("https://[2001:db8::1]:8080/dl?RAWSECRETTOKEN999")
    assert "RAWSECRETTOKEN999" not in out4
    out4b = _fs_primitives.scrub_url_secrets(
        "https://[fe80::1%25en0~corp_nic]:8080/dl?RAWZONE999#frag_zone_secret"
    )
    assert "RAWZONE999" not in out4b and "frag_zone_secret" not in out4b
    assert "corp_nic" not in out4b
    out4c = _fs_primitives.scrub_url_secrets(
        "https://example.com/api?filter[token]=LEAKED_BRACKET_999&arr[]=LEAKED_ARR#frag_brk"
    )
    assert "LEAKED_BRACKET_999" not in out4c and "LEAKED_ARR" not in out4c
    assert "frag_brk" not in out4c
    out4d = _fs_primitives.scrub_url_secrets(
        "https://example.com/p\x0b?rawtoken999&a=synth_leak_2#frag_ctrl_3"
    )
    assert "rawtoken999" not in out4d and "synth_leak_2" not in out4d
    assert "frag_ctrl_3" not in out4d
    out4e = _fs_primitives.scrub_url_secrets("GET /dl\x00?synth_bare_nul_q")
    assert "synth_bare_nul_q" not in out4e
    assert _fs_primitives.scrub_url_secrets("\x1b[31mhttps://example.com/dl\x1b[0m") == (
        "https://example.com/dl"
    )
    for raw_u, sec in (
        ("https://example.com/p?token=abc\x1b[31m&sig=synth_secret_999", "synth_secret_999"),
        ("https://example.com/p\x1b[31m#frag_secret_999", "frag_secret_999"),
        ("https://example.com/p\u200b#frag_zw_999", "frag_zw_999"),
        ("https://example.com/p\ufeff#frag_bom_999", "frag_bom_999"),
        ("https://user:pa\x00ss@example.com/p", "user:pa"),
        ("https://user:pa\x1b[31mss@example.com/p?k=synth_sec_999", "synth_sec_999"),
        ("https://example.com/p\x0b?a=1\x0b#bar_secret_999", "bar_secret_999"),
    ):
        u_out = _fs_primitives.scrub_url_secrets(raw_u)
        assert sec not in u_out and "[31m" not in u_out, f"{sec!r} leaked in {u_out!r}"

    # 4. Lowercase, mixed-case, safe='/' & '+' form-encoded extra_secrets MUST be redacted
    out5 = _fs_primitives.scrub_url_secrets(
        "https://example.com/p/tok%2fsecret%3Fval", extra_secrets=("tok/secret?val",)
    )
    assert "secret" not in out5 and "tok%2f" not in out5.lower()
    out6 = _fs_primitives.scrub_url_secrets(
        "https://example.com/a/my+secret+tok/b", extra_secrets=("my secret tok",)
    )
    assert "my+secret+tok" not in out6
    out7 = _fs_primitives.scrub_url_secrets(
        "https://example.com/org/my%20secret/x", extra_secrets=("org/my secret",)
    )
    assert "my%20secret" not in out7
    out8 = _fs_primitives.scrub_url_secrets(
        "https://example.com/org/my+secret/x", extra_secrets=("org/my secret",)
    )
    assert "my+secret" not in out8


# ---------------------------------------------------------------------------
# SEC-028 (P1): read_bounded_json_file & atomic_write_bytes reject ADS & reserved DOS names
# ---------------------------------------------------------------------------
def test_p41b_sec_028_reject_ntfs_ads_and_windows_reserved_device_names(
    tmp_path: pathlib.Path,
) -> None:
    assert sys.platform == "win32"
    host = tmp_path / "host.json"
    host.write_text('{"ok": true}', encoding="utf-8")
    ads_path = pathlib.Path(f"{host}:hidden")
    ads_path.write_text('{"ads": true}', encoding="utf-8")

    with pytest.raises(ValueError):
        _fs_primitives.read_bounded_json_file(ads_path)
    with pytest.raises(ValueError):
        _fs_primitives.atomic_write_bytes(pathlib.Path(f"{host}:out_ads"), b"{}")
    for reserved in (
        pathlib.Path("NUL"),
        pathlib.Path("C:NUL"),
        pathlib.Path("D:CON"),
        pathlib.Path("D:COM1.json"),
        pathlib.Path("CONIN$"),
        pathlib.Path("CONOUT$"),
        tmp_path / "COM\u00b9",
        tmp_path / "CON.json",
        tmp_path / "COM1",
        tmp_path / "LPT1.txt",
        pathlib.Path(r"\\?\C:\Windows\System32\drivers\etc\hosts"),
    ):
        with pytest.raises(ValueError):
            _fs_primitives.read_bounded_json_file(reserved)
        with pytest.raises(ValueError):
            _fs_primitives.atomic_write_bytes(reserved, b"{}")


# ---------------------------------------------------------------------------
# SEC-004 (P0): _scrub_pii_text does not glue tokens across ANSI/control/BOM/NUL chars
# ---------------------------------------------------------------------------
def test_p41b_sec_004_ansi_ctrl_bom_nul_do_not_glue_tokens() -> None:
    samples = [
        ("error\x1b[31mD:\\AlicePrivate\\wallet\\keys.txt", "AlicePrivate"),
        ("error\x9b31mD:\\AlicePrivate\\wallet\\keys.txt", "AlicePrivate"),
        ("error\x1b[31m/users/alice/secret.txt", "alice"),
        ("error\x1b[31m/Users\x1b[0m/alice/secret.txt", "alice"),
        ("error\u200b/Users\u200b/alice/secret.txt", "alice"),
        ("error\x1b[31m/HOME/alice/.ssh/id_rsa", "alice"),
        ("error\x1b[31m/MNT/c/Users/alice/secret.txt", "alice"),
        ("error\u200b/users/alice/secret.txt", "alice"),
        ("error\u200bC:Users\\Alice\\secret.txt", "Alice"),
        ("error\u200b~/secret/keys.txt", "secret"),
        ("C:\\Users\\Alice\x1b[0m\\wallet\\keys.txt", "wallet"),
        ("C:\\Users\\Alice\ufeff\\wallet\\keys.txt", "wallet"),
        ("err\x1b[31mC:\\Users\\Alice\x1b[0m\\wallet\\keys.txt", "wallet"),
        ("C:\\Users\\Alice\\\x1b[0m10.0.0.5\\secret_vault\\keys.txt", "secret_vault"),
        ("C:\\Users\\Alice\\\u200buser@example.com\\secret_vault\\keys.txt", "secret_vault"),
        ("https://user:pass\x1b[0m@example.com/api", "user:pass"),
        ("https://user:pa\x1b[31mssword@example.com/api", "user:pa"),
        ("https://user:pa\ufeffss@example.com/api", "user:pa"),
        ("Be\u200barer super_secret_jwt_123", "super_secret_jwt_123"),
        ("Be\u200ba\u200brer synth_jwt_111", "synth_jwt_111"),
        ("Be\ufeffarer synth_jwt_333", "synth_jwt_333"),
        ("Be\u200carer synth_jwt_444", "synth_jwt_444"),
        ("Be\u2060arer synth_jwt_555", "synth_jwt_555"),
        ("pass\u200bwo\u200brd=synth_pass_222", "synth_pass_222"),
        ("Be\x1b[31marer synth_jwt_789", "synth_jwt_789"),
        ("got\u200bBearer synth_jwt_123", "synth_jwt_123"),
        ("got\u202eBearer synth_jwt_456", "synth_jwt_456"),
        ("Bearer\x0bsuper_secret_jwt_777", "super_secret_jwt_777"),
        ("got\x9b31mBe\u200barer super_jwt_999", "super_jwt_999"),
        ("api_\u200bkey=SUPER_SECRET_123", "SUPER_SECRET_123"),
        ("192.168.1.50\x1b[0mok", "192.168.1.50"),
        ("192.168.1.50\u200bok", "192.168.1.50"),
        ("10.0.0.42\x9b0mok", "10.0.0.42"),
        ("192.168.1.50\u2028next", "192.168.1.50"),
        ("AA:BB:CC:DD:EE:FF\x1b[0mdead", "AA:BB:CC:DD:EE:FF"),
        ("AA:BB:CC:DD:EE:FF\u200bcafe", "AA:BB:CC:DD:EE:FF"),
        ("AA:BB:CC:DD:EE:FF\x00cafe", "AA:BB:CC:DD:EE:FF"),
        ("alice@example.com\x1b[0m123", "alice@example.com"),
        ("2001:db8::1\x1b[0mface", "2001:db8::1"),
        ("2001:db8::1\u200bface", "2001:db8::1"),
        ("bad\x1b[31m2001:db8::1", "2001:db8::1"),
        ("failed\x1b[31maabb.ccdd.eeff", "aabb.ccdd.eeff"),
        ("err\x1b[31mmac=aabbccddeeff", "aabbccddeeff"),
        ("err\x1b[31mC:Users\\Alice\\secret.txt", "Alice"),
        ("error\x00/Users/alice/secret.txt", "alice"),
        ("error\x0b/home/alice/.ssh/id_rsa", "alice"),
        ("at\ufeffD:\\AlicePrivate\\wallet\\keys.txt", "AlicePrivate"),
        ("got\u2028Bearer super_secret_jwt_123", "super_secret_jwt_123"),
        ("got\x0cAuthorization: Bearer tok_secret_999", "tok_secret_999"),
    ]
    for raw, secret in samples:
        cleaned = _scrub.scrub_pii_text(raw)
        assert secret not in cleaned, f"{secret!r} leaked in {cleaned!r} from {raw!r}"
    assert _scrub.scrub_pii_text("Status: OK\u2028Next: Ready") == "Status: OK Next: Ready"


# ---------------------------------------------------------------------------
# SEC-005 (P0): Double-escaped Win32 paths, Cookie headers, multi-param Auth, URL ';', s/n & CGNAT
# ---------------------------------------------------------------------------
def test_p41b_sec_005_extended_paths_cookies_url_subdelims_serials_and_ips() -> None:
    cases = [
        (r"'\\\\?\\UNC\\srv\\private\\alice.txt'", ("alice.txt", "private")),
        (r"\\??\\UNC\\srv\\private\\alice.txt", ("alice.txt", "private")),
        (r"\\Device\\HarddiskVolume3\\Users\\Alice\\secret.txt", ("Alice", "secret.txt")),
        (r"\\Users\\Alice\\secret.txt", ("Alice", "secret.txt")),
        (
            r"\\??\\Volume{12345678-1234-1234-1234-1234567890ab}\\Alice\\secret.txt",
            ("Alice", "secret.txt"),
        ),
        (
            r"'\\\\?\\Volume{12345678-1234-1234-1234-1234567890ab}\\Alice\\secret.txt'",
            ("Alice", "secret.txt"),
        ),
        (
            'Cookie: prefs={"theme":"dark","lang":"ru"}; session_id=SUPERSECRET999; csrf=XYZ789',
            ("SUPERSECRET999", "XYZ789"),
        ),
        (
            'Cookie: "theme=dark"; session_id=SUPERSECRET999; csrf=XYZ789',
            ("SUPERSECRET999", "XYZ789"),
        ),
        ("Set-Cookie: sid=TOK_COOKIE_123; Path=/; HttpOnly", ("TOK_COOKIE_123",)),
        (
            'Authorization: Custom payload={"a":"1","b":"2"}, sig=SECRET_PARAM_888',
            ("SECRET_PARAM_888",),
        ),
        (
            json.dumps({"Authorization": 'Digest username="alice", realm="api", response="dig99"'}),
            ("dig99", "realm"),
        ),
        (
            json.dumps({"api_key": 'part1" part2_synth_666', "ok": True}),
            ("part2_synth_666",),
        ),
        (
            '[{"error": "Authorization: Basic c2VjcmV0OnBhc3M="}, {"status": "ready"}]',
            ("c2VjcmV0OnBhc3M=",),
        ),
        (
            '{"outer": {"error": "Authorization: Basic c2VjcmV0"}, "ui_lang": "ru"}',
            ("c2VjcmV0",),
        ),
        (
            r'{\"Cookie\": \"a=1; session=synth_cookie_999\", \"api_key\": \"synth_key_999\"}',
            ("synth_cookie_999", "synth_key_999"),
        ),
        (
            r'{\"Authorization\": \"Basic c2VjcmV0X3RydW5jXzk5OQ',
            ("c2VjcmV0X3RydW5jXzk5OQ",),
        ),
        (
            'api_key="synth_secret_1\\", secret="synth_secret_2"',
            ("synth_secret_1", "synth_secret_2"),
        ),
        (
            'api_key="synth_first\\" token="synth_second_888"',
            ("synth_first", "synth_second_888"),
        ),
        (
            '(api_key="synth_first\\") (token="synth_second_777")',
            ("synth_first", "synth_second_777"),
        ),
        (
            'api_key="synth_first\\"&token="synth_second_666"',
            ("synth_first", "synth_second_666"),
        ),
        (
            json.dumps(
                {
                    "msg": json.dumps(
                        {"Authorization": 'Digest username="alice", response="dig99_dbl"'}
                    ),
                    "ok": True,
                }
            ),
            ("dig99_dbl",),
        ),
        (
            'Error: 5" cable; Cookie: prefs={"theme":"dark"}; session_id=synth_unbal_999',
            ("synth_unbal_999",),
        ),
        (
            r'{\"msg\": \"ok\"} Cookie: prefs="dark"; session_id=synth_esc_999',
            ("synth_esc_999",),
        ),
        (
            "sn='synth_ser1\\', token='synth_tok_2'",
            ("synth_ser1", "synth_tok_2"),
        ),
        ("https://alice:pa;ssword99@example.com/api", ("pa;ssword99", "alice:")),
        ("https://bob:p,ass88@example.com/api", ("p,ass88", "bob:")),
        ("privateKey=SUPER_PRIV_KEY_99", ("SUPER_PRIV_KEY_99",)),
        ('api_key="SECRET_KEY_999\\"', ("SECRET_KEY_999",)),
        ('sn="F123456789ABCDEF\\"', ("F123456789ABCDEF",)),
        ("serial#F123456789ABCDEF", ("F123456789ABCDEF",)),
        ("serial # F123456789ABCDEF", ("F123456789ABCDEF",)),
        ("s/n: F123456789ABCDEF", ("F123456789ABCDEF",)),
        ("sn=F123456789ABCDEF", ("F123456789ABCDEF",)),
        ("Peer 100.64.12.34:6969", ("100.64.12.34",)),
        ("Peer 198.51.100.77:443", ("198.51.100.77",)),
    ]
    for raw, secrets in cases:
        cleaned = _scrub.scrub_pii_text(raw)
        for sec in secrets:
            assert sec not in cleaned, f"{sec!r} leaked in {cleaned!r} from {raw!r}"

    # Loopback & version strings MUST stay preserved, and ReDoS backslashes MUST be linear-time
    preserved = "http://127.0.0.1:8765 0.0.0.0 v0.9.8.1 1.2.3.4 drv 18.25.35.984"
    assert _scrub.scrub_pii_text(preserved) == preserved
    t_redos = time.perf_counter()
    _scrub.scrub_pii_text('api_key=\\"' + "\\" * 2000 + "!")
    assert (time.perf_counter() - t_redos) < 0.1
    assert json.loads(
        _scrub.scrub_pii_text(
            '[{"error": "Authorization: Basic c2VjcmV0"}, {"status": "ready"}]'
        )
    )[1]["status"] == "ready"
    empty_json = '{"serial": "", "controller": "DualSense", "connected": true}'
    assert _scrub.scrub_pii_text(empty_json) == empty_json
    t_lin = time.perf_counter()
    arr_out = _scrub.scrub_pii_text(json.dumps([{"err": f"Cookie: s={i}"} for i in range(600)]))
    assert (time.perf_counter() - t_lin) < 0.25 and len(json.loads(arr_out)) == 600


# ---------------------------------------------------------------------------
# PERF-002 (P1): Diamond DAG global node budget, deque, NaN/Inf, secret-named objects
# ---------------------------------------------------------------------------
def test_p41b_perf_002_diamond_dag_budget_deque_nan_and_secret_objects() -> None:
    node: Any = {"leaf": "clean_value"}
    for _ in range(14):
        node = {"l": node, "r": node}
    t0 = time.perf_counter()
    scrubbed_dag = _scrub.scrub_diag_value(node)
    elapsed_s = time.perf_counter() - t0
    assert elapsed_s < 0.25, f"Diamond DAG blowup: {elapsed_s:.3f}s"
    assert json.dumps(scrubbed_dag, allow_nan=False)

    # Depth-18 diamond DAG MUST ALSO bound serialized JSON size (no shared-alias JSON bomb)
    deep_dag: Any = node
    for _ in range(4):
        deep_dag = {"l": deep_dag, "r": deep_dag}
    t1 = time.perf_counter()
    scrubbed_deep = _scrub.scrub_diag_value(deep_dag)
    serialized = json.dumps(scrubbed_deep, allow_nan=False)
    assert (time.perf_counter() - t1) < 0.35
    assert len(serialized) < 512_000, f"Diamond DAG JSON bomb: {len(serialized)} bytes"

    # Shared container visited deep-first then shallow MUST NOT poison shallow copy
    shared = {"inner": "keep_me"}
    deep: Any = shared
    for _ in range(31):
        deep = {"w": deep}
    pair = _scrub.scrub_diag_value([deep, shared])
    assert pair[1] == {"inner": "keep_me"}

    class _MySecretHolder:
        def __repr__(self) -> str:
            return "RAW_SECRET_PAYLOAD_999"

    class _DerivedHolder(_MySecretHolder):
        pass

    payload = {
        "dq": collections.deque([r"C:\Users\Alice\secret.txt"]),
        "bad_nan": float("nan"),
        "bad_inf": float("inf"),
        "holder": _MySecretHolder(),
        "sub_holder": _DerivedHolder(),
    }
    res = _scrub.scrub_diag_value(payload)
    assert isinstance(res["dq"], list)
    assert "Alice" not in json.dumps(res, allow_nan=False)
    assert res["bad_nan"] is None and res["bad_inf"] is None
    assert res["holder"] == "[REDACTED]" and res["sub_holder"] == "[REDACTED]"

    # Identity cache MUST invalidate when USERPROFILE changes after warmup
    _scrub.scrub_pii_text("warmup check")
    orig_up = os.environ.get("USERPROFILE")
    try:
        os.environ["USERPROFILE"] = r"C:\Users\VolatileBob77"
        assert "VolatileBob77" not in _scrub.scrub_pii_text("hello VolatileBob77 world")
    finally:
        if orig_up is None:
            os.environ.pop("USERPROFILE", None)
        else:
            os.environ["USERPROFILE"] = orig_up

    # Realistic large support bundle (>2500 nodes) MUST NOT drop top-level schema keys
    large_items = tuple(
        DiagnosticItem(
            code=f"ITEM_{i}",
            title=f"Check {i}",
            level="ok",
            summary="OK",
            details={f"k{j}": f"val_{j}" for j in range(60)},
        )
        for i in range(45)
    )
    large_report = DiagnosticReport(
        os_build=22631, recommended_usbip_port=3241, items=large_items
    )
    sup = report_export.build_support_bundle(
        large_report,
        app_version="0.8.2",
        os_build=22631,
        runtime_summary={"mode": "usb", "active": True},
    )
    assert "[TRUNCATED]" not in sup
    assert "last_crash" in sup and "runtime_summary" in sup
    assert sup["runtime_summary"] == {"mode": "usb", "active": True}


# ---------------------------------------------------------------------------
# SEC-006 (P0): build_doctor_export_bundle & DiagnosticItem scrub nested private_key & identity
# ---------------------------------------------------------------------------
def test_p41b_sec_006_doctor_export_and_item_details_redact_nested_keys() -> None:
    report = DiagnosticReport(
        os_build=22631,
        recommended_usbip_port=3241,
        items=(
            DiagnosticItem(
                code="TEST_ITEM",
                title="Test",
                level="ok",
                summary="Summary",
                details={
                    "username": "alice_item_user",
                    "user_name": "alice_us_user",
                    "hostname": "corp-item-host",
                    "host-name": "corp-hy-host",
                    "endpoint_id": "ep-item-999",
                    "endpoint-id": "ep-hyphen-999",
                    "endpointId": "ep-camel-999",
                    "instance_id": "inst-item-888",
                    "instance-id": "inst-hyphen-888",
                    "instanceId": "inst-camel-888",
                    "api\u200bkey": "zw-key-secret-777",
                    "api\u200b_\u200bkey": "zw-multi-secret-666",
                    "private\ufeffkey": "bom-key-secret-555",
                    "api\u200bkey_prod": "zw-suf-secret-444",
                    "safe_flag": True,
                },
            ),
        ),
    )
    meta = {
        "ssh_private_key": {"pem": "MIIE_SUPER_SECRET_KEY"},
        "nested": {"privatekey": {"raw": "NESTED_PRIV_VAL"}},
        "account_username": "alice_real_login",
        "remote_hostname": "corp-workstation-42",
        "audio_endpoint_id": "raw-endpoint-xyz",
        "pnp_instance_id": "raw-pnp-999",
        "controller_model": "DualSense",
    }
    bundle = report_export.build_doctor_export_bundle(
        report, app_version="0.8.2", os_build=22631, device_meta=meta
    )
    dumped = json.dumps(bundle, ensure_ascii=False, allow_nan=False)
    for leaked in (
        "MIIE_SUPER_SECRET_KEY",
        "NESTED_PRIV_VAL",
        "alice_real_login",
        "corp-workstation-42",
        "raw-endpoint-xyz",
        "raw-pnp-999",
        "alice_item_user",
        "alice_us_user",
        "corp-item-host",
        "corp-hy-host",
        "ep-item-999",
        "ep-hyphen-999",
        "ep-camel-999",
        "inst-item-888",
        "inst-hyphen-888",
        "inst-camel-888",
        "zw-key-secret-777",
        "zw-multi-secret-666",
        "bom-key-secret-555",
        "zw-suf-secret-444",
    ):
        assert leaked not in dumped, f"{leaked!r} leaked in doctor export bundle"
    bundle_json = bundle["json"]
    assert isinstance(bundle_json, dict)
    dev_meta = bundle_json["device_meta"]
    assert isinstance(dev_meta, dict)
    assert dev_meta["ssh_private_key"] == "<redacted>"
    nested_meta = dev_meta["nested"]
    assert isinstance(nested_meta, dict)
    assert nested_meta["privatekey"] == "<redacted>"
    assert dev_meta["controller_model"] == "DualSense"
    assert "ssh_private_key" in str(bundle["markdown"])
    auth_rep = DiagnosticReport(
        os_build=22631,
        recommended_usbip_port=3241,
        items=(
            DiagnosticItem(
                code="AUTH",
                title="Authorization: Basic secret123",
                level="warn",
                summary="Keep summary intact",
            ),
        ),
    )
    auth_bundle = report_export.build_doctor_export_bundle(
        auth_rep, app_version="0.8.2", os_build=22631
    )
    assert "| `WARN` | `AUTH` | Authorization: [REDACTED] | Keep summary intact |" in str(
        auth_bundle["markdown"]
    )


# ---------------------------------------------------------------------------
# Round 6 adversarial regressions: quotes, raw headers, obfuscation, URLs & Markdown
# ---------------------------------------------------------------------------
def test_p41b_r6_scrubber_quotes_headers_and_obfuscation() -> None:
    cases = [
        ('password="my \\"quoted\\" synth_pass_999"', ("synth_pass_999",)),
        ('api_key="part1\\" part2_synth_999"', ("part2_synth_999",)),
        ("Cookie: [REDACTED] | session_id=synth_sess_888", ("synth_sess_888",)),
        (
            '"2026 WARN Cookie: prefs={"theme":"dark"}; session_id=synth_wrap_444"',
            ("synth_wrap_444",),
        ),
        (
            'Header="Authorization: Digest username="alice", response="synth_dig_555""',
            ("synth_dig_555",),
        ),
        (json.dumps({"Cookie": 'a=1; b="x\\y"; sid=synth_bs_333'}), ("synth_bs_333",)),
        ("\x1b[38;2;255;0;0m/Us\x1b[38;2;0;255;0mers/AliceUser99/secret.txt", ("AliceUser99",)),
        ('"\ufeffAuthorization": "Bearer synth_bom_auth_111"', ("synth_bom_auth_111",)),
        ('"Cookie\u200b": "sid=synth_zw_ck_222"', ("synth_zw_ck_222",)),
        ("D\u200b:\\Users\\AliceDrive88\\doc.txt", ("AliceDrive88",)),
        ("Authorization: Bearer tok_synth_\x1b[0mtail999", ("tok_synth_", "tail999")),
        ("g\u200bhp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789", ("AbCdEfGhIjKlMnOp",)),
        ("ghp_\u200babc\u200bdef1234567890abcdef123456", ("def1234567890",)),
        ("sk\x1b[31m-proj-SynthOpenAIKey9876543210abcdef", ("SynthOpenAIKey",)),
        (
            "api_key\u200b_prod=synth_s1 password\ufeff1=synth_s2 serial\u200b_id=synth_s3",
            ("synth_s1", "synth_s2", "synth_s3"),
        ),
        ("Auth\x00orization: Bearer synth_nul_auth_666", ("synth_nul_auth_666",)),
        ("https://user\x0bname:synth_vt_pw@localhost:8080/p", ("synth_vt_pw",)),
    ]
    for raw, forbidden in cases:
        cleaned = _scrub.scrub_pii_text(raw)
        for bad in forbidden:
            assert bad not in cleaned, f"{bad!r} leaked from {raw!r} -> {cleaned!r}"
    stop_out = _scrub.scrub_pii_text('api_key="first\\" token="second_777" note=ok_visible')
    assert "first" not in stop_out and "second_777" not in stop_out and "ok_visible" in stop_out
    ctrl_map = _scrub.scrub_diag_value(
        {"ssh_private\x00key": "s_nul", "pass\x0bword": "s_vt", "u\x1b[31mser": "s_usr", "ok": 1}
    )
    dumped = json.dumps(ctrl_map, allow_nan=False)
    for bad in ("s_nul", "s_vt", "s_usr"):
        assert bad not in dumped
    assert ctrl_map["ok"] == 1


def test_p41b_r6_url_controls_and_markdown_export_integrity() -> None:
    vt_url = "https://user\x0bname:synth_vt_pw@example.com/p?tok\x0c=synth_ff_q#frag\x85=synth_nel_f\u2028tail"
    out_vt = _fs_primitives.scrub_url_secrets(vt_url)
    for bad in ("synth_vt_pw", "synth_ff_q", "synth_nel_f"):
        assert bad not in out_vt
    assert "synth_bare_nul_q" not in _fs_primitives.scrub_url_secrets(
        "GET /dl\x00?token=synth_bare_nul_q HTTP/1.1"
    )
    long_ansi = "https://" + ("\x1b[31m" * 70) + "user:synth_la_pw@example.com/a?k=synth_la_q"
    out_la = _fs_primitives.scrub_url_secrets(long_ansi)
    assert "synth_la_pw" not in out_la and "synth_la_q" not in out_la
    s_non_url = _fs_primitives.scrub_url_secrets("status=\x1b[31mERR\x1b[0m https://u:p@h/x?k=sv")
    assert "sv" not in s_non_url and "[31m" not in s_non_url
    t0 = time.perf_counter()
    nul_url = "https://u:" + ("\x00" * 16000) + "pw16k@example.com/x?a=" + ("\x00" * 16000) + "q16k"
    out_nul = _fs_primitives.scrub_url_secrets(nul_url)
    assert (time.perf_counter() - t0) < 0.2 and "pw16k" not in out_nul and "q16k" not in out_nul
    rep = DiagnosticReport(
        os_build=22631,
        recommended_usbip_port=3240,
        items=(
            DiagnosticItem(
                code="C1",
                title="Check 1",
                level="ok",
                summary="Cookie: [REDACTED] | session_id=synth_md_sess",
            ),
        ),
    )
    bundle = report_export.build_doctor_export_bundle(
        rep,
        app_version="0.8.2",
        os_build=22631,
        device_meta={
            "detected": False,
            "cookie": "sid=synth_meta_ck",
            "Authorization": "Bearer synth_meta_auth",
            "ssh_private\x00key": "synth_meta_nul",
        },
    )
    md = str(bundle["markdown"])
    assert "- **detected:** `False`" in md
    assert "- **cookie:** `<redacted>`" in md
    assert "- **Authorization:** `<redacted>`" in md
    for bad in ("synth_md_sess", "synth_meta_ck", "synth_meta_auth", "synth_meta_nul"):
        assert bad not in md and bad not in json.dumps(bundle["json"], allow_nan=False)
    sup = report_export.build_support_bundle(
        rep,
        app_version="0.8.2",
        os_build=22631,
        device_meta={"detected": False, "cookie": "sid=synth_sup_ck"},
    )
    assert "synth_sup_ck" not in json.dumps(sup, allow_nan=False)
    sup_doc = sup["doctor"]
    assert isinstance(sup_doc, dict)
    assert "- **cookie:** `<redacted>`" in str(sup_doc["markdown"])


# ---------------------------------------------------------------------------
# Round 7 regressions: linear quote scanner, incremental obf, multi-URL & pass/pwd meta
# ---------------------------------------------------------------------------
def test_p41b_r7_scanner_incremental_obf_multi_url_and_meta() -> None:
    pii_cases = [
        ('secret="{\\"id\\":\\"1\\",\\"val\\":\\"synth_jv_999\\"}"', ("synth_jv_999",)),
        ('token="[\\"first\\",\\"second_s_999\\"]"', ("second_s_999",)),
        ('password="my \\"quoted\\", synth_tail_999"', ("synth_tail_999",)),
        ('secret="a=1; b=\\"x\\\\y\\"; sid=synth_bs_5"', ("synth_bs_5",)),
        ('api_key=\'fn(\\"x\\") synth_paren_999\'', ("synth_paren_999",)),
        ('api_key="foo\\" user=alice_s_999"', ("alice_s_999",)),
        ('api_key="foo; \\\\bar\\\\baz\\"; tail_s_999"', ("tail_s_999",)),
        ('password=\'my \\"k:v\\" synth_kv_999\'', ("synth_kv_999",)),
        (
            json.dumps({"log": '{"api_key": "synth_f1\\", "token": "synth_s2_777"}'}),
            ("synth_f1", "synth_s2_777"),
        ),
        ("https://user:p;a,s's@example.com/x", ("p;a,s's",)),
        ("/Users/\x00alice/secret.txt", ("alice", "secret.txt")),
        ("D:\\\x00\\AlicePriv\\wallet\\keys.txt", ("AlicePriv",)),
        ('"\x00Cookie": "sid=synth_nc_999"', ("synth_nc_999",)),
        ('"\x00Authorization": "Basic synth_na_999"', ("synth_na_999",)),
        ("s\x00/n: synth_nsn_999", ("synth_nsn_999",)),
        ("alice.priv\x00@corp.example.com", ("alice.priv",)),
        ("Bearer " + ("A" * 160) + "\x1b[0msynth_jwt_999", ("synth_jwt_999", "AAAA")),
        ("error\x1b[31mD\x1b[0m:\\AlicePriv\\k.txt", ("AlicePriv",)),
        ("error\x1b[31m/U\x1b[0msers/Alice/s.txt", ("Alice",)),
        ("error\x1b[31m/ho\x1b[0mme/alice/.ssh/id_rsa", ("alice",)),
        ("err\x1b[31mBearer\x1b[0m tok_m_\x1b[31mtail999", ("tok_m", "tail999")),
        ("err\x1b[31mg\x1b[0mhp_AbCdEfGhIjKlMnOpQrSt", ("AbCdEfGhIjKl",)),
        ("err\x1b[31msk\x1b[0m-proj-SynthKey1234567890", ("SynthKey",)),
        ("api_key=tok_s_\x1b[31mtail999", ("tok_s", "tail999")),
        ("password=pw_s_\u200btail888", ("pw_s", "tail888")),
    ]
    for raw, bads in pii_cases:
        out = _scrub.scrub_pii_text(raw)
        for bad in bads:
            assert bad not in out, f"{bad!r} leaked in {out!r}"
    j_path = _scrub.scrub_pii_text(
        json.dumps({"msg": 'Open "C:\\Users\\Alice\\f.txt" ok', "ok": True})
    )
    assert "Alice" not in j_path and json.loads(j_path)["ok"] is True
    j_auth = _scrub.scrub_pii_text(
        json.dumps({"err": 'Authorization: Custom path="C:\\Users\\Alice", sig=s_lk', "ok": True})
    )
    assert "s_lk" not in j_auth and "Alice" not in j_auth and json.loads(j_auth)["ok"] is True
    for raw_u, bad in (
        (
            "https://a.ex/long_path_1234567890123456\u2028https://u:pw_l99@localhost:8080/y?k=q",
            "pw_l99",
        ),
        ("https://a.ex/x\x0bhttps://b.ex/y\x0b#frag_777", "frag_777"),
        ("https://a.ex/x\x0bhttps://b.ex/y\x0b&k=q_777", "q_777"),
        ("https://example.com\x0b/dl?raw888#f888", "raw888"),
        ("https://example.com/a\x0bb#frag_vt99", "frag_vt99"),
        ("https://example.com/a\x0bb?raw_vt99", "raw_vt99"),
    ):
        assert bad not in _fs_primitives.scrub_url_secrets(raw_u)

    class _SecKey:
        def get_secret_value(self) -> str:
            return "raw_seckey_999"

        def __str__(self) -> str:
            return "raw_seckey_999"

    rep = DiagnosticReport(
        os_build=22631,
        recommended_usbip_port=3240,
        items=(
            DiagnosticItem(code="C:\\Users\\AliceCode\\x", title="ok", level="ok", summary="ok"),
        ),
    )
    bundle = report_export.build_doctor_export_bundle(
        rep,
        app_version="0.8.2",
        os_build=22631,
        device_meta={
            "pass": {"raw": "np_999"},
            "pwd": [{"x": "npwd_888"}],
            _SecKey(): "v_sec",  # type: ignore[dict-item]
        },
    )
    dumped = json.dumps(bundle, allow_nan=False)
    for bad in ("np_999", "npwd_888", "raw_seckey_999", "v_sec", "AliceCode"):
        assert bad not in dumped


# ---------------------------------------------------------------------------
# Round 8 regressions: O(N) collapse-first obf, pass order, quoted headers,
# unquoted-between-quoted KV, multi-URL obf split, paren URLs & key policy
# ---------------------------------------------------------------------------
def test_p41b_r8_linear_dual_obf_pass_order_quotes_and_urls() -> None:
    # 1. O(N) performance on dense ANSI/NUL spans & 30KB VT-separated URLs (SEC-004 / PERF-002)
    t0 = time.perf_counter()
    _scrub.scrub_pii_text(("a" * 3500) + ("\x00b" * 200))
    out_4k = _scrub.scrub_pii_text(("x\x1b[31m" * 4000) + "Bearer synth_end_999")
    assert "synth_end_999" not in out_4k
    assert (time.perf_counter() - t0) < 0.35

    t_vt = time.perf_counter()
    vt_30k = "\x0b".join(f"https://ex{i}.invalid/p?t=sec{i}" for i in range(600))
    vt_out = _fs_primitives.scrub_url_secrets(vt_30k, max_len=40000)
    assert (time.perf_counter() - t_vt) < 0.35 and "sec599" not in vt_out

    # 2. Mid-token, base64-pad, long-token & UI-word obfuscation (SEC-004)
    obf_cases = [
        ("Bearer eyJhbGciOiJIUzI1NiJ9\x1b[0mpayload_b64_pad==", ("payload_b64_pad",)),
        ("api_key=tok_prefix\x1b[0mpayload_kv_b64==", ("payload_kv_b64",)),
        ("api_key=tok_prefix\x1b[0mpayload_colon:secret_tail", ("secret_tail",)),
        ("Bearer " + ("X" * 4200) + "\x1b[0mtail_4200_secret", ("tail_4200_secret",)),
        ("alice@\u200bcorp.example.com", ("corp.example.com", "alice")),
        ("alice@\x1b[31mexample.com", ("example.com", "alice")),
        ("alice@\x00example.com", ("example.com", "alice")),
        ("alice@corp.\x1b[31mexample.com", ("example.com", "alice")),
        ("contact alice@exa\x1b[31mmple.com now", ("mple.com", "alice")),
        ("alice\u200b.smith@corp.example.com", ("alice", "smith")),
        ("192.168\x1b[0m.1.50", ("192.168", ".1.50")),
        ("10.0.\x1b[31m0.42", ("10.0", "0.42")),
        ("2001:db8:\u200b:1", ("2001:db8",)),
        ("fe80::\u200b1234:5678", ("1234:5678",)),
        ("aa:bb:cc\u200b:dd:ee:ff", ("aa:bb:cc", "dd:ee:ff")),
        ("11:22:33:\x1b[31m44:55:66", ("11:22:33", "44:55:66")),
        ("aabb.\x1b[0mccdd.eeff", ("aabb", "ccdd.eeff")),
        ("USB\\VID_054C&\x1b[31mPID_0CE6\\serial999", ("serial999",)),
        ("BTHENUM\\DEV_\x1b[0maabbccddeeff", ("aabbccddeeff",)),
        (
            "{0.0.0.00000000}.\x1b[31m{12345678-1234-1234-1234-1234567890ab}",
            ("1234567890ab",),
        ),
        ("%user\x1b[0mprofile%\\documents\\secret.txt", ("secret.txt",)),
        ("error\x1b[31mC\x1b[0m:Users\\AlicePriv\\secret.txt", ("AlicePriv",)),
        (
            '{\\"\ufeffCookie\\": \\"sid=synth_bom_edq_real_999\\"}',
            ("synth_bom_edq_real_999",),
        ),
        (
            '{\\"\x00Authorization\\": \\"Basic synth_nul_edq_999\\"}',
            ("synth_nul_edq_999",),
        ),
    ]
    for raw, bads in obf_cases:
        out = _scrub.scrub_pii_text(raw)
        for bad in bads:
            assert bad not in out, f"{bad!r} leaked in {out!r} from {raw!r}"
    assert _scrub.scrub_pii_text("Dual\x1b[1mSense") == "DualSense"

    # 3. Pass order, quoted HTTP headers with unquoted values, & quote scanner (SEC-005)
    sec5_cases = [
        ('"Authorization": Basic c2VjcmV0OnBhc3M=', ("c2VjcmV0OnBhc3M=",)),
        (
            '"Cookie": theme=dark; session_id=synth_ck_leak_999; csrf=synth_csrf_999',
            ("synth_ck_leak_999", "synth_csrf_999"),
        ),
        (
            "'Proxy-Authorization': Digest username=alice, response=synth_pa_999",
            ("synth_pa_999",),
        ),
        ("Token: Bearer tok_ui_jwt_999", ("tok_ui_jwt_999",)),
        ("auth_token: Bearer eyJhbGci.payload.sig999", ("sig999",)),
        (
            "secret: C:\\Users\\Иван Петров\\Мои документы\\пароли.txt",
            ("Петров", "пароли.txt"),
        ),
        ("password: /Users/Alice Smith/my keys/pass.txt", ("Smith", "pass.txt")),
        ("serial: USB\\VID_054C&PID_0CE6\\my_serial_999", ("my_serial_999",)),
        ('api_key="first\\" status=ok token="second_secret_dq"', ("first", "second_secret_dq")),
        (
            'api_key="first\\", ok=true, token="second_secret_comma"',
            ("first", "second_secret_comma"),
        ),
        ("api_key='first\\' status=ok token='second_secret_sq'", ("first", "second_secret_sq")),
        (
            'api_key=\\"first\\\\\\" status=ok token=\\"second_secret_edq\\"',
            ("first", "second_secret_edq"),
        ),
        (
            'dir="C:\\Users\\Alice\\" Cookie: a=1", session_id=cookie_tail_leak',
            ("Alice", "cookie_tail_leak"),
        ),
        ('{"password": "foo\\"} super_secret_tail_999', ("super_secret_tail_999",)),
        ('password="foo\\" user: alice_secret_999', ("alice_secret_999",)),
    ]
    for raw, bads in sec5_cases:
        out = _scrub.scrub_pii_text(raw)
        for bad in bads:
            assert bad not in out, f"{bad!r} leaked in {out!r} from {raw!r}"
    assert "status=ok" in _scrub.scrub_pii_text(
        'api_key="first\\" status=ok token="second_secret_dq"'
    )

    # 4. Multi-URL obf split (NUL/ZWSP/BOM/ANSI/long-ANSI) & parentheses in URLs (SEC-003)
    for sep in ("\x00", "\u200b", "\ufeff", "\x1b[0m\x1b[32m", "\x0b" + ("\x1b[31m" * 20)):
        raw_multi = (
            "https://a.ex/long_path_1234567890123456"
            + sep
            + "https://alice_u:pw_multi_999@localhost:8080/y?k=q_multi_999"
        )
        m_out = _fs_primitives.scrub_url_secrets(raw_multi, max_len=500)
        assert "pw_multi_999" not in m_out and "q_multi_999" not in m_out, f"Leaked: {m_out!r}"
    for raw_paren, bads in (
        (
            "https://example.com/p?cb=(fn)&sig=sig_paren_leak&user=alice_priv#frag_paren_leak",
            ("sig_paren_leak", "alice_priv", "frag_paren_leak"),
        ),
        ("https://user:p)ass_paren@example.com/p", ("user:", "ass_paren")),
        ("https://alice:pa(ss)99@localhost:8080/api", ("alice:", "pa(ss)99")),
    ):
        p_out = _fs_primitives.scrub_url_secrets(raw_paren)
        p_pii = _scrub.scrub_pii_text(raw_paren)
        for bad in bads:
            assert bad not in p_out, f"{bad!r} leaked in scrub_url_secrets: {p_out!r}"
            if "@" in raw_paren:
                assert bad not in p_pii, f"{bad!r} leaked in scrub_pii_text: {p_pii!r}"
    assert _fs_primitives.scrub_url_secrets("See (https://example.com/p?tok=secret) done") == (
        "See (https://example.com/p) done"
    )

    # 5. Unified key policy & non-JSON object fallback (SEC-006 / PERF-002)
    class _OpaquePathObj:
        def __str__(self) -> str:
            return r"C:\Users\OpaqueAlice\secret.bin"

    meta_keys = {
        "private key": "s_sp1",
        "api.key": "s_dot2",
        "user name": "s_sp3",
        "host.name": "s_dot4",
        "sn": "s_sn5",
        "s/n": "s_sn6",
        "macAddress": "aabbccddeeff",
        "bt-mac": "112233445566",
        "mac\u200b_address": "112233445566",
        "opaque": _OpaquePathObj(),
    }
    expected_bad = (
        "s_sp1", "s_dot2", "s_sp3", "s_dot4", "s_sn5", "s_sn6",
        "aabbccddeeff", "112233445566", "OpaqueAlice",
    )
    diag_out = _scrub.scrub_diag_value(meta_keys)
    dumped_diag = json.dumps(diag_out, allow_nan=False)
    for bad in expected_bad:
        assert bad not in dumped_diag, f"{bad!r} leaked in diag: {dumped_diag!r}"
    rep_meta = DiagnosticReport(
        os_build=22631,
        recommended_usbip_port=3241,
        items=(DiagnosticItem(code="K1", title="T", level="ok", summary="S", details=meta_keys),),
    )
    bundle_meta = report_export.build_doctor_export_bundle(
        rep_meta, app_version="0.8.2", os_build=22631, device_meta=meta_keys
    )
    dumped_b = json.dumps(bundle_meta, allow_nan=False)
    for bad in expected_bad:
        assert bad not in dumped_b, f"{bad!r} leaked in bundle: {dumped_b!r}"


# ---------------------------------------------------------------------------
# Round 9 per-spec regressions (SEC-003, SEC-004, SEC-005, SEC-006, PERF-002)
# ---------------------------------------------------------------------------
def test_p41b_r9_sec_003_url_scheme_obf_apostrophe_and_vertical_breaks() -> None:
    # 1. Scheme-separator obfuscation before/inside '://'
    for raw, bad in (
        ("https\u200b://example.com/callback#session_bearer_synth999", "session_bearer_synth999"),
        ("https:\x00//example.com/dl?rawsecrettoken999#frag_sec", "rawsecrettoken999"),
        ("https:/\x1b[31m/example.com/dl?rawsecrettoken999#frag_sec", "frag_sec"),
        ("https\ufeff://example.com/p#frag_bom_999", "frag_bom_999"),
        ("https:\x1b[31m//example.com/p?synth_q99#synth_f99", "synth_q99"),
    ):
        out = _fs_primitives.scrub_url_secrets(raw)
        assert bad not in out, f"{bad!r} leaked in {out!r}"

    # 2. RFC 3986 apostrophes inside URLs + single-quoted wrapper preservation
    for raw, bads in (
        ("https://example.com/O'Brien/dl?synth_raw_q#synth_frag", ("synth_raw_q", "synth_frag")),
        (
            "https://example.com/p?a=1'2&sig=synth_sig_leak#synth_frag",
            ("synth_sig_leak", "synth_frag"),
        ),
        (
            "https://user:p;a,s's@example.com/dl?synth_rawq#synth_frag",
            ("p;a,s's", "synth_rawq", "synth_frag"),
        ),
    ):
        out = _fs_primitives.scrub_url_secrets(raw)
        for bad in bads:
            assert bad not in out, f"{bad!r} leaked in {out!r}"
    assert _fs_primitives.scrub_url_secrets("See 'https://example.com/p?tok=sec', next") == (
        "See 'https://example.com/p', next"
    )
    assert _fs_primitives.scrub_url_secrets("Failed [https://example.com/p?tok=sec].") == (
        "Failed [https://example.com/p]."
    )

    # 3. Vertical breaks & ANSI after URLs must not swallow/glue next-line secrets or text
    for raw, bad in (
        ("https://example.com/p?a=1\u2028Authorization: Basic synth_auth_999", "synth_auth_999"),
        ("https://example.com/p?a=1\x0cBearer synth_jwt_999", "synth_jwt_999"),
        ("https://example.com/p?a=1\x85Cookie: sid=synth_ck_999", "synth_ck_999"),
        ("https://example.com/p#frag\u2028Bearer synth_jwt_888", "synth_jwt_888"),
        ("https://example.com/p?a=1\u2028s/n: synth_sn_777", "synth_sn_777"),
        ("https://example.com/a\x0bb\u2028Bearer synth_jwt_2breaks", "synth_jwt_2breaks"),
        ("\x1b[36mhttps://example.com/p\x1b[0mAuthorization: Basic synth_ansi_a", "synth_ansi_a"),
        ("\x1b[36mhttps://example.com/p\x1b[0mBearer synth_ansi_jwt", "synth_ansi_jwt"),
        ("https://example.com/p\x1b[0mghp_AbCdEfGhIjKlMnOpQrStUvWxYz", "AbCdEfGhIjKl"),
        ("https://example.com/p\x1b[0m192.168.1.50", "192.168.1.50"),
        ("https://example.com/p\x00/Users/alice/secret.txt", "alice"),
        ("GET /dl?a=1\x1b[0mBearer synth_bare_ansi_jwt", "synth_bare_ansi_jwt"),
    ):
        out = _fs_primitives.scrub_url_secrets(raw)
        assert bad not in out, f"{bad!r} leaked in {out!r}"
    assert "Error: connection reset" in _fs_primitives.scrub_url_secrets(
        "https://example.com/p?a=1\u2028Error: connection reset"
    )

    # 4. extra_secrets catches obfuscated non-URL secrets after normalization
    for raw in ("err my\u200bsecret_tok_999", "err my\x1b[31msecret_tok_999"):
        out = _fs_primitives.scrub_url_secrets(raw, extra_secrets=("mysecret_tok_999",))
        assert "mysecret_tok_999" not in out, f"extra_secret leaked in {out!r}"


def test_p41b_r9_sec_004_glue_boundaries_digits_punct_email_and_schemes() -> None:
    cases = [
        ("code200\x1b[31m10.0.0.42", "10.0.0.42"),
        ("pid99\x1b[31m192.168.1.50", "192.168.1.50"),
        ("v2\x0010.0.0.42", "10.0.0.42"),
        ("192.168.1.20\x1b[0m00", "192.168.1.20"),
        ("10.0.0.1\x1b[0m404", "10.0.0.1"),
        ("status.\x1b[31m192.168.1.50", "192.168.1.50"),
        ("192.168.1.50\x1b[0m.9", "192.168.1.50"),
        ("foo.\x1b[31maabb.ccdd.eeff", "aabb.ccdd.eeff"),
        ("aabb.ccdd.eeff\x1b[0m.1", "aabb.ccdd.eeff"),
        ("err:\x1b[31m2001:db8::1", "2001:db8::1"),
        ("2001:db8::1\x1b[0m.a", "2001:db8::1"),
        ("path~\x1b[31m~/secret/keys.txt", "secret"),
        ("ghp_AbCdEf12345\x1b[0m-revoked", "AbCdEf12345"),
        ("alice@example.com\x1b[0mok123", "alice@example.com"),
        ("alice@example.com\u200bv2", "alice@example.com"),
        (
            "connectionerroropening\x1b[31mpostgresql://alice:synth_pg_sec@localhost/app",
            "synth_pg_sec",
        ),
    ]
    for raw, bad in cases:
        out = _scrub.scrub_pii_text(raw)
        assert bad not in out, f"{bad!r} leaked in {out!r} from {raw!r}"
    assert "failed" in _scrub.scrub_pii_text("alice@example.com\x1b[0mfailed")


def test_p41b_r9_sec_005_json_headers_quoted_next_key_and_win_paths() -> None:
    # 1. Valid JSON/dict payloads with quoted HTTP headers must NOT be corrupted
    j_in = json.dumps(
        {
            "headers": {"Authorization": "Bearer synth_tok_999", "Accept": "application/json"},
            "Cookie": "theme=dark",
            "status": "ok",
        }
    )
    j_out = _scrub.scrub_pii_text(j_in)
    parsed = json.loads(j_out)
    assert parsed["status"] == "ok" and parsed["headers"]["Accept"] == "application/json"
    assert "synth_tok_999" not in j_out and "theme=dark" not in j_out

    # 2. Trailing-backslash quoted values before quoted next keys & repr-wrapped base64/colon tails
    cases = [
        ('api_key="first\\" "token"="synth_second_999"', ("first", "synth_second_999")),
        ("{'api_key': 'first\\', 'token': 'synth_second_999'}", ("first", "synth_second_999")),
        (
            'api_key=\\"first\\\\\\"; \\"token\\"=\\"synth_edq_999\\"',
            ("first", "synth_edq_999"),
        ),
        (
            'dir: "C:\\Users\\Alice\\" Cookie: a=1", session_id=synth_ck_tail',
            ("Alice", "synth_ck_tail"),
        ),
        (
            '["C:\\Users\\Alice\\"] Cookie: a=1", session_id=synth_ck_list',
            ("Alice", "synth_ck_list"),
        ),
        ("'password=\"my \\\"quoted\\\", b64_secret_999=\"'", ("b64_secret_999",)),
        ('password="a=\\"1\\", note:synth_secret_999:".', ("synth_secret_999",)),
    ]
    for raw, bads in cases:
        out = _scrub.scrub_pii_text(raw)
        for bad in bads:
            assert bad not in out, f"{bad!r} leaked in {out!r} from {raw!r}"


def test_p41b_r9_sec_006_camelcase_collapsed_seps_leaf_and_nested_mac() -> None:
    payload: dict[str, object] = {
        "btMac": "aabbccddeeff",
        "deviceMac": "112233445566",
        "installDir": "relative_game_folder_99",
        "devicePath": "hid_rel_path_99",
        "api  key": "s_dblsp",
        "private__key": "s_dblus",
        "api--key": "s_dblhy",
        "user__name": "s_usrus",
        "host__name": "s_hstus",
        "s / n": "s_snsp",
        "device/sn": "s_leafsn",
        "controller/user": "s_leafusr",
        "bt_mac": {"addr": "deadbeefcafe"},
        "mac_address": "AA:BB:CC:DD:EE:FF",
    }
    bad_vals = (
        "aabbccddeeff", "112233445566", "s_dblsp", "s_dblus", "s_dblhy",
        "s_usrus", "s_hstus", "s_snsp", "s_leafsn", "s_leafusr", "deadbeefcafe", "DD:EE:FF",
    )
    diag = _scrub.scrub_diag_value(payload)
    dumped_d = json.dumps(diag, allow_nan=False)
    for bad in bad_vals:
        assert bad not in dumped_d, f"{bad!r} leaked in diag: {dumped_d!r}"
    assert diag["mac_address"] == "AA:BB:CC:**:**:**"

    rep = DiagnosticReport(
        os_build=22631,
        recommended_usbip_port=3241,
        items=(DiagnosticItem(code="K9", title="T", level="ok", summary="S", details=payload),),
    )
    sup = report_export.build_support_bundle(
        rep, app_version="0.8.2", os_build=22631, device_meta=payload
    )
    dumped_s = json.dumps(sup, allow_nan=False)
    for bad in (*bad_vals, "relative_game_folder_99", "hid_rel_path_99"):
        assert bad not in dumped_s, f"{bad!r} leaked in support bundle"
    sup_doc = sup["doctor"]
    assert isinstance(sup_doc, dict)
    sup_json = sup_doc["json"]
    assert isinstance(sup_json, dict)
    sup_report = sup_json["report"]
    assert isinstance(sup_report, dict)
    sup_items = sup_report["items"]
    assert isinstance(sup_items, list)
    first_item = sup_items[0]
    assert isinstance(first_item, dict)
    first_details = first_item["details"]
    assert isinstance(first_details, dict)
    assert first_details["mac_address"] == "AA:BB:CC:**:**:**"


def test_p41b_r9_perf_002_linear_obf_and_closers() -> None:
    t0 = time.perf_counter()
    raw = "https://example.com/p?k=sec" + (")" * 12000)
    out = _fs_primitives.scrub_url_secrets(raw, max_len=13000)
    elapsed = time.perf_counter() - t0
    assert elapsed < 0.08, f"Quadratic closer trim: {elapsed:.3f}s"
    assert "sec" not in out and out.endswith(")" * 12000)


# ---------------------------------------------------------------------------
# Round 10 regressions: URL continuity & mid-token protection, UNC/port/Bearer
# boundaries, JSON/multiline headers & RFC3986 apostrophe, acronym/MAC parity
# ---------------------------------------------------------------------------
def test_p41b_r10_sec_003_url_continuity_mid_url_obf_and_long_vbreaks() -> None:
    # 1. Split '://' before vertical breaks + multi-vertical + >128-char runs
    cases = [
        ("https:\x00//alice:synth_pw_999\x0b@localhost:8080/p", ("synth_pw_999",)),
        ("https:/\x1b[31m/alice:synth_pw_999\x0b@localhost:8080/p", ("synth_pw_999",)),
        ("https:\x00//user\x0bname:pw_secret_999@localhost:8080/p", ("pw_secret_999",)),
        ("https:\x00//example.com/p\x0b#synth_frag_999", ("synth_frag_999",)),
        ("https:\x00//example.com/p\u2028#synth_frag_999", ("synth_frag_999",)),
        ("https://example.com/p\x0ba\x0b#frag_2vt_secret", ("frag_2vt_secret",)),
        ("https://example.com/p\x0b" + ("a" * 130) + "#frag_130_secret", ("frag_130_secret",)),
        ("https://example.com/p\x0b" + ("a" * 130) + "?raw_130_secret", ("raw_130_secret",)),
        # 2. Mid-URL ANSI/ZWSP next to IPv4/MAC/host MUST NOT inject space & split URL
        ("https://user:synth_pw_88\x1b[31m192.168.1.50@example.com/p", ("synth_pw_88",)),
        (
            "https://example.com/cb?host=srv\x1b[33m192.168.1.50\x1b[0m&sig=synth_sig_555#frag_555",
            ("synth_sig_555", "frag_555"),
        ),
        (
            "https://my-\x1b[36m"
            + (os.environ.get("COMPUTERNAME") or "192.168.1.50")
            + "\x1b[0m.corp.local/callback#session_bearer_secret999",
            ("session_bearer_secret999",),
        ),
    ]
    for raw, bads in cases:
        out = _fs_primitives.scrub_url_secrets(raw, max_len=500)
        for bad in bads:
            assert bad not in out, f"{bad!r} leaked in url out {out!r} from {raw!r}"

    # 3. Long (>128B) ANSI/userinfo prefix before \x0b@ in scrub_pii_text
    long_ansi_url = "https://" + ("\x1b[31m" * 35) + "user:pw_ansi128\x0btail@localhost:8080/p"
    out_pii = _scrub.scrub_pii_text(long_ansi_url)
    assert "pw_ansi128" not in out_pii and "tail" not in out_pii
    out_mid_pii = _scrub.scrub_pii_text("https://user:synth_pw_88\x1b[31m192.168.1.50@example.com/p")
    assert "synth_pw_88" not in out_mid_pii

    # 4. Next-line key=val prose after \u2028 MUST NOT be swallowed into preceding URL
    prose_out = _fs_primitives.scrub_url_secrets(
        "https://example.com/p?a=1\u2028status=connected", max_len=280
    )
    assert "a=1" not in prose_out and "status=connected" in prose_out

    # 5. Linear O(N) latency on 5000 consecutive vertical breaks inside URL
    t0 = time.perf_counter()
    many_vt = "https://example.com/p" + ("\x0ba" * 3000) + "#tail_vt_secret"
    out_vt = _fs_primitives.scrub_url_secrets(many_vt, max_len=4000)
    assert time.perf_counter() - t0 < 0.25 and "tail_vt_secret" not in out_vt


def test_p41b_r10_sec_004_unc_slash_ipv4_port_bearer_nul_and_mid_secret_obf() -> None:
    cases = [
        ("err:\x1b[31m//fileserver/priv/alice_secret.txt", ("fileserver", "alice_secret")),
        ("host:\x00//fileserver/priv/alice_secret.txt", ("fileserver", "alice_secret")),
        ("1.2.3.4:8080\x1b[0mok", ("1.2.3.4",)),
        ("Bearer\x00synth_nul_tok_999", ("synth_nul_tok_999",)),
        ("Bearer tok_part1\x1b[31m192.168.1.50_tail_secret_999", ("_tail_secret_999", "tok_part1")),
        (
            "api_key=tok_part1\x1b[31m192.168.1.50_tail_secret_999",
            ("_tail_secret_999", "tok_part1"),
        ),
    ]
    for raw, bads in cases:
        out = _scrub.scrub_pii_text(raw)
        for bad in bads:
            assert bad not in out, f"{bad!r} leaked in {out!r} from {raw!r}"
    assert "ok" in _scrub.scrub_pii_text("1.2.3.4:8080\x1b[0mok")


def test_p41b_r10_sec_005_rfc3986_apostrophe_and_json_multiline_empty_headers() -> None:
    # 1. RFC3986 apostrophe before '@', ',', '~', and '\'' in URL userinfo
    for raw, bad in (
        ("https://alice:synth_pa'@localhost:8080/api", "synth_pa"),
        ("https://alice:synth_p',a@localhost:8080/api", "synth_p"),
        ("https://alice:synth_p'~a@localhost:8080/api", "synth_p"),
        ("https://alice:synth_p''a@localhost:8080/api", "synth_p"),
    ):
        out = _scrub.scrub_pii_text(raw)
        assert bad not in out, f"{bad!r} leaked in {out!r}"

    # 2. Pretty-printed multiline JSON headers remain valid JSON
    pretty = '{\n  "Cookie":\n    "sid=synth_secret_999",\n  "ok": true\n}'
    pretty_out = _scrub.scrub_pii_text(pretty)
    parsed_pretty = json.loads(pretty_out)
    assert parsed_pretty["ok"] is True and "synth_secret_999" not in pretty_out

    # 3. Single-line JSON with null / false / list / dict Authorization or Cookie
    for raw_j in (
        '{"Authorization": null, "status": "ok"}',
        '{"Cookie": false, "status": "ok"}',
        '{"Authorization": ["synth_arr_tok_999"], "status": "ok"}',
        '{"Cookie": {"sid": "synth_obj_ck_999"}, "status": "ok"}',
    ):
        j_out = _scrub.scrub_pii_text(raw_j)
        parsed = json.loads(j_out)
        assert parsed["status"] == "ok", f"Corrupted JSON: {j_out!r}"
        assert "synth_arr_tok_999" not in j_out and "synth_obj_ck_999" not in j_out

    # 4. Empty unquoted HTTP headers MUST NOT swallow the following line
    empty_hdr = "Authorization: \nHost: example.com\nstatus=ok"
    empty_out = _scrub.scrub_pii_text(empty_hdr)
    assert "Host: example.com" in empty_out and "status=ok" in empty_out
    empty_ck = "Cookie:\nNext: status=ok"
    assert "Next: status=ok" in _scrub.scrub_pii_text(empty_ck)


def test_p41b_r10_sec_006_acronyms_allcaps_leaf_sn_and_mac_key_parity() -> None:
    payload: dict[str, object] = {
        "BTMac": "deadbeefcafe",
        "BTMAC": "aabbccddeeff",
        "HIDPath": "synth_hid_path_999",
        "HIDPATH": "synth_hid_caps_999",
        "auth\\s/n": "synth_bs_sn_999",
        "device/s/n": "synth_sl_sn_999",
        "device/s / n": "synth_sp_sn_999",
        "device/user/": "synth_trail_usr_999",
        "device \\ sn": "synth_sp_bs_sn_999",
        "controller_mac": "112233445566",
        "controllerMac": "223344556677",
        "mac_addr": "334455667788",
        "macAddr": "445566778899",
        "peer_mac_address": "5566778899aa",
        "primaryMacAddress": "66778899aabb",
    }
    bads = tuple(str(v) for v in payload.values())
    diag = _scrub.scrub_diag_value(payload)
    dumped_d = json.dumps(diag, allow_nan=False)
    for bad in bads:
        assert bad not in dumped_d, f"{bad!r} leaked in scrub_diag_value: {dumped_d!r}"

    rep = DiagnosticReport(
        os_build=22631,
        recommended_usbip_port=3241,
        items=(DiagnosticItem(code="K10", title="T", level="ok", summary="S", details=payload),),
    )
    bundle = report_export.build_doctor_export_bundle(
        rep, app_version="0.8.2", os_build=22631, device_meta=payload
    )
    dumped_j = json.dumps(bundle["json"], allow_nan=False)
    md = str(bundle["markdown"])
    for bad in bads:
        assert bad not in dumped_j, f"{bad!r} leaked in export JSON"
        assert bad not in md, f"{bad!r} leaked in export Markdown"


# ---------------------------------------------------------------------------
# Round 11 regressions: two-phase URL cut preservation, spaced/delimited KV &
# double-glue Bearer, multi-URL & query vbreaks + prose preservation, unified
# JSON/double-JSON/dict containers, raw_k MAC parity, and log-tail split('\n')
# ---------------------------------------------------------------------------
def test_p41b_r11_sec_003_url_cut_preservation_query_vbreaks_multi_url_and_prose() -> None:
    # 1. Pre-query / pre-fragment ANSI-glued secrets & post-query spaced paths/serials
    url_cases = [
        ("https://example.com/p\x1b[0m192.168.1.50?x=1", ("192.168.1.50", "x=1")),
        ("https://example.com/p\x1b[0mghp_AbCdEfGhIjKlMnOpQrSt?x=1", ("AbCdEfGhIjKl",)),
        ("https://example.com/p\x1b[0mAA:BB:CC:DD:EE:FF#frag", ("DD:EE:FF", "frag")),
        ("https://example.com/p\x1b[0msn=f123456789abcdef#frag", ("f123456789abcdef",)),
        ("https://example.com/p\x1b[0mBTHENUM\\DEV_aabbccddeeff?x=1", ("aabbccddeeff",)),
        ("https://example.com/p\x1b[0m/Users/alice/secret.txt?x=1", ("alice", "secret.txt")),
        ("https://example.com/p?a=1\x1b[0ms/n: synth_serial_999", ("synth_serial_999",)),
        ("https://example.com/p?a=1\x1b[0m/Users/Alice Smith/My Secrets/p.txt", ("Alice", "Smith")),
        ("https://example.com/p?a=1\x1b[0mD:/Alice Private/My Secrets/p.txt", ("Alice", "Private")),
        ("https://example.com/p?a=1\x1b[0m~/Alice Private/My Secrets/p.txt", ("Alice", "Private")),
        (
            "https://example.com/p?a=1\x1b[0m//fileserver/Alice Private/p.txt",
            ("fileserver", "Private"),
        ),
        # 2. Vertical breaks right before secret-named URL query params
        (
            "https://example.com/p?\x0btoken=s1&sig=leaked_sig_999#frag_999",
            ("leaked_sig_999", "frag_999"),
        ),
        (
            "https://example.com/p?a=1&\x0bsecret=synth_s1&other=synth_other_999#frag_other_999",
            ("synth_other_999", "frag_other_999"),
        ),
        ("https://example.com/p?\x0capi_key=k1&tail=synth_ff_999", ("synth_ff_999",)),
        ("https://example.com/p?\u2028token=k1&tail=synth_ls_999", ("synth_ls_999",)),
    ]
    for raw, bads in url_cases:
        out = _fs_primitives.scrub_url_secrets(raw, max_len=500)
        for bad in bads:
            assert bad not in out, f"{bad!r} leaked in url out {out!r} from {raw!r}"

    # 3. Multi-URL / redirect URL with vertical-break userinfo in 2nd URL (scrub_pii_text)
    for raw, bad in (
        ("https://a.ex/path\x00https://u:synth_pw_111\x0b@host.example/p", "synth_pw_111"),
        ("https://a.ex/path\x1b[0mhttps://u:synth_pw_222\x0b@host.example/p", "synth_pw_222"),
        ("https://a.ex/redirect/https://u:synth_pw_333\x0b@host.example/p", "synth_pw_333"),
        ("https://a.ex/p?next=https://u:synth_pw_444\x0b@host.example/p", "synth_pw_444"),
    ):
        out = _scrub.scrub_pii_text(raw)
        assert bad not in out, f"{bad!r} leaked in {out!r}"

    # 4. User-facing prose on line after URL vertical break MUST be preserved
    assert "Error? Retry connection" in _fs_primitives.scrub_url_secrets(
        "https://example.com/p?a=1\u2028Error? Retry connection"
    )
    assert "Retry? Yes" in _fs_primitives.scrub_url_secrets(
        "https://example.com/p?a=1\x85Retry? Yes"
    )
    assert "/api/v1/status ok" in _fs_primitives.scrub_url_secrets(
        "https://example.com/p?a=1\u2028/api/v1/status ok"
    )


def test_p41b_r11_sec_004_url_mode_false_double_bearer_spaced_kv_and_paths() -> None:
    cases = [
        # 1. scrub_pii_text (url_mode=False) MUST split glued PII after ?/# in URLs
        ("https://example.com/p?a=1\x1b[0mghp_AbCdEfGhIjKlMnOpQrStUvWxYz", ("AbCdEfGhIjKl",)),
        ("https://example.com/p?a=1\x1b[0msk-proj-synthkey9876543210", ("synthkey9876543210",)),
        ("https://example.com/p?a=1\x1b[0msn=f123456789abcdef", ("f123456789abcdef",)),
        ("https://example.com/p?a=1\x1b[0m192.168.1.50", ("192.168.1.50",)),
        ("https://example.com/p?a=1\x1b[0m2001:db8::1", ("2001:db8::1",)),
        ("https://example.com/p?a=1\x1b[0m/Users/alice/secret.txt", ("alice", "secret.txt")),
        ("https://example.com/p?a=1\x1b[0mBTHENUM\\DEV_aabbccddeeff", ("aabbccddeeff",)),
        ("https://example.com/p?a=1\x1b[0mAA:BB:CC:DD:EE:FF", ("DD:EE:FF",)),
        ("https://example.com/p#frag\x1b[0m192.168.1.50", ("192.168.1.50",)),
        # 2. Double-glued Bearer & base64 +/ after Bearer\x00
        ("err\x1b[31mBearer\x00synth_jwt_999", ("synth_jwt_999",)),
        ("got\x00Bearer\x00synth_jwt_888", ("synth_jwt_888",)),
        ("err\x1b[31mBearer\u200bsynth_jwt_777", ("synth_jwt_777",)),
        ("Bearer\x00+synth_plus_tok_999", ("synth_plus_tok_999",)),
        ("Bearer\x00/synth_slash_tok_999", ("synth_slash_tok_999",)),
        # 3. Mid-secret ANSI/IPv4 inside spaced/delimited KV & Bearer\x00
        ("Bearer\x00tok_part1\x1b[31m192.168.1.50_tail_secret_999", ("_tail_secret_999",)),
        ("api_key: tok_part1\x1b[31m192.168.1.50_tail_secret_999", ("_tail_secret_999",)),
        ("password: pw1\x1b[31m192.168.1.50_my_secret_pw", ("_my_secret_pw",)),
        ("s/n: f1234\x1b[31m192.168.1.50_serial999", ("_serial999",)),
        ("token = tok1\x1b[31m192.168.1.50_secret_tail", ("_secret_tail",)),
        ("(api_key=tok1\x1b[31m192.168.1.50_tail_secret_999)", ("_tail_secret_999",)),
        ("ok=1,api_key=tok1\x1b[31m192.168.1.50_tail_secret_999", ("_tail_secret_999",)),
        # 4. Spaced filesystem paths glued after Bearer / KV tokens
        ("Bearer tok1\x1b[0mD:\\Alice Private\\secret.txt", ("Alice", "Private")),
        ("api_key=tok1\x1b[0mD:\\Alice Private\\secret.txt", ("Alice", "Private")),
        ("Bearer tok1\x1b[0m/Users/Alice Smith/secret.txt", ("Alice", "Smith")),
        ("api_key=tok1\x1b[0m/Users/Alice Smith/My Secrets/p.txt", ("Alice", "Smith")),
    ]
    for raw, bads in cases:
        out = _scrub.scrub_pii_text(raw)
        for bad in bads:
            assert bad not in out, f"{bad!r} leaked in {out!r} from {raw!r}"


def test_p41b_r11_sec_005_json_kv_containers_double_json_pydict_and_url_quotes() -> None:
    # 1. Single-layer JSON object/array KV & numeric secret values remain valid JSON
    for raw_j, bad in (
        ('{"ssh_private_key": {"pem": "miie_super_secret_key"}, "status": "ok"}', "miie_super"),
        ('{"api_key": ["synth_arr_key_999", "synth_arr_2"], "status": "ok"}', "synth_arr_key_999"),
        ('{"password": {"raw": "synth_obj_pw"}, "status": "ok"}', "synth_obj_pw"),
        ('{"secret": [\n  "synth_ml_sec_999"\n], "ok": true}', "synth_ml_sec_999"),
        ('{"Authorization": 987654321, "status": "ok"}', "987654321"),
        ('{\n  "Authorization":\n    12345,\n  "status": "ok"\n}', "12345"),
    ):
        j_out = _scrub.scrub_pii_text(raw_j)
        parsed = json.loads(j_out)
        assert bad not in j_out, f"{bad!r} leaked in {j_out!r}"
        assert parsed.get("status") == "ok" or parsed.get("ok") is True

    # 2. Double-serialized JSON logs with array/object headers & KV stay valid outer + inner JSON
    for inner_obj, bad in (
        ({"Authorization": ["synth_edq_auth_999"], "status": "ok"}, "synth_edq_auth_999"),
        ({"Cookie": {"sid": "synth_edq_ck_999"}, "status": "ok"}, "synth_edq_ck_999"),
        ({"api_key": ["synth_edq_kv_999"], "status": "ok"}, "synth_edq_kv_999"),
    ):
        outer_raw = json.dumps({"msg": json.dumps(inner_obj), "keep": 1})
        outer_out = _scrub.scrub_pii_text(outer_raw)
        outer_parsed = json.loads(outer_out)
        assert outer_parsed["keep"] == 1
        inner_parsed = json.loads(outer_parsed["msg"])
        assert inner_parsed["status"] == "ok"
        assert bad not in outer_out

    # 3. Single-quoted Python dict reprs with embedded ] or } or " inside strings
    for raw_py, bad in (
        ("{'Authorization': ['tok]secret_999'], 'ok': True}", "secret_999"),
        ("{'Cookie': {'a': 'x}secret_999'}, 'ok': True}", "secret_999"),
        ("{'Authorization': ['a\"b', 'synth_sq_arr_999'], 'ok': True}", "synth_sq_arr_999"),
    ):
        out_py = _scrub.scrub_pii_text(raw_py)
        assert bad not in out_py and "'ok': True" in out_py

    # 4. Empty quoted header across newline MUST NOT swallow following line
    empty_q = '"Cookie":\nHost: example.com\nstatus: ok'
    empty_q_out = _scrub.scrub_pii_text(empty_q)
    assert "Host: example.com" in empty_q_out and "status: ok" in empty_q_out

    # 5. Unwrapped RFC3986 apostrophe-comma-apostrophe in URL userinfo + single-quoted CSV URL
    out_uc = _scrub.scrub_pii_text("https://alice:pa','ss@example.com/api")
    assert "alice" not in out_uc and "pa','ss" not in out_uc
    out_csv = _scrub.scrub_pii_text("'https://example.com',alice@example.com")
    assert "'https://example.com'" in out_csv and "alice@example.com" not in out_csv


def test_p41b_r11_sec_006_raw_path_mac_key_parity_and_set_redaction() -> None:
    payload: dict[str, object] = {
        r"C:\Users\Alice\mac_address": "112233445566",
        r"C:\Users\Alice\bt_mac": {"addr": "aabbccddeeff"},
        "CLIENTMAC": "deadbeefcafe",
    }
    diag = _scrub.scrub_diag_value(payload)
    dumped_d = json.dumps(diag, allow_nan=False)
    for bad in ("112233445566", "aabbccddeeff", "deadbeefcafe", "Alice"):
        assert bad not in dumped_d, f"{bad!r} leaked in diag: {dumped_d!r}"

    rep = DiagnosticReport(
        os_build=22631,
        recommended_usbip_port=3241,
        items=(DiagnosticItem(code="K11", title="T", level="ok", summary="S", details=payload),),
    )
    bundle = report_export.build_doctor_export_bundle(
        rep, app_version="0.8.2", os_build=22631, device_meta=payload
    )
    dumped_j = json.dumps(bundle["json"], allow_nan=False)
    for bad in ("112233445566", "aabbccddeeff", "deadbeefcafe", "Alice"):
        assert bad not in dumped_j, f"{bad!r} leaked in export JSON"


def test_p41b_r11_bug_055_log_tail_vertical_control_no_split_leak(tmp_path: pathlib.Path) -> None:
    log_dir = tmp_path / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = log_dir / "bridge.log"
    log_file.write_bytes(
        b"2026 WARN: Bearer\x0bsynth_vt_log_secret_999\n2026 WARN: ok\n"
    )
    tail = _diag_log.read_bounded_log_tail(data_dir=tmp_path, max_lines=50)
    joined = "\n".join(tail)
    assert "synth_vt_log_secret_999" not in joined, f"Leaked via splitlines: {tail!r}"
    assert any("2026 WARN: ok" in line for line in tail)


# ---------------------------------------------------------------------------
# Round 12 regressions: IPv6 bracket \x01 + scheme cut-preservation + prefixed
# KV/single-backslash URL breakouts, IPv6 colon / multi-cut Bearer / min_left /
# seg_start / \u2028 userinfo, unquoted & tuple KV containers + single-quoted
# CSV URLs, and build_crash_record + bare \r log tail
# ---------------------------------------------------------------------------
def test_p41b_r12_sec_003_ipv6_obf_scheme_cuts_prefixed_kv_and_rel_extra() -> None:
    cases = [
        # 1. Obfuscated bracketed IPv6 URL hosts
        ("https://[::1\u200b]:8080/callback#session_bearer_secret999", ("secret999",)),
        ("https://[::1\x00]:8080/dl?rawsecrettoken999", ("rawsecrettoken999",)),
        ("https://[\x1b[31m::1]:8080/callback#session_bearer_secret999", ("secret999",)),
        ("https://[2001:db8\x1b[31m::1]:8080/callback#session_bearer_secret999", ("secret999",)),
        ("https://[fe80::1\x00%25en0]:8080/dl?rawzone999#frag_zone", ("rawzone999", "frag_zone")),
        # 2. PII glued before first full URL scheme
        ("192.168.1.50\x1b[0mhttps://example.com/p?k=sec99", ("192.168.1.50", "sec99")),
        ("10.0.0.42\u200bhttps://example.com/p?k=sec99", ("10.0.0.42", "sec99")),
        ("AA:BB:CC:DD:EE:FF\x1b[0mftp://example.com/p?k=sec99", ("DD:EE:FF", "sec99")),
        ("aabb.ccdd.eeff\x1b[0mamqp://example.com/p?k=sec99", ("aabb.ccdd.eeff", "sec99")),
        # 3. Prefixed KV, MAC, single-quoted & tight-quoted KV, single-backslash NT/root paths
        ("https://example.com/p?a=1\x1b[0msn: synth_serial_999", ("synth_serial_999",)),
        ("https://example.com/p?a=1\x1b[0mauth_token: synth_tok_999", ("synth_tok_999",)),
        ("https://example.com/p?a=1\x1b[0mclient_secret: synth_sec_999", ("synth_sec_999",)),
        ("https://example.com/p?a=1\x1b[0mbt_mac: aabbccddeeff", ("aabbccddeeff",)),
        ("https://example.com/p?a=1\x1b[0m'Cookie': 'sid=synth_ck_999'", ("synth_ck_999",)),
        ('https://example.com/p?a=1\x1b[0mpassword="synth_pw_999"', ("synth_pw_999",)),
        ("https://example.com/p?a=1\x1b[0mpassword='hello synth_pw_999'", ("synth_pw_999",)),
        ("GET /dl?a=1\x1b[0mauth_token: synth_rel_tok_999", ("synth_rel_tok_999",)),
        ('GET /api/v1/dl?tok=1\x1b[0mpassword="synth_rel_pw_999"', ("synth_rel_pw_999",)),
        ("https://example.com/p?a=1\x1b[0m\\Users\\Alice Smith\\secret.txt", ("Alice", "Smith")),
        (
            "https://example.com/p?a=1\x1b[0m\\Device\\HarddiskVolume1\\Alice Private\\f.txt",
            ("Alice", "Private"),
        ),
        (
            "https://example.com/p?a=1\x1b[0m\\??\\C:\\Users\\Alice Private\\f.txt",
            ("Alice", "Private"),
        ),
        (
            "https://example.com/p?a=1\x1b[0m'C:\\Users\\Alice Smith\\secret.txt'",
            ("Alice", "Smith"),
        ),
    ]
    for raw, bads in cases:
        out = _fs_primitives.scrub_url_secrets(raw, max_len=500)
        for bad in bads:
            assert bad not in out, f"{bad!r} leaked in url out {out!r} from {raw!r}"

    # 4. Relative-path NUL bare query with extra_secrets must not leak trailing param
    out_rel = _fs_primitives.scrub_url_secrets(
        "GET /dl\x00?raw_tok_1&tail_secret_2", extra_secrets=("?raw_tok_1",)
    )
    assert "raw_tok_1" not in out_rel and "tail_secret_2" not in out_rel


def test_p41b_r12_sec_004_ipv6_colon_multicut_bearer_min_left_delims_and_u2028() -> None:
    cases = [
        # 1. Colon-followed IPv6 (with and without ANSI/NUL)
        ("2001:db8::1\x1b[0m:ok", ("2001:db8",)),
        ("2001:db8::1\x1b[0m:99999", ("2001:db8",)),
        ("2001:db8::1\x00:timeout", ("2001:db8",)),
        ("Peer 2001:db8::1: connection refused", ("2001:db8",)),
        # 2. Multi-cut obfuscated Bearer
        ("err\x1b[31mBe\u200barer\x00synth_jwt_999", ("synth_jwt_999",)),
        ("err\x1b[31mBe\x1b[0marer\x1b[0msynth_jwt_888", ("synth_jwt_888",)),
        # 3. min_left clamping on ANSI-split Bearer / s/n / sn + mid-secret IPv4
        ("err\x1b[31mBearer tok1\x1b[31m192.168.1.50_secret_tail", ("_secret_tail",)),
        ("err\x1b[31ms/n: f1234\x1b[31m192.168.1.50_secret_tail", ("_secret_tail",)),
        ("err\x1b[31msn: f1234\x1b[31m192.168.1.50_secret_tail", ("_secret_tail",)),
        # 4. Prefixed KV / MAC breakouts after active Bearer / KV
        ("Bearer tok1\x1b[0mauth_token: synth_tok_999", ("synth_tok_999",)),
        ("Bearer tok1\x1b[0mssh_private_key: synth_pk_999", ("synth_pk_999",)),
        ("api_key=tok1\x1b[0mbt_mac: aabbccddeeff", ("aabbccddeeff",)),
        # 5. KV preceded by &, ", ', | with mid-secret IPv4
        ("a=1&api_key=tok1\x1b[31m192.168.1.50_amp_tail_999", ("_amp_tail_999",)),
        ('"api_key=tok1\x1b[31m192.168.1.50_dq_tail_999"', ("_dq_tail_999",)),
        ("ok|api_key=tok1\x1b[31m192.168.1.50_pipe_tail_999", ("_pipe_tail_999",)),
        # 6. Unicode line breaks inside URL userinfo in scrub_pii_text
        ("https://u:pw_u2028_999\u2028@example.com/p", ("pw_u2028_999",)),
        ("https://u:pw_nel_999\x85@example.com/p", ("pw_nel_999",)),
    ]
    for raw, bads in cases:
        out = _scrub.scrub_pii_text(raw)
        for bad in bads:
            assert bad not in out, f"{bad!r} leaked in {out!r} from {raw!r}"
    assert _scrub.scrub_pii_text("::1: ok") == "::1: ok"


def test_p41b_r12_sec_005_unquoted_and_tuple_kv_containers_and_sq_csv_urls() -> None:
    cases = [
        ('ssh_private_key={"pem": "miie_super_secret_key"}', ("miie_super_secret_key",)),
        ("ssh_private_key={'pem': 'miie_super_secret_key'}", ("miie_super_secret_key",)),
        ('api_key=["synth_k1", "synth_k2_999"], status=ok', ("synth_k1", "synth_k2_999")),
        ('password: {"raw": "synth_pw_999"}', ("synth_pw_999",)),
        (
            "Config(api_key=['synth_dc_list_999'], ssh_private_key={'pem': 'synth_dc_pem_999'}, "
            "password=('synth_dc_tup_999',))",
            ("synth_dc_list_999", "synth_dc_pem_999", "synth_dc_tup_999"),
        ),
        ("{'password': ('synth_tup_pw_999',), 'ok': True}", ("synth_tup_pw_999",)),
        ("'https://alice:secret_pw_999@localhost:8080',bob@example.com", ("secret_pw_999", "bob")),
        ("'https://alice:sec:ret_999@example.com',bob@example.com", ("sec:ret_999", "bob")),
        ("'https://alice:pa',ss_999@localhost:8080/api'", ("pa',ss_999",)),
    ]
    for raw, bads in cases:
        out = _scrub.scrub_pii_text(raw)
        for bad in bads:
            assert bad not in out, f"{bad!r} leaked in {out!r} from {raw!r}"
    assert "'ok': True" in _scrub.scrub_pii_text("{'password': ('synth_tup_pw_999',), 'ok': True}")
    assert "'https://example.com'" in _scrub.scrub_pii_text("'https://example.com',bob@example.com")


def test_p41b_r12_bug_055_crash_record_vbreak_and_log_tail_bare_cr(tmp_path: pathlib.Path) -> None:
    msg = (
        "Bearer" + chr(11) + "synth_http_crash_tok_999 "
        + "https://alice:synth_http_pw_999" + chr(11) + "@host/p"
    )
    try:
        raise RuntimeError(msg)
    except RuntimeError as exc:
        rec = _diag_log.build_crash_record(type(exc), exc, exc.__traceback__)
    dumped = json.dumps(rec, allow_nan=False)
    assert "synth_http_crash_tok_999" not in dumped, f"Leaked in crash tb: {dumped!r}"
    assert "synth_http_pw_999" not in dumped, f"Leaked URL pw in crash tb: {dumped!r}"

    log_dir = tmp_path / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    (log_dir / "bridge.log").write_bytes(
        b"2026 WARN: Bearer\rsynth_http_cr_tok_999\n2026 WARN: ok\n"
    )
    tail = _diag_log.read_bounded_log_tail(data_dir=tmp_path, max_lines=50)
    assert "synth_http_cr_tok_999" not in "\n".join(tail), f"Leaked via bare CR: {tail!r}"


# ---------------------------------------------------------------------------
# Round 13 regressions: bare CR 0x0d everywhere, tab/nl/cr policy keys,
# tight KV containers & 4-bs/sys paths in URLs, min_left clamping on right
# helpers & two-cut/quoted/delimited KV, JSON-safe & container MACs + IPv6
# zone backtracking, and O(N) closers / URL / MAC ReDoS elimination
# ---------------------------------------------------------------------------
def test_p41b_r13_sec_003_url_kv_containers_wrapped_secrets_sys_paths_and_cr() -> None:
    u = "https://example.com/p?a=1\x1b[0m"
    cases = [
        # 1. Tight KV containers & container-wrapped secrets after URL query/frag
        (u + 'ssh_private_key={"pem": "synth_pem_999"}', ("synth_pem_999",)),
        (u + "ssh_private_key={'pem': 'synth_pem_999'}", ("synth_pem_999",)),
        (u + 'api_key=["synth_arr_1", "synth_arr_2"]', ("synth_arr_1", "synth_arr_2")),
        (u + "password=('a', 'synth_tup_2')", ("synth_tup_2",)),
        (u + "'api_key':{'k': 'synth_sq_kv_999'}", ("synth_sq_kv_999",)),
        (u + '\\"api_key\\":{\\"k\\":\\"synth_edq_kv_999\\"}', ("synth_edq_kv_999",)),
        (u + "[Bearer synth_brk_jwt_999]", ("synth_brk_jwt_999",)),
        (u + "{'api_key': 'synth_wrap_999'}", ("synth_wrap_999",)),
        (u + "mac_addr: aabbccddeeff", ("aabbccddeeff",)),
        ('GET /dl?a=1\x1b[0mssh_private_key={"pem": "synth_rel_pem_999"}', ("synth_rel_pem_999",)),
        # 2. Four-backslash Win32 extended paths & single-backslash system paths
        (u + "\\\\\\\\?\\\\UNC\\\\srv\\\\Alice Private\\\\f.txt", ("Alice", "Private")),
        (u + "\\Program Files\\Alice Private\\f.txt", ("Alice", "Private")),
        (u + "\\ProgramData\\Alice Private\\secret.txt", ("Alice", "Private")),
        (u + "\\Windows\\Temp\\alice_secret.log", ("alice_secret",)),
        # 3. Bare CR inside URL userinfo, query, and fragment
        ("https://alice:synth_cr_pw_999\r@example.com/p", ("synth_cr_pw_999",)),
        ("https://example.com/p\r#synth_cr_f_999", ("synth_cr_f_999",)),
        ("https://example.com/p?a=1\r&sig=synth_cr_q_999", ("synth_cr_q_999",)),
    ]
    for raw, bads in cases:
        out = _fs_primitives.scrub_url_secrets(raw, max_len=500)
        for bad in bads:
            assert bad not in out, f"{bad!r} leaked in url out {out!r} from {raw!r}"


def test_p41b_r13_sec_004_min_left_right_clamping_bare_cr_kv_and_sys_paths() -> None:
    cases = [
        # 1. Multi-cut IPv4 and file:// scheme min_left clamping
        ("err\x1b[0m1\u200b0.0.0.1", ("0.0.0.1", "10.0.0.1")),
        ("code200\x1b[0m1\u200b0.0.0.42", ("0.0.0.42", "10.0.0.42")),
        ("err\x1b[0m10\u200b0.64.1.2", ("0.64.1.2",)),
        ("err\x1b[0m1\u200b1.2.3.4", ("1.2.3.4",)),
        ("192.168.1.50\x1b[0mfi\u200ble://srv/Alice Private/secret.txt", ("192.168.1.50", "Alice")),
        # 2. Bare CR in Bearer, URL userinfo, Cookie, KV
        ("Bearer\rsynth_cr_jwt_999", ("synth_cr_jwt_999",)),
        ("https://alice:synth_cr_pw\r@example.com/api", ("synth_cr_pw",)),
        ("Cookie: a=1\r; session_id=synth_cr_ck_999", ("synth_cr_ck_999",)),
        ("api_key=\rsynth_cr_kv_999", ("synth_cr_kv_999",)),
        # 3. Two-cut colon KV, quoted-key spaced KV, pipe/quote/query/angle KV
        ("api_key:\x1b[31m192.168.1.50\x1b[0m_tail_secret_999", ("_tail_secret_999",)),
        ('"api_key": tok_part1\x1b[31m192.168.1.50_tail_secret_999', ("_tail_secret_999",)),
        ("'token': tok_part1\x1b[31m192.168.1.50_tail_secret_999", ("_tail_secret_999",)),
        ("foo?api_key=tok1\x1b[31m192.168.1.50_tail_secret_999", ("_tail_secret_999",)),
        ("<api_key=tok1\x1b[31m192.168.1.50_tail_secret_999>", ("_tail_secret_999",)),
        ("ok|api_key: tok1\x1b[31m192.168.1.50_pipe_sp_999", ("_pipe_sp_999",)),
        ('"api_key: tok1\x1b[31m192.168.1.50_dq_sp_999"', ("_dq_sp_999",)),
        ("'api_key: tok1\x1b[31m192.168.1.50_sq_sp_999'", ("_sq_sp_999",)),
        # 4. Single-backslash Windows system paths
        ("err\x1b[31m\\ProgramData\\Alice Private\\cfg.ini", ("Alice", "Private")),
        ("err\x1b[31m\\Windows\\Temp\\alice_secret.log", ("alice_secret",)),
    ]
    for raw, bads in cases:
        out = _scrub.scrub_pii_text(raw)
        for bad in bads:
            assert bad not in out, f"{bad!r} leaked in {out!r} from {raw!r}"
    # CRLF line breaks preserved cleanly
    assert _scrub.scrub_pii_text("line1\r\nline2") == "line1\r\nline2"


def test_p41b_r13_sec_005_json_safe_macs_container_macs_and_ipv6_zone_colon() -> None:
    # 1. Single & double JSON MAC keys stay valid JSON and redact MACs
    for raw_j, bad in (
        ('{"btMac": "aabbccddeeff", "ok": true}', "aabbccddeeff"),
        ('{"mac_address": "AA:BB:CC:DD:EE:FF", "ok": true}', "DD:EE:FF"),
        ('{"bt_mac": ["aabbccddeeff", "112233445566"], "ok": true}', "aabbccddeeff"),
        ('{"bt_mac": {"addr": "aabbccddeeff"}, "ok": true}', "aabbccddeeff"),
    ):
        j_out = _scrub.scrub_pii_text(raw_j)
        parsed = json.loads(j_out)
        assert parsed["ok"] is True and bad not in j_out

    outer = json.dumps(
        {"msg": json.dumps({"bt_mac": "aabbccddeeff", "mac_addr": "112233445566"}), "ok": 1}
    )
    outer_out = _scrub.scrub_pii_text(outer)
    assert "aabbccddeeff" not in outer_out and "112233445566" not in outer_out
    assert json.loads(json.loads(outer_out)["msg"])["bt_mac"]

    # 2. Free-text mac_addr, btMacAddr, and unquoted MAC containers
    for raw, bad in (
        ("mac_addr=aabbccddeeff mac-addr: 112233445566 btMacAddr=deadbeefcafe", "aabbccddeeff"),
        ("mac_addr=aabbccddeeff mac-addr: 112233445566 btMacAddr=deadbeefcafe", "112233445566"),
        ("mac_addr=aabbccddeeff mac-addr: 112233445566 btMacAddr=deadbeefcafe", "deadbeefcafe"),
        ("bt_mac=['aabbccddeeff', '112233445566']", "aabbccddeeff"),
    ):
        assert bad not in _scrub.scrub_pii_text(raw)

    # 3. IPv6 zone-ID followed by colon MUST NOT backtrack into zone name
    out_z1 = _scrub.scrub_pii_text("Peer fe80::1%corp_vpn_99: refused")
    out_z2 = _scrub.scrub_pii_text("Peer fe80::1%eth0: refused")
    assert "corp_vpn" not in out_z1 and "_99" not in out_z1 and out_z1 == "Peer <ip>: refused"
    assert "eth0" not in out_z2 and "h0" not in out_z2 and out_z2 == "Peer <ip>: refused"


def test_p41b_r13_sec_006_control_whitespace_policy_keys() -> None:
    payload: dict[str, object] = {
        "api\tkey": "tab_k_999",
        "private\nkey": "nl_pk_999",
        "ssh_private\rkey": "cr_pk_999",
        "pass\nword": "nl_pw_999",
        "user\tname": "tab_u_999",
        "user\rname": "cr_u_999",
        "host\rname": "cr_h_999",
        "host\tname": "tab_h_999",
        "endpoint\tid": "tab_ep_999",
        "instance\nid": "nl_inst_999",
        "install\tdir": "tab_dir_999",
        "mac\taddress": "aabbccddeeff",
        "mac\raddr": "112233445566",
    }
    bads = tuple(str(v) for v in payload.values())
    d_diag = json.dumps(_scrub.scrub_diag_value(payload), allow_nan=False)
    for bad in bads:
        assert bad not in d_diag, f"{bad!r} leaked in scrub_diag_value"

    rep = DiagnosticReport(
        os_build=22631,
        recommended_usbip_port=3241,
        items=(DiagnosticItem(code="K13", title="T", level="ok", summary="S", details=payload),),
    )
    bundle = report_export.build_doctor_export_bundle(
        rep, app_version="0.8.2", os_build=22631, device_meta=payload
    )
    d_json, md = json.dumps(bundle["json"], allow_nan=False), str(bundle["markdown"])
    for bad in bads:
        assert bad not in d_json and bad not in md, f"{bad!r} leaked in export"


def test_p41b_r13_bug_055_bare_cr_crash_msg_thread_log_tail_and_md(tmp_path: pathlib.Path) -> None:
    msg = (
        "Bearer" + chr(13) + "synth_cr_msg_999 Cookie: a=1" + chr(13)
        + "; sid=synth_cr_ck_999 https://alice:synth_cr_u_999" + chr(13) + "@host/p"
    )
    thr = "thr" + chr(13) + "Bearer" + chr(13) + "synth_cr_thr_999"
    try:
        raise RuntimeError(msg)
    except RuntimeError as exc:
        rec = _diag_log.build_crash_record(type(exc), exc, exc.__traceback__, thread_name=thr)
    dumped = json.dumps(rec, allow_nan=False)
    for bad in ("synth_cr_msg_999", "synth_cr_ck_999", "synth_cr_u_999", "synth_cr_thr_999"):
        assert bad not in dumped, f"{bad!r} leaked in crash record: {dumped!r}"

    log_dir = tmp_path / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    (log_dir / "bridge.log").write_bytes(
        b"2026 WARN: https://alice:synth_tail_cr_pw_999\r@example.com/p\n"
    )
    tail = _diag_log.read_bounded_log_tail(data_dir=tmp_path, max_lines=50)
    assert "synth_tail_cr_pw_999" not in "\n".join(tail), f"Leaked in tail: {tail!r}"


def test_p41b_r13_perf_002_linear_compact_mac_url_and_alternating_closers() -> None:
    t0 = time.perf_counter()
    out_mac = _scrub.scrub_pii_text(("-a" * 8000) + "mac=0000000000000")
    out_mac2 = _scrub.scrub_pii_text(("-a" * 6000) + ":")
    t_mac = time.perf_counter() - t0
    assert t_mac < 0.25 and out_mac and out_mac2

    t1 = time.perf_counter()
    _fs_primitives.scrub_url_secrets("a" * 32000, max_len=33000)
    t_url = time.perf_counter() - t1
    assert t_url < 0.15

    t2 = time.perf_counter()
    raw_alt = "https://example.com/p?k=sec" + (")]" * 24000)
    out_alt = _fs_primitives.scrub_url_secrets(raw_alt, max_len=50000)
    t_alt = time.perf_counter() - t2
    assert t_alt < 0.15 and "sec" not in out_alt








