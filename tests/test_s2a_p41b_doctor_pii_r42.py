"""Round 42 1:1 disjoint per-spec regression & perf proofs for P41B_DOCTOR_PII (zero mocks)."""

from __future__ import annotations

import json
import time

from dualsense_bridge.doctor import _diag_log, _fs_primitives, _scrub, report_export
from dualsense_bridge.doctor._scrub_core import paths as _paths
from dualsense_bridge.doctor.models import DiagnosticItem, DiagnosticReport


def test_p41b_r42_sec_003_angle_url_comparisons_mixed_bs_fs_paths_and_device_nt() -> None:
    """SEC-003: URL <> comparisons/tags, mixed BS+FS stopword paths, /Device/ & RU/EN prose."""
    # 1. Ordinary '<' comparisons before bare URLs & angle tokens inside URLs must NOT leak
    url_cases: list[tuple[str, str]] = [
        (
            "err (count < 5): https://api.example.com/v1/item?x=1>0&sig=r42_gt_999#frag_gt_999",
            "r42_gt_999",
        ),
        (
            "retry < 3\nhttps://api.example.com/v1/item?x=a<b&sig=r42_nl_lt_999#frag_nl_lt_999",
            "r42_nl_lt_999",
        ),
        (
            "latency < 50ms at https://api.example.com/v1/item?x=a>b&sig=r42_cmp_999",
            "r42_cmp_999",
        ),
        (
            "if x < 5: https://example.com:80>secret_pw_999@localhost:8080/v1/item",
            "secret_pw_999",
        ),
        ("https://api.example.com/v1/item?tpl=<b>&sig=r42_b_999#frag_b_999", "r42_b_999"),
        ("https://api.example.com/v1/item?tpl=<name>&sig=r42_tag_999#frag_tag_999", "r42_tag_999"),
        ("https://api.example.com/v1/item?x=</a>&sig=r42_ca_999", "r42_ca_999"),
        ("https://api.example.com/v1/item?x=a</b&sig=r42_cb_999", "r42_cb_999"),
        ("https://api.example.com/v1/item?x=1<a>2#frag_a_999", "frag_a_999"),
        ("https://api.example.com/v1/item?x=1><2&sig=r42_gtlt_999#frag_gtlt_999", "r42_gtlt_999"),
        ("<https://api.example.com/v1/item?x=a<b&sig=r42_aw_999>", "r42_aw_999"),
    ]
    for raw, bad in url_cases:
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=400)
        assert bad not in out_u, f"url leaked {bad!r}: {out_u!r}"
        if "secret_pw_999" in raw:
            assert bad not in _scrub.scrub_pii_text(raw)

    # Trailing HTML tags & angle-wrapped URLs stay intact
    assert _fs_primitives.scrub_url_secrets(
        "https://api.example.com/v1/item?k=1</a>"
    ) == "https://api.example.com/v1/item</a>"
    assert _fs_primitives.scrub_url_secrets(
        "<https://api.example.com/v1/item?k=1> ok"
    ) == "<https://api.example.com/v1/item> ok"
    assert "https://example.com:8443><email></a>" in _scrub.scrub_pii_text(
        "<a href=https://example.com:8443>user@example.com</a>"
    )

    # 2. Mixed backslash-parent + forward-slash stopword paths & /Device/ NT paths
    mixed_cases: list[tuple[str, str]] = [
        (r"C:\Users\Alice\Documents and Settings/AlicePrivate", "AlicePrivate"),
        (r"C:\Users\Alice\Documents and Settings/my backup.zip", "my backup.zip"),
        (r"C:\Users\Alice\docs and keys/alice_secret.txt", "alice_secret.txt"),
        (r"\\srv\share\Docs and Settings/AlicePrivate", "AlicePrivate"),
        (r"C:\Users\Иван\Документы и настройки/секрет_файл", "секрет_файл"),
        (r"C:\Users\Иван\файлы и ключи/секрет.txt", "секрет.txt"),
        (r"//?/C:\Users\Alice\My Docs and Keys/secret.txt", "secret.txt"),
        ("/Device/HarddiskVolume3/Users/Alice/secret.txt", "HarddiskVolume3"),
    ]
    for raw, bad in mixed_cases:
        for fn_name, out in (
            ("pii", _scrub.scrub_pii_text(raw)),
            ("url", _fs_primitives.scrub_url_secrets(raw, max_len=400)),
            ("win", _fs_primitives.scrub_windows_paths(raw)),
        ):
            assert bad not in out, f"{fn_name} leaked {bad!r}: {out!r}"

    # 3. User-facing English & Russian diagnostic slash prose MUST be preserved
    prose_cases: list[tuple[str, str]] = [
        ("Open C:/Users/Alice/mods for провод/Bluetooth mode", "провод/Bluetooth mode"),
        ("Check C:/Users/Alice/app in Простой/Профи mode", "Простой/Профи mode"),
        ("File C:/Users/Alice/config for Windows 10/11 support", "Windows 10/11 support"),
        ("Check C:/Users/Alice/audio for 24-bit/48kHz playback", "24-bit/48kHz playback"),
        ("Check C:/Users/Alice/pad for DualSense/Edge controller", "DualSense/Edge controller"),
        ("Path C:/Users/Alice/dir in light/dark theme", "light/dark theme"),
        ("Path C:/Users/Alice/dir for ok/warn/error levels", "ok/warn/error levels"),
        ("Open /Users/alice/app to test trigger/rumble feedback", "trigger/rumble feedback"),
        ("Check C:/Users/Alice/mods for audio/haptics output", "audio/haptics output"),
        ("Проверьте C:/Users/Иван/mods и настройки звука/хаптики", "звука/хаптики"),
        ("Found C:/Users/Alice/app in Steam/Epic library", "Steam/Epic library"),
        ("Open C:/Users/Alice/app in dev/prod mode", "dev/prod mode"),
    ]
    for raw, keep in prose_cases:
        out = _scrub.scrub_pii_text(raw)
        assert "Alice" not in out and "Иван" not in out, f"path leaked: {out!r}"
        assert keep in out, f"diagnostic prose swallowed ({keep!r}): {out!r}"


def test_p41b_r42_sec_004_obf_unicode_escape_punct_qkeys_and_esq_comma() -> None:
    """SEC-004: ANSI/ZWSP/NUL cuts on Unicode/escaped/punctuated quoted keys & esq commas."""
    obf_cases: list[tuple[str, str]] = [
        ('prefix\x1b[31m"ключ_secret": r42_ru_q_999', "r42_ru_q_999"),
        ("prefix\u200b'секрет_api_key': r42_zw_ru_999", "r42_zw_ru_999"),
        ('prefix\x1b[31m"\\u0073ecret": r42_uesc_999', "r42_uesc_999"),
        ("prefix\x1b[31m'\\u0073ecret': r42_sq_uesc_999", "r42_sq_uesc_999"),
        ('prefix\x1b[31m"[secret]": r42_brk_999', "r42_brk_999"),
        ('prefix\x1b[31m"api_key(prod)": r42_par_999', "r42_par_999"),
    ]
    for raw, bad in obf_cases:
        assert bad not in _scrub.scrub_pii_text(raw), raw
        assert bad not in _fs_primitives.scrub_url_secrets(raw, max_len=400), raw

    # Bare apostrophe + comma inside escaped-single-quote value must not truncate early
    esq_comma = r"api_key=\'part1', r42_esq_comma_999\'"
    assert "r42_esq_comma_999" not in _scrub.scrub_pii_text(esq_comma)
    assert "r42_esq_comma_999" not in _fs_primitives.scrub_url_secrets(esq_comma, max_len=400)

    # Diagnostic domain nouns after status words stay intact
    diag_msg = _scrub.scrub_pii_text("token=revoked controller disconnected")
    assert "controller disconnected" in diag_msg, diag_msg


def test_p41b_r42_sec_005_yaml12_nospace_spaced_long_over8k_and_bs_tokens_emails_ipv6() -> None:
    """SEC-005: YAML 1.2 child keys (no-space/spaced/long/>8KB) & backslash UPN/tokens/IPv6."""
    # 1. Backslash-preceded Windows domain UPN emails, tokens, IPv6 & EAI emails
    bs_cases: list[tuple[str, str]] = [
        (r"Login failed for CORP\alice.smith@corp.example.com", "alice.smith"),
        (json.dumps({"msg": r"CORP\alice.smith@corp.example.com"}), "alice.smith"),
        (r"err\sk-proj-r42_key_9876543210", "r42_key_9876543210"),
        (r"err\\ghp_r42_tok_abcdef123456", "r42_tok_abcdef123456"),
        (r'{"msg": "err\\ghp_r42_tok_abcdef123456"}', "r42_tok_abcdef123456"),
        (r"peer\2001:db8::dead:beef", "dead:beef"),
        ("Contact пользователь@пример.рф for logs", "пример.рф"),
    ]
    for raw, bad in bs_cases:
        out_p = _scrub.scrub_pii_text(raw)
        assert bad not in out_p, f"pii leaked {bad!r}: {out_p!r}"

    # 2. YAML 1.2 child keys: quoted no-space, unquoted spaced/colon, >128 chars, >8KB map
    long_k = "k" * 135
    over8k_val = "api_key:\n  value: " + ("A" * 8200) + "\n  extra: r42_past_8k_999\nstatus: ok"
    over8k_benign = (
        "api_key:\n"
        + ("  host: example.local\n" * 450)
        + "  value: r42_after_450_999\nstatus: ok"
    )
    yaml_cases: list[tuple[str, str]] = [
        ('api_key:\n  "value":"r42_qq_nospace_999"\nstatus: ok', "r42_qq_nospace_999"),
        ('api_key:\n  "value":r42_nospace_999\nstatus: ok', "r42_nospace_999"),
        ("api_key:\n  'value':r42_sq_nospace_999\nstatus: ok", "r42_sq_nospace_999"),
        ("api_key:\n  my key: r42_uq_space_999\nstatus: ok", "r42_uq_space_999"),
        ("api_key:\n  мой ключ: r42_ru_space_999\nstatus: ok", "r42_ru_space_999"),
        ("bt_mac:\n  pad 1: aabbccddeeff\nstatus: ok", "aabbccddeeff"),
        ("api_key:\n  foo:bar: r42_uq_colon_999\nstatus: ok", "r42_uq_colon_999"),
        (f'api_key:\n  "{long_k}": r42_k135_999\nstatus: ok', "r42_k135_999"),
        (over8k_val, "r42_past_8k_999"),
        (over8k_benign, "r42_after_450_999"),
    ]
    for raw, bad in yaml_cases:
        out_p = _scrub.scrub_pii_text(raw)
        assert bad not in out_p and "status: ok" in out_p, f"yaml leaked {bad!r}: {out_p[-120:]!r}"


def test_p41b_r42_sec_006_doctor_export_bundle_upn_yaml12_mixed_paths_and_ru_prose() -> None:
    """SEC-006: Doctor & Support exports scrub UPN/YAML1.2/mixed paths & keep RU/EN prose."""
    rep = DiagnosticReport(
        os_build=26100,
        recommended_usbip_port=3240,
        items=(
            DiagnosticItem(
                code="UI_L10N",
                title="Проверка",
                level="warn",
                summary="File C:/Users/Иван/App/config for Windows 10/11 and Простой/Профи mode",
                recommendation=(
                    r"Login failed for CORP\alice.smith@corp.example.com; "
                    r"see C:\Users\Иван\Документы и настройки/секрет_файл and "
                    "/Device/HarddiskVolume3/Users/Alice/secret.txt\n"
                    "api_key:\n  my key: r42_export_uq_999\nstatus: ok"
                ),
            ),
        ),
    )
    bundle = report_export.build_doctor_export_bundle(rep, app_version="0.8.1", os_build=26100)
    support = report_export.build_support_bundle(
        rep, app_version="0.8.1", os_build=26100, runtime_summary={"status": "ok"}
    )
    doc_sec = support["doctor"]
    assert isinstance(doc_sec, dict)
    for blob in (
        str(bundle["markdown"]),
        json.dumps(bundle["json"], ensure_ascii=False),
        str(doc_sec["markdown"]),
        json.dumps(support, ensure_ascii=False),
    ):
        for bad in (
            "alice.smith",
            "секрет_файл",
            "HarddiskVolume3",
            "r42_export_uq_999",
            "Alice",
            "Иван",
        ):
            assert bad not in blob, f"leaked {bad!r} in export"
        assert "Windows 10/11 and Простой/Профи mode" in blob


def test_p41b_r42_perf_002_cold_home_dir_skip_and_compact_path_regex() -> None:
    """PERF-002: cold _scrub_home_dir skips regex compile when home absent; PATH_PII_RE compact."""
    assert len(_paths.PATH_PII_RE.pattern) < 14_000, (
        f"PATH_PII_RE bloated: {len(_paths.PATH_PII_RE.pattern)} chars"
    )
    prev_cache = _scrub._HOME_PATTERNS_CACHE
    _scrub._HOME_PATTERNS_CACHE = None
    try:
        t0 = time.perf_counter()
        out = _scrub.scrub_pii_text("Failed opening /opt/nonhome/sample.log")
        dt_ms = (time.perf_counter() - t0) * 1000.0
        assert out == "Failed opening /opt/nonhome/sample.log"
        assert _scrub._HOME_PATTERNS_CACHE is None, "compiled home patterns despite absent home dir"
        assert dt_ms < 25.0, f"cold scrub without home dir slow: {dt_ms:.2f}ms"
    finally:
        _scrub._HOME_PATTERNS_CACHE = prev_cache


def test_p41b_r42_bug_055_crash_json_emergency_fallback_preserves_thread_key() -> None:
    """BUG-055: _encode_bounded_crash_json emergency fallback keeps thread key & valid JSON."""
    oversized = {
        "schema_version": 1,
        "utc": "2026-12-14T00:00:00Z",
        "app_version": "0.8.1",
        "source": "threading",
        "thread": "hid-worker-1",
        "exception_type": "RuntimeError",
        "message": "M" * 4000,
        "extra_blob": "Z" * (_diag_log._MAX_CRASH_BYTES + 4096),
        "traceback": [],
    }
    raw = _diag_log._encode_bounded_crash_json(oversized)
    data = json.loads(raw)
    assert data.get("thread") == "hid-worker-1", f"missing thread key in fallback: {data!r}"
    assert len(raw.encode("utf-8")) <= _diag_log._MAX_CRASH_BYTES
