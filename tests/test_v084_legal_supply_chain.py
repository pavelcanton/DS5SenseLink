"""v0.8.4 Batch D regression tests: LEGAL-001..004, BUG-020, SEC-002, and SEC-004."""

from __future__ import annotations

import asyncio
import hashlib
import http.server
import importlib.machinery
import importlib.util
import io
import json
import pathlib
import re
import subprocess
import sys
import threading
import tomllib
import zipfile
from typing import Any

import pytest
from scripts import build_exe, check_catalog_updates

from dualsense_bridge import legal
from dualsense_bridge.mods._http_safe import HttpResponseData
from dualsense_bridge.mods.catalog import ModCatalog, ModCatalogEntry
from dualsense_bridge.mods.downloader import ModDownloader

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC_PATH = REPO_ROOT / "dualsense_bridge.spec"


class _FakeAnalysis:
    def __init__(self, *_args: Any, **kwargs: Any) -> None:
        self.pure: list[Any] = []
        self.scripts: list[Any] = []
        self.binaries: list[tuple[str, str, str]] = [
            ("python313.dll", r"C:\py\python313.dll", "BINARY"),
            ("VCRUNTIME140.dll", r"C:\py\VCRUNTIME140.dll", "BINARY"),
            ("VCRUNTIME140_1.dll", r"C:\py\VCRUNTIME140_1.dll", "BINARY"),
            ("libcrypto-3-x64.dll", r"C:\py\libcrypto-3-x64.dll", "BINARY"),
            ("libffi-8.dll", r"C:\py\libffi-8.dll", "BINARY"),
            ("ucrtbase.dll", r"C:\Windows\System32\ucrtbase.dll", "BINARY"),
            (
                "api-ms-win-core-file-l1-1-0.dll",
                r"C:\Windows\System32\api-ms-win-core-file-l1-1-0.dll",
                "BINARY",
            ),
            (
                "api-ms-win-crt-runtime-l1-1-0.dll",
                r"C:\Windows\System32\api-ms-win-crt-runtime-l1-1-0.dll",
                "BINARY",
            ),
        ]
        self.datas: list[tuple[str, str, str]] = []
        for src, dst in kwargs.get("datas", []):
            src_p = pathlib.Path(src)
            dest = src_p.name if dst == "." else f"{dst}/{src_p.name}"
            self.datas.append((dest, src, "DATA"))


def _exec_spec_module(tmp_path: pathlib.Path) -> Any:
    loader = importlib.machinery.SourceFileLoader("dsb_spec_v084_batch_d", str(SPEC_PATH))
    mod_spec = importlib.util.spec_from_loader("dsb_spec_v084_batch_d", loader)
    assert mod_spec is not None and mod_spec.loader is not None
    mod = importlib.util.module_from_spec(mod_spec)
    work_dir = tmp_path / "pyi_work"
    work_dir.mkdir(parents=True, exist_ok=True)
    mod.__dict__.update(
        {
            "SPECPATH": str(REPO_ROOT),
            "workpath": str(work_dir),
            "Analysis": _FakeAnalysis,
            "PYZ": lambda *_a, **_kw: None,
            "EXE": lambda *_a, **_kw: None,
            "COLLECT": lambda *_a, **_kw: None,
        }
    )
    mod_spec.loader.exec_module(mod)
    return mod


def _make_zip_bytes(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


class _ScriptedFetcher:
    def __init__(self, responses: dict[str, HttpResponseData]) -> None:
        self._responses = responses
        self.requested: list[str] = []

    async def get(
        self, url: str, *, headers: dict[str, str], max_bytes: int
    ) -> HttpResponseData:
        del headers, max_bytes
        self.requested.append(url)
        return self._responses.get(url, HttpResponseData(404, {}, b"not found"))


@pytest.mark.unit
def test_legal001_stdlib_only_import_and_frozen_source_loading(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """LEGAL-001: legal.py stays stdlib-only and loads docs in frozen, companion, & source modes."""
    probe_code = (
        "import json, sys; "
        "import dualsense_bridge.legal as L; "
        "docs = L.load_legal_documents(); "
        "heavy = [m for m in ('aiohttp', 'pydantic', 'pydantic_core', "
        "'dualsense_bridge.doctor', 'dualsense_bridge.doctor._scrub') if m in sys.modules]; "
        "print(json.dumps({'keys': sorted(docs.keys()), 'heavy': heavy, "
        "'bundle_len': len(L.format_legal_bundle_text(docs))}))"
    )
    proc = subprocess.run(  # noqa: S603
        [sys.executable, "-c", probe_code],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=True,
        timeout=20,
    )
    result = json.loads(proc.stdout)
    assert result["keys"] == sorted(legal.LEGAL_DOCUMENT_NAMES)
    assert result["heavy"] == [], f"Heavy modules eagerly imported by legal.py: {result['heavy']}"
    assert result["bundle_len"] > 10_000

    # Frozen mode reads directly from sys._MEIPASS
    fake_mei = tmp_path / "_MEI_LEGAL"
    fake_mei.mkdir()
    (fake_mei / "LICENSE").write_text("FROZEN_MIT_LICENSE", encoding="utf-8")
    (fake_mei / "NOTICE").write_text("FROZEN_APACHE_NOTICE", encoding="utf-8")
    (fake_mei / "THIRD_PARTY_LICENSES.txt").write_text("FROZEN_TPL_CORPUS", encoding="utf-8")
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(fake_mei), raising=False)

    frozen_docs = legal.load_legal_documents()
    assert frozen_docs == {
        "LICENSE": "FROZEN_MIT_LICENSE",
        "NOTICE": "FROZEN_APACHE_NOTICE",
        "THIRD_PARTY_LICENSES.txt": "FROZEN_TPL_CORPUS",
    }
    formatted = legal.format_legal_bundle_text(frozen_docs)
    for marker in ("FROZEN_MIT_LICENSE", "FROZEN_APACHE_NOTICE", "FROZEN_TPL_CORPUS"):
        assert marker in formatted

    # Companion release files next to frozen .exe are used when _MEIPASS lacks them
    empty_mei = tmp_path / "_MEI_EMPTY"
    empty_mei.mkdir()
    companion_dir = tmp_path / "dist_release"
    companion_dir.mkdir()
    fake_exe = companion_dir / "DS5SenseLink.exe"
    fake_exe.write_bytes(b"MZ")
    lic_p, notice_p, tpl_p = build_exe.write_release_legal_notices(companion_dir)
    assert lic_p.is_file() and notice_p.is_file() and tpl_p.is_file()
    assert list(companion_dir.glob("*.tmp")) == []

    monkeypatch.setattr(sys, "_MEIPASS", str(empty_mei), raising=False)
    monkeypatch.setattr(sys, "executable", str(fake_exe), raising=False)
    companion_docs = legal.load_legal_documents()
    assert "Copyright (c) 2026 DualSense Bridge Contributors" in companion_docs["LICENSE"]
    assert "propcache" in companion_docs["NOTICE"].lower()
    assert "IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE" in (
        companion_docs["THIRD_PARTY_LICENSES.txt"]
    )


@pytest.mark.unit
def test_legal002_libffi_complete_unmodified_mit_license_text(tmp_path: pathlib.Path) -> None:
    """LEGAL-002: libffi MIT license includes complete copyright, warranty & liability clauses."""
    mod = _exec_spec_module(tmp_path)
    dest_to_src = {d.replace("\\", "/"): pathlib.Path(s) for d, s, _k in mod.a.datas}
    tpl_text = dest_to_src["THIRD_PARTY_LICENSES.txt"].read_text(encoding="utf-8")

    start = tpl_text.find("libffi (libffi-8.dll)")
    assert start != -1, "libffi section missing from generated THIRD_PARTY_LICENSES.txt"
    libffi_section = tpl_text[start : start + 1400]
    for required in (
        "Copyright (c) 1996-2026 Anthony Green, Red Hat, Inc. and others.",
        "Permission is hereby granted, free of charge",
        'THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND',
        "IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY",
        "CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT",
        "OUT OF OR IN CONNECTION WITH THE",
        "SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.",
    ):
        assert required in libffi_section, f"libffi MIT block missing clause: {required!r}"
        assert required in legal.LIBFFI_MIT_LICENSE_TEXT

    # Ensure dualsense_bridge.spec no longer embeds the old truncated libffi string
    spec_src = SPEC_PATH.read_text(encoding="utf-8")
    assert 'AND NONINFRINGEMENT.",' not in spec_src


@pytest.mark.unit
def test_legal003_mandatory_binary_attributions_and_ucrt_exclusion(tmp_path: pathlib.Path) -> None:
    """LEGAL-003: mimalloc, HACL*, OpenSSL, _pydantic_core Rust crates, MS VCRT, & UCRT filter."""
    mod = _exec_spec_module(tmp_path)
    bin_names = [
        pathlib.PurePosixPath(d.replace("\\", "/")).name.lower() for d, _s, _k in mod.a.binaries
    ]
    assert "ucrtbase.dll" not in bin_names
    assert not any(n.startswith("api-ms-win-") for n in bin_names)
    for kept in ("python313.dll", "vcruntime140.dll", "vcruntime140_1.dll", "libcrypto-3-x64.dll"):
        assert kept in bin_names

    dest_to_src = {d.replace("\\", "/"): pathlib.Path(s) for d, s, _k in mod.a.datas}
    assert any(
        k.startswith("licenses/third_party/pydantic-core/") and k.endswith(".cyclonedx.json")
        for k in dest_to_src
    )
    notice_text = dest_to_src["NOTICE"].read_text(encoding="utf-8")
    tpl_text = dest_to_src["THIRD_PARTY_LICENSES.txt"].read_text(encoding="utf-8")

    for corpus_name, text in (("NOTICE", notice_text), ("THIRD_PARTY_LICENSES.txt", tpl_text)):
        for marker in (
            "mimalloc",
            "Daan Leijen",
            "HACL*",
            "Copyright 1998-2026 The OpenSSL Authors",
            "icu_normalizer",
            "Unicode-3.0",
            "foldhash",
            "pyo3",
            "serde_json",
            "VCRUNTIME140.dll",
            "VCRUNTIME140_1.dll",
            "Microsoft Corporation",
            "Microsoft Distributable Code",
        ):
            assert marker in text, f"{corpus_name} missing mandatory LEGAL-003 marker {marker!r}"

    # OpenSSL section in THIRD_PARTY_LICENSES.txt includes full Apache-2.0 text + Unicode-3.0 text
    assert "UNICODE LICENSE V3" in tpl_text
    assert "NOT covered by the MIT License" in tpl_text
    ossl_idx = tpl_text.find("OpenSSL (libcrypto-3-x64.dll / libssl-3-x64.dll)")
    assert ossl_idx != -1
    assert "Version 2.0, January 2004" in tpl_text[ossl_idx : ossl_idx + 1200]


@pytest.mark.unit
def test_legal004_docs_qualify_local_claim_outbound_hosts_and_overlay_show_exe() -> None:
    """LEGAL-004: README.md, README.en.md & SECURITY.md disclose opt-in HTTPS & /overlay."""
    readme_ru = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    readme_en = (REPO_ROOT / "README.en.md").read_text(encoding="utf-8")
    security_md = (REPO_ROOT / "SECURITY.md").read_text(encoding="utf-8")

    # Negative criteria: unqualified local-only / zero-egress claims must be gone
    old_ru = "Всё работает строго локально на `127.0.0.1` и никуда не отправляет твои данные."
    assert old_ru not in readme_ru
    assert "Everything stays strictly local on `127.0.0.1`." not in readme_en
    assert "designed to be **local-only" not in security_md

    for doc_name, text in (
        ("README.md", readme_ru),
        ("README.en.md", readme_en),
        ("SECURITY.md", security_md),
    ):
        for token in (
            "raw.githubusercontent.com",
            "api.nexusmods.com",
            "ds5-0.8.awalol.eu.org",
            "show_exe=1",
            "/overlay",
        ):
            assert token in text, f"{doc_name} missing required LEGAL-004 disclosure {token!r}"
        assert "telemetry" in text.lower() or "телеметр" in text.lower()


@pytest.mark.unit
def test_bug020_build_exe_request_http_shutdown_non_dict_data_falls_through(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BUG-020: non-dict JSON 'data' in /api/state never aborts _terminate_process kill fallback."""
    payloads: list[bytes] = [b'{"ok": true, "data": null}', b'{"ok": true, "data": []}', b'"bad"']
    idx_box = {"idx": 0}

    class _BadStateHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = payloads[min(idx_box["idx"], len(payloads) - 1)]
            idx_box["idx"] += 1
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            del format, args

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _BadStateHandler)
    port = int(server.server_address[1])
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base_url = f"http://127.0.0.1:{port}"
        for _ in payloads:
            build_exe._request_http_shutdown(base_url)

        idx_box["idx"] = 0
        killed_pids: list[int] = []

        class _StubProc:
            pid = 424242
            stdout = None
            stderr = None

            def poll(self) -> int | None:
                return None

            def wait(self, timeout: float | None = None) -> int:
                del timeout
                raise subprocess.TimeoutExpired("stub", 1.0)

            def send_signal(self, sig: int) -> None:
                del sig

            def terminate(self) -> None:
                killed_pids.append(self.pid)

            def kill(self) -> None:
                killed_pids.append(self.pid)

        monkeypatch.setattr(
            build_exe, "_kill_process_tree_win32", lambda p: killed_pids.append(int(p.pid))
        )
        proc_any: Any = _StubProc()
        build_exe._terminate_process(proc_any, base_url=base_url)
        assert killed_pids == [424242]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


@pytest.mark.unit
def test_sec002_all_bundled_github_mods_pinned_and_downloader_blocks_floating_deps(
    tmp_path: pathlib.Path,
) -> None:
    """SEC-002: 100% bundled github_release pinned; downloader blocks floating unpinned loaders."""
    check_catalog_updates.validate_all_bundled_catalogs()

    mods_raw: list[dict[str, Any]] = json.loads(
        (REPO_ROOT / "src" / "dualsense_bridge" / "data" / "mods_catalog.json").read_text(
            encoding="utf-8"
        )
    )
    gh_mods = [row for row in mods_raw if row.get("tier") == "github_release"]
    assert len(gh_mods) >= 22
    for row in gh_mods:
        assert "/releases/latest" not in str(row["release_api_url"]), (
            f"Floating /releases/latest found in {row['id']}"
        )
        assert check_catalog_updates._parse_pinned_tag_url(row) is not None, (
            f"Updater failed to parse pinned tag URL for {row['id']}"
        )
        pinned = row.get("pinned_sha256")
        assert isinstance(pinned, str) and re.fullmatch(r"[0-9a-f]{64}", pinned), (
            f"Missing or non-64-hex pinned_sha256 for {row['id']}"
        )

    # Catalog validator rejects floating /releases/latest and missing pinned_sha256
    cat_dir = tmp_path / "cats"
    cat_dir.mkdir()
    (cat_dir / "games_catalog.json").write_text(
        (REPO_ROOT / "src" / "dualsense_bridge" / "data" / "games_catalog.json").read_text("utf-8"),
        encoding="utf-8",
    )
    (cat_dir / "buyers_guide.json").write_text(
        (REPO_ROOT / "src" / "dualsense_bridge" / "data" / "buyers_guide.json").read_text("utf-8"),
        encoding="utf-8",
    )
    floating_row = dict(gh_mods[0])
    floating_row["release_api_url"] = (
        f"https://api.github.com/repos/{floating_row['repo']}/releases/latest"
    )
    (cat_dir / "mods_catalog.json").write_text(json.dumps([floating_row]), encoding="utf-8")
    with pytest.raises(ValueError, match="immutable /releases/tags/<tag>"):
        check_catalog_updates.validate_all_bundled_catalogs(cat_dir, require_pinned_sha256=True)

    unpinned_row = dict(gh_mods[0])
    unpinned_row["pinned_sha256"] = None
    (cat_dir / "mods_catalog.json").write_text(json.dumps([unpinned_row]), encoding="utf-8")
    with pytest.raises(ValueError, match="missing pinned_sha256"):
        check_catalog_updates.validate_all_bundled_catalogs(cat_dir, require_pinned_sha256=True)

    # Negative criteria: ModDownloader MUST refuse unpinned floating /releases/latest DLL deps
    # even when GitHub returns a live floating assets[].digest!
    zip_bytes = _make_zip_bytes({"dinput8.dll": b"MZ_FAKE_LOADER"})
    zip_sha = hashlib.sha256(zip_bytes).hexdigest()
    api_url = "https://api.github.com/repos/ThirteenAG/Ultimate-ASI-Loader/releases/latest"
    dl_url = "https://objects.githubusercontent.com/bucket/Ultimate-ASI-Loader_x64.zip"
    floating_loader = ModCatalogEntry.model_validate(
        {
            "id": "floating_asi_dep",
            "name": "Floating ASI Loader",
            "tier": "github_release",
            "category": "Mod Loader",
            "games": ["rdr2"],
            "repo": "ThirteenAG/Ultimate-ASI-Loader",
            "version": "latest",
            "license": "MIT",
            "stars": 100,
            "trust": "verified",
            "bridge_mode": "mod_loader",
            "role": "loader_dependency",
            "asset_type": "zip",
            "release_api_url": api_url,
            "page_url": "https://github.com/ThirteenAG/Ultimate-ASI-Loader/releases",
            "pinned_sha256": None,
            "requires_manual_exec": False,
        }
    )
    rel_payload = json.dumps(
        {
            "tag_name": "v10.1.4",
            "assets": [
                {
                    "name": "Ultimate-ASI-Loader_x64.zip",
                    "browser_download_url": dl_url,
                    "digest": f"sha256:{zip_sha}",
                }
            ],
        }
    ).encode("utf-8")
    fetcher = _ScriptedFetcher(
        {
            api_url: HttpResponseData(200, {}, rel_payload),
            dl_url: HttpResponseData(200, {}, zip_bytes),
        }
    )
    dl = ModDownloader(
        ModCatalog([floating_loader]), staging_root=tmp_path / "stage", fetcher=fetcher
    )
    with pytest.raises(ValueError, match="unpinned floating /releases/latest"):
        asyncio.run(dl.download_mod("floating_asi_dep"))
    assert dl_url not in fetcher.requested, "Should fail closed before downloading binary"

    # With local pinned_sha256 set, verification succeeds
    pinned_loader = floating_loader.model_copy(update={"pinned_sha256": zip_sha})
    dl_ok = ModDownloader(
        ModCatalog([pinned_loader]), staging_root=tmp_path / "stage_ok", fetcher=fetcher
    )
    rec = asyncio.run(dl_ok.download_mod("floating_asi_dep"))
    assert rec.sha256_verified is True and rec.expected_sha256 == zip_sha

    # Ensure C3A-0003 invariant: trust_env=False remains untouched
    http_safe_src = (
        REPO_ROOT / "src" / "dualsense_bridge" / "mods" / "_http_safe.py"
    ).read_text(encoding="utf-8")
    updater_src = (REPO_ROOT / "scripts" / "check_catalog_updates.py").read_text(encoding="utf-8")
    assert "trust_env=False" in http_safe_src and "trust_env=False" in updater_src


@pytest.mark.unit
def test_sec004_workflows_pin_python_31318_require_hashes_and_pyproject_floors() -> None:
    """SEC-004: Workflows pin 3.13.18, hash-verify every pip install, and raise runtime floors."""
    pyproj = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproj["project"]["version"] == "0.8.4"
    deps = set(pyproj["project"]["dependencies"])
    assert "aiohttp>=3.14.5" in deps
    assert "pydantic>=2.14.4" in deps

    ci_yml = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    upd_yml = (REPO_ROOT / ".github" / "workflows" / "update-catalogs.yml").read_text(
        encoding="utf-8"
    )

    # Python 3.13.18 pinned in both CI jobs and updater (and updater runs on ubuntu-latest)
    assert ci_yml.count('python-version: "3.13.18"') == 2
    assert 'python-version: "3.13"' not in ci_yml
    assert "runs-on: ubuntu-latest" in upd_yml and "runs-on: windows-latest" not in upd_yml
    assert 'python-version: "3.13.18"' in upd_yml

    # Every pip install across both workflows must either use --require-hashes or --no-deps -e .
    for wf_name, wf_text in (("ci.yml", ci_yml), ("update-catalogs.yml", upd_yml)):
        assert "persist-credentials: false" in wf_text
        pip_lines = [
            ln.strip()
            for ln in wf_text.splitlines()
            if "pip install" in ln and not ln.lstrip().startswith("#")
        ]
        assert pip_lines, f"Expected pip install lines in {wf_name}"
        for line in pip_lines:
            is_hashed = "--require-hashes" in line
            is_local_editable = "--no-deps -e ." in line and "--no-build-isolation" in line
            assert is_hashed or is_local_editable, (
                f"Unhashed PyPI install found in {wf_name}: {line!r}"
            )
        uses_refs = re.findall(r"^\s*uses:\s*([^\s#]+)", wf_text, re.MULTILINE)
        assert uses_refs and all(
            re.match(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$", ref) for ref in uses_refs
        ), f"Unpinned GitHub Action reference in {wf_name}: {uses_refs}"

    # Verify all 4 lockfiles exist and every pinned entry carries >= 1 valid sha256 hash
    sha_re = re.compile(r"--hash=sha256:[0-9a-f]{64}\b")
    for lock_name in (
        "requirements.lock",
        "requirements-dev.lock",
        "requirements-catalog-ci.lock",
        "requirements-sast.lock",
    ):
        lock_path = REPO_ROOT / lock_name
        assert lock_path.is_file(), f"Missing lockfile {lock_name}"
        text = lock_path.read_text(encoding="utf-8")
        # Reassemble backslash-continued logical entries
        entries: list[str] = []
        buf = ""
        for raw in text.splitlines():
            s = raw.strip()
            if not s or s.startswith("#"):
                continue
            if s.endswith("\\"):
                buf += s[:-1] + " "
            else:
                entries.append((buf + s).strip())
                buf = ""
        assert not buf
        assert len(entries) >= 8, f"Unexpectedly few entries in {lock_name}"
        for entry_line in entries:
            assert "==" in entry_line, f"Unpinned entry in {lock_name}: {entry_line}"
            assert sha_re.search(entry_line), f"Missing sha256 hash in {lock_name}: {entry_line}"
