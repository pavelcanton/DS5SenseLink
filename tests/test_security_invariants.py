"""Offline pytest mirror of .semgrep/dualsense_invariants.yml & deslop invariants (CJ-54)."""

from __future__ import annotations

import ast
import pathlib
import re

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src" / "dualsense_bridge"
STATIC_ROOT = SRC_ROOT / "web" / "static"
SEMGREP_RULES_PATH = REPO_ROOT / ".semgrep" / "dualsense_invariants.yml"
CI_WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "ci.yml"
LOCKFILE_PATH = REPO_ROOT / "requirements.lock"

EXPECTED_RULE_IDS: tuple[str, ...] = (
    "dsb-no-innerhtml-xss",
    "dsb-no-inline-style-csp",
    "dsb-no-dangerous-exec",
    "dsb-no-raw-zip-extractall",
    "dsb-no-insecure-tls-or-redirects",
    "dsb-no-anticheat-forbidden-win32",
    "dsb-no-dev-home-path-leak",
)
_DEV_HOME_RE = re.compile(r"(?i)(?:C:[\\/]Users[\\/]" + "Will|/Users/" + "Will)")
_JS_XSS_RE = re.compile(
    r"\.(?:innerHTML|outerHTML|insertAdjacentHTML)\b|\bdocument\.write(?:ln)?\s*\("
)
_JS_STYLE_RE = re.compile(
    r"\.style(?:\.[A-Za-z_$]|\s*\[)|\bsetAttribute\s*\(\s*['\"]style['\"]|\bcssText\b"
)
_FORBIDDEN_WIN32_SYMS: frozenset[str] = frozenset(
    {"SendInput", "BluetoothRemoveDevice", "OpenProcess"}
)
_SUBPROCESS_CALLS: frozenset[str] = frozenset(
    {"run", "Popen", "call", "check_call", "check_output"}
)
_NESTING_NODES = (
    ast.If,
    ast.For,
    ast.AsyncFor,
    ast.While,
    ast.Try,
    ast.With,
    ast.AsyncWith,
)


def _iter_python_files(*roots: pathlib.Path) -> list[pathlib.Path]:
    files: list[pathlib.Path] = []
    for root in roots:
        if root.is_dir():
            files.extend(sorted(root.rglob("*.py")))
    return files


def _call_name(func: ast.expr) -> tuple[str | None, str | None]:
    if isinstance(func, ast.Name):
        return None, func.id
    if isinstance(func, ast.Attribute):
        owner = func.value.id if isinstance(func.value, ast.Name) else None
        return owner, func.attr
    return None, None


def _kw_is_const_bool(call: ast.Call, name: str, expected: bool) -> bool:
    for kw in call.keywords:
        if kw.arg == name and isinstance(kw.value, ast.Constant) and kw.value.value is expected:
            return True
    return False


def _strip_js_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    return re.sub(r"(?m)(^|[^:\\])//[^\n]*$", r"\1", text)


def _max_nesting_depth(node: ast.AST, depth: int = 0) -> int:
    cur = depth + (1 if isinstance(node, _NESTING_NODES) else 0)
    return max([cur] + [_max_nesting_depth(child, cur) for child in ast.iter_child_nodes(node)])


def _module_name_for(py_file: pathlib.Path) -> str:
    rel = py_file.relative_to(REPO_ROOT / "src").with_suffix("")
    parts = list(rel.parts)
    if parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


def _is_type_checking_if(node: ast.AST) -> bool:
    return isinstance(node, ast.If) and (
        (isinstance(node.test, ast.Name) and node.test.id == "TYPE_CHECKING")
        or (isinstance(node.test, ast.Attribute) and node.test.attr == "TYPE_CHECKING")
    )


def _collect_imports(tree: ast.Module, prefix: str, *, include_deferred: bool) -> set[str]:
    deps: set[str] = set()

    def _walk(stmts: list[ast.stmt]) -> None:
        for stmt in stmts:
            if _is_type_checking_if(stmt):
                continue
            if not include_deferred and isinstance(
                stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
            ):
                continue
            if isinstance(stmt, ast.Import):
                for alias in stmt.names:
                    if alias.name == prefix or alias.name.startswith(prefix + "."):
                        deps.add(alias.name)
            elif (
                isinstance(stmt, ast.ImportFrom)
                and stmt.module
                and (stmt.module == prefix or stmt.module.startswith(prefix + "."))
            ):
                deps.add(stmt.module)
            for child in ast.iter_child_nodes(stmt):
                if isinstance(child, ast.stmt):
                    _walk([child])

    _walk(tree.body)
    return deps


def _find_import_sccs(
    package_root: pathlib.Path, *, include_deferred: bool = False
) -> list[list[str]]:
    graph: dict[str, set[str]] = {}
    prefix = _module_name_for(package_root / "__init__.py")
    for py_file in sorted(package_root.rglob("*.py")):
        mod = _module_name_for(py_file)
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        deps = _collect_imports(tree, prefix, include_deferred=include_deferred)
        deps.discard(mod)
        graph[mod] = deps

    idx_counter = [0]
    stack: list[str] = []
    on_stack: set[str] = set()
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    sccs: list[list[str]] = []

    def strongconnect(v: str) -> None:
        indices[v] = lowlink[v] = idx_counter[0]
        idx_counter[0] += 1
        stack.append(v)
        on_stack.add(v)
        for w in graph.get(v, ()):
            if w not in indices:
                strongconnect(w)
                lowlink[v] = min(lowlink[v], lowlink[w])
            elif w in on_stack:
                lowlink[v] = min(lowlink[v], indices[w])
        if lowlink[v] == indices[v]:
            comp: list[str] = []
            while True:
                w = stack.pop()
                on_stack.remove(w)
                comp.append(w)
                if w == v:
                    break
            if len(comp) > 1:
                sccs.append(sorted(comp))

    for mod_name in sorted(graph):
        if mod_name not in indices:
            strongconnect(mod_name)
    return sccs


@pytest.mark.unit
def test_semgrep_rule_pack_lockfile_and_ci_wiring() -> None:
    assert SEMGREP_RULES_PATH.is_file(), "Missing .semgrep/dualsense_invariants.yml"
    yml_text = SEMGREP_RULES_PATH.read_text(encoding="utf-8")
    rule_ids = re.findall(r"(?m)^\s*-\s+id:\s*([a-z0-9-]+)\s*$", yml_text)
    assert tuple(rule_ids) == EXPECTED_RULE_IDS
    assert yml_text.count("severity: ERROR") == len(EXPECTED_RULE_IDS)

    ci_text = CI_WORKFLOW_PATH.read_text(encoding="utf-8")
    assert "--config .semgrep/dualsense_invariants.yml" in ci_text
    assert "pip-audit --strict --require-hashes --disable-pip -r requirements.lock" in ci_text

    assert LOCKFILE_PATH.is_file(), "Missing hash-pinned requirements.lock"
    lock_text = LOCKFILE_PATH.read_text(encoding="utf-8")
    pinned = [
        line.split("==", 1)[0]
        for line in lock_text.splitlines()
        if "==" in line and not line.lstrip().startswith("#")
    ]
    assert "aiohttp" in pinned and "pydantic" in pinned
    assert lock_text.count("--hash=sha256:") >= len(pinned)
    assert not _DEV_HOME_RE.search(lock_text)


@pytest.mark.unit
def test_semgrep_js_csp_and_xss_invariants() -> None:
    js_files = sorted(STATIC_ROOT.glob("*.js"))
    assert js_files, "Expected flat JS assets under web/static"
    for js_file in js_files:
        cleaned = _strip_js_comments(js_file.read_text(encoding="utf-8"))
        assert not _JS_XSS_RE.search(cleaned), f"dsb-no-innerhtml-xss hit in {js_file.name}"
        assert not _JS_STYLE_RE.search(cleaned), f"dsb-no-inline-style-csp hit in {js_file.name}"


@pytest.mark.unit
def test_semgrep_python_exec_zip_tls_and_win32_invariants() -> None:
    py_files = _iter_python_files(SRC_ROOT, REPO_ROOT / "scripts")
    for py_file in py_files:
        rel = py_file.relative_to(REPO_ROOT).as_posix()
        in_src = py_file.is_relative_to(SRC_ROOT)
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                owner, attr = _call_name(node.func)
                if owner == "subprocess" and attr in _SUBPROCESS_CALLS:
                    assert not _kw_is_const_bool(node, "shell", True), f"shell=True in {rel}"
                if owner is None and attr in ("eval", "exec"):
                    raise AssertionError(f"dsb-no-dangerous-exec {attr}() in {rel}")
                if owner == "pickle" and attr in ("load", "loads"):
                    raise AssertionError(f"dsb-no-dangerous-exec pickle.{attr} in {rel}")
                if owner == "yaml" and attr == "load":
                    has_safe = any(
                        kw.arg == "Loader"
                        and isinstance(kw.value, ast.Attribute)
                        and kw.value.attr in ("SafeLoader", "CSafeLoader")
                        for kw in node.keywords
                    )
                    assert has_safe, f"Unsafe yaml.load in {rel}"
                if attr in ("extractall", "extract"):
                    raise AssertionError(f"dsb-no-raw-zip-extractall .{attr}() in {rel}")
                for kw_name, bad_val in (
                    ("verify", False),
                    ("allow_redirects", True),
                    ("follow_redirects", True),
                ):
                    assert not _kw_is_const_bool(node, kw_name, bad_val), (
                        f"dsb-no-insecure-tls-or-redirects {kw_name}={bad_val} in {rel}"
                    )
            if in_src and isinstance(node, ast.Name) and node.id in _FORBIDDEN_WIN32_SYMS:
                raise AssertionError(f"dsb-no-anticheat-forbidden-win32 {node.id} in {rel}")
            if in_src and isinstance(node, ast.Attribute) and node.attr in _FORBIDDEN_WIN32_SYMS:
                raise AssertionError(f"dsb-no-anticheat-forbidden-win32 .{node.attr} in {rel}")


@pytest.mark.unit
def test_semgrep_zero_dev_home_path_leak() -> None:
    targets: list[pathlib.Path] = [
        REPO_ROOT / "pyproject.toml",
        LOCKFILE_PATH,
        *sorted((REPO_ROOT / ".github").rglob("*.yml")),
        *sorted((REPO_ROOT / ".github").rglob("*.md")),
        *sorted(SRC_ROOT.rglob("*.py")),
        *sorted(STATIC_ROOT.glob("*")),
        *sorted((SRC_ROOT / "data").glob("*.json")),
        *sorted((REPO_ROOT / "scripts").rglob("*.py")),
        *sorted((REPO_ROOT / "tests").rglob("*.py")),
    ]
    for target in targets:
        if target.is_file():
            text = target.read_text(encoding="utf-8", errors="ignore")
            assert not _DEV_HOME_RE.search(text), (
                f"dsb-no-dev-home-path-leak in {target.relative_to(REPO_ROOT)}"
            )


@pytest.mark.unit
def test_deslop_zero_cycles_loc_functions_and_assert_invariants() -> None:
    assert _find_import_sccs(SRC_ROOT, include_deferred=False) == []
    assert _find_import_sccs(SRC_ROOT / "web", include_deferred=True) == []
    web_dir = SRC_ROOT / "web"
    for py_file in sorted(SRC_ROOT.rglob("*.py")):
        src = py_file.read_text(encoding="utf-8")
        lines = src.splitlines()
        rel = py_file.relative_to(REPO_ROOT).as_posix()
        assert len(lines) <= 1000, f"Monolith >1000L: {rel} ({len(lines)}L)"
        tree = ast.parse(src)
        for node in ast.walk(tree):
            assert not isinstance(node, ast.Assert), f"assert found in {rel}"
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                fn_len = (node.end_lineno or node.lineno) - node.lineno + 1
                assert fn_len < 50, f"Function >=50L: {rel}:{node.name} ({fn_len}L)"
                if py_file.is_relative_to(web_dir):
                    assert _max_nesting_depth(node) <= 4, f"Nesting >4: {rel}:{node.name}"
        if py_file.is_relative_to(web_dir):
            assert len(lines) < 800, f"web module >=800L: {rel} ({len(lines)}L)"
            assert "type: ignore" not in src, f"type: ignore in {rel}"
