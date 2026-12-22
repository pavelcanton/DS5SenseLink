"""Atomic download-first mod updates, crash recovery, bundle install & game rollback (Layer 3)."""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import hmac
import logging
import math
import pathlib
import threading
import uuid
import zipfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol, TypeVar

from dualsense_bridge.core._runtime._fs_guard import CrossLoopAsyncGate
from dualsense_bridge.mods._fs_safe import (
    _is_symlink_or_junction,
    _make_writable,
    atomic_write_json,
    scrub_windows_paths,
)
from dualsense_bridge.mods._installer_archive import (
    MAX_ZIP_FILES,
    InstalledModRecord,
    _atomic_restore_backup_file,
    _backup_existing_target,
    _clean_short_tag,
    _cleanup_backup_dir_quiet,
    _copy_regular_tree_safe,
    _facade_hook,
    _list_installed_manifests_impl,
    _open_verified_zip_handle,
    _prevalidate_rollback_entries,
    _read_manifest_dict,
    _rollback_changes,
    _snapshot_installed_mod_files,
    inspect_zip_members,
)
from dualsense_bridge.mods._installer_integrity import unlink_path_with_retry
from dualsense_bridge.mods._installer_overlap import (
    collect_preserved_backup_rels,
    commit_overlapping_uninstall_plan,
    manifest_order_key,
    plan_overlapping_uninstall_locked,
    safe_resolve_manifest_target_dir,
)
from dualsense_bridge.mods._installer_paths import (
    _assert_no_symlink_target,
    _prune_empty_parents,
    _resolve_within_root,
    _safe_child_dir,
    _safe_rmtree,
    _validate_zip_member_relpath,
    validate_safe_game_dir,
)
from dualsense_bridge.mods.catalog import ModCatalog, sanitize_mod_id
from dualsense_bridge.mods.downloader import ModDownloader, get_mod_stage_lock

_LOGGER = logging.getLogger("dualsense_bridge.mods.installer")
_R = TypeVar("_R")
_ACTIVE_DOWNLOAD_TX_CTX: contextvars.ContextVar[tuple[str, str] | None] = contextvars.ContextVar(
    "_ACTIVE_DOWNLOAD_TX_CTX", default=None
)


class _ModInstallerTxHost(Protocol):
    """Narrow structural host protocol breaking _installer_update_tx <-> installer cycle."""

    _staging_root: pathlib.Path
    _backup_root: pathlib.Path
    _max_uncompressed_bytes: int
    _lock: threading.Lock
    _bundle_lock: threading.Lock
    _active_update_tokens: dict[str, str]
    _aborted_update_tokens: set[str]
    _committed_update_tokens: set[str]

    @staticmethod
    def _assert_auto_updatable(safe_id: str, catalog: ModCatalog | None) -> None: ...
    def _validate_update_manifest(
        self, safe_id: str, target_game_dir: pathlib.Path | None
    ) -> tuple[pathlib.Path, pathlib.Path, list[str], list[str], str]: ...
    def _try_restore_locked(
        self, safe_id: str, target_root: pathlib.Path, tx_dir: pathlib.Path,
        snap_rels: Sequence[str], had_staging: bool,
    ) -> bool: ...
    def _pop_update_token_locked(self, safe_id: str, tx_token: str) -> None: ...
    def _clear_update_tx_state(self, safe_id: str, tx_token: str) -> None: ...
    def _prevalidate_staged_zip_for_reinstall(
        self, safe_id: str, game_dir: pathlib.Path,
        expected_zip_sha256: str | None, catalog: ModCatalog | None,
    ) -> str: ...
    def install_staged_zip(
        self, mod_id: str, target_game_dir: pathlib.Path, *, version: str | None = None,
        game_id: str = "", expected_zip_sha256: str | None = None,
        _update_tx_token: str | None = None,
    ) -> InstalledModRecord: ...
    def _uncommit_update_tx(self, tx_token: str, safe_id: str | None = None) -> None: ...
    async def _shielded_restore_update(
        self, safe_id: str, target_root: pathlib.Path, tx_dir: pathlib.Path,
        snap_rels: Sequence[str], had_staging: bool, *, tx_token: str | None = None,
        cleanup_tx_dir: bool = False, tx_ctx: Any = None,
    ) -> bool: ...
    def _get_update_lock(self, safe_id: str) -> CrossLoopAsyncGate: ...
    def _restore_update_snapshot_locked(
        self, safe_id: str, target_root: pathlib.Path, tx_dir: pathlib.Path,
        snap_rels: Sequence[str], had_staging: bool,
    ) -> None: ...
    def list_installed(self) -> list[dict[str, object]]: ...
    def uninstall_mod(self, mod_id: str, *, force: bool = False) -> dict[str, object]: ...
    def _install_staged_zip_if_absent(
        self, mod_id: str, target_game_dir: pathlib.Path, *, game_id: str = ""
    ) -> InstalledModRecord | None: ...
    def _resolve_staged_zip_and_sha(self, safe_id: str) -> tuple[pathlib.Path, str | None]: ...
    def _resolve_pinned_expected_sha(
        self, safe_id: str, expected_sha: str | None, expected_zip_sha256: str | None
    ) -> str | None: ...
    def _verify_zip_stream_bounds(
        self, zf: zipfile.ZipFile, members: Sequence[tuple[zipfile.ZipInfo, pathlib.Path]]
    ) -> None: ...
    def _snapshot_and_uninstall_for_update(
        self, safe_id: str, target_game_dir: pathlib.Path | None,
        catalog: ModCatalog | None, tx_ctx: Any = None,
    ) -> tuple[pathlib.Path, pathlib.Path, list[str], bool, str, str]: ...


@dataclass
class _UpdateTxContext:
    """Lock-protected shared state for cancellation-safe atomic mod update/reinstall."""

    tx_token: str
    tx_dir: pathlib.Path | None = None
    target_root: pathlib.Path | None = None
    had_staging: bool = False
    game_id: str = ""
    prepared: bool = False
    swapped: bool = False
    restored: bool = False
    preserve_tx: bool = False
    snap_rels: list[str] = field(default_factory=list)
    cleanup_delegated: bool = False


def is_active_download_tx_context(safe_id: str, active_token: str) -> bool:
    """Return True iff the current async context is downloading for this active update token."""
    return _ACTIVE_DOWNLOAD_TX_CTX.get() == (safe_id.casefold(), active_token)


async def _drain_future(fut: asyncio.Future[Any]) -> None:
    """Wait until background future finishes even across repeated CancelledError deliveries."""
    if fut.done():
        return
    try:
        await asyncio.shield(fut)
    except asyncio.CancelledError:
        await _drain_future(fut)
        raise
    except Exception:
        if not fut.done():
            with contextlib.suppress(Exception):
                await fut


async def _await_worker_or_drain(fn: Callable[..., _R], *args: Any) -> _R:
    """Run worker fn in a thread; on cancellation drain completion before propagating."""
    fut = asyncio.ensure_future(asyncio.to_thread(fn, *args))
    try:
        return await asyncio.shield(fut)
    except BaseException:
        await _drain_future(fut)
        if fut.done() and not fut.cancelled():
            with contextlib.suppress(Exception):
                fut.exception()
        raise


def _remove_live_commit_marker(backup_dir: pathlib.Path) -> None:
    """Remove live install_manifest.json atomically before mutating target_root."""
    is_sym = _facade_hook("_is_symlink_or_junction", _is_symlink_or_junction)
    live_mf = backup_dir / "install_manifest.json"
    if is_sym(live_mf) or not live_mf.exists():
        return
    _make_writable(live_mf)
    unlink_path_with_retry(live_mf)


def _restore_staging_only_locked(
    installer: _ModInstallerTxHost, safe_id: str, tx_dir: pathlib.Path, had_staging: bool
) -> None:
    rmtree_fn = _facade_hook("_safe_rmtree", _safe_rmtree)
    stage_dir = _safe_child_dir(installer._staging_root, safe_id, "staging")
    if stage_dir.exists():
        rmtree_fn(stage_dir)
    if had_staging and (tx_dir / "old_staging").is_dir():
        _copy_regular_tree_safe(tx_dir / "old_staging", stage_dir)


def _prepare_download_phase_locked(
    installer: _ModInstallerTxHost,
    safe_id: str,
    target_game_dir: pathlib.Path | None,
    catalog: ModCatalog | None,
    tx_ctx: _UpdateTxContext | None = None,
) -> tuple[pathlib.Path, pathlib.Path, bool, str, str]:
    """Validate installed manifest, snapshot staging & reserve tx token WITHOUT uninstalling."""
    installer._assert_auto_updatable(safe_id, catalog)
    tx_token = tx_ctx.tx_token if tx_ctx is not None else uuid.uuid4().hex
    with installer._lock, get_mod_stage_lock(safe_id):
        if safe_id.casefold() in installer._active_update_tokens:
            raise RuntimeError(f"Mod {safe_id!r} update is already in progress")
        backup_dir, target_root, created_raw, backed_up_raw, game_id = (
            installer._validate_update_manifest(safe_id, target_game_dir)
        )
        _prevalidate_rollback_entries(
            target_root, backup_dir / "files", created_raw, backed_up_raw, require_backups=True
        )
        tx_dir = installer._backup_root / f".update_tx_{safe_id}_{tx_token}"
        tx_dir.mkdir(parents=True, exist_ok=False)
        try:
            stage_dir = _safe_child_dir(installer._staging_root, safe_id, "staging")
            had_staging = stage_dir.is_dir()
            if had_staging:
                _copy_regular_tree_safe(stage_dir, tx_dir / "old_staging")
        except BaseException:
            _cleanup_backup_dir_quiet(tx_dir)
            raise
        installer._active_update_tokens[safe_id.casefold()] = tx_token
        if tx_ctx is not None:
            tx_ctx.target_root, tx_ctx.tx_dir = target_root, tx_dir
            tx_ctx.had_staging, tx_ctx.game_id, tx_ctx.prepared = had_staging, game_id, True
        return target_root, tx_dir, had_staging, game_id, tx_token


def _log_tx_error(msg: str, *args: object) -> None:
    _LOGGER.error(msg, *args)


def _abort_download_phase_locked(
    installer: _ModInstallerTxHost, safe_id: str, tx_dir: pathlib.Path,
    had_staging: bool, tx_token: str, *, cleanup_tx_dir: bool = False,
) -> bool:
    """Restore pre-update staging when download/prevalidation fails before uninstall."""
    restored_ok = False
    try:
        with installer._lock, get_mod_stage_lock(safe_id):
            key = safe_id.casefold()
            owns_token = installer._active_update_tokens.get(key) == tx_token
            installer._pop_update_token_locked(safe_id, tx_token)
            done = installer._committed_update_tokens | installer._aborted_update_tokens
            if owns_token and tx_token not in done:
                _restore_staging_only_locked(installer, safe_id, tx_dir, had_staging)
        restored_ok = True
        return True
    except (OSError, ValueError) as exc:
        _log_tx_error(
            "Staging restore failed for %s: %s", safe_id, scrub_windows_paths(str(exc))
        )
        return False
    finally:
        if cleanup_tx_dir and restored_ok:
            _cleanup_backup_dir_quiet(tx_dir)
        installer._clear_update_tx_state(safe_id, tx_token)


def _assert_tx_subdirs_safe(tx_dir: pathlib.Path) -> pathlib.Path:
    is_sym = _facade_hook("_is_symlink_or_junction", _is_symlink_or_junction)
    if is_sym(tx_dir) or not tx_dir.is_dir():
        raise ValueError("Refusing symlink/junction or missing update transaction dir")
    tx_resolved = tx_dir.resolve()
    for sub_name in ("old_backup", "old_installed", "old_staging", "old_peers"):
        sub = tx_dir / sub_name
        if is_sym(sub):
            raise ValueError(f"Refusing symlink/junction in update transaction: {sub_name}")
        if sub.exists() and sub.resolve().parent != tx_resolved:
            raise ValueError(f"Update transaction {sub_name} resolves outside transaction dir")
    return tx_resolved


def _safe_manifest_ts(raw_ts: object) -> float:
    if isinstance(raw_ts, bool) or not isinstance(raw_ts, (int, float)):
        return 0.0
    try:
        val = float(raw_ts)
    except OverflowError:
        return 0.0
    return val if math.isfinite(val) else 0.0


def _record_swap_ctx(
    tx_ctx: _UpdateTxContext | None, target_root: pathlib.Path, tx_dir: pathlib.Path,
    had_staging: bool, game_id: str, snap_rels: Sequence[str],
) -> None:
    if tx_ctx is None:
        return
    tx_ctx.target_root, tx_ctx.tx_dir = target_root, tx_dir
    tx_ctx.had_staging, tx_ctx.game_id = had_staging, game_id
    tx_ctx.snap_rels = list(snap_rels)
    tx_ctx.prepared, tx_ctx.swapped = True, True


def _snapshot_and_swap_v1_locked(
    installer: _ModInstallerTxHost, safe_id: str, backup_dir: pathlib.Path,
    target_root: pathlib.Path, created_raw: list[str], backed_up_raw: list[str],
    tx_dir: pathlib.Path, had_staging: bool, game_id: str, tx_ctx: _UpdateTxContext | None,
    *, snapshot_staging: bool,
) -> tuple[list[str], bool, bool]:
    """Snapshot v1 & touched peers, perform non-LIFO handoff, and uninstall v1 safely."""
    is_sym = _facade_hook("_is_symlink_or_junction", _is_symlink_or_junction)
    rollback_fn = _facade_hook("_rollback_changes", _rollback_changes)
    rmtree_fn = _facade_hook("_safe_rmtree", _safe_rmtree)
    write_json = _facade_hook("atomic_write_json", atomic_write_json)
    mf_data = _read_manifest_dict(backup_dir / "install_manifest.json", f"manifest for {safe_id!r}")
    plan = plan_overlapping_uninstall_locked(
        installer._backup_root, safe_id, backup_dir, target_root, created_raw, backed_up_raw,
        manifest_order_key(mf_data, safe_id),
        installed_manifests=_list_installed_manifests_impl(installer._backup_root),
        prevalidate_fn=_prevalidate_rollback_entries, is_sym=is_sym,
    )
    _copy_regular_tree_safe(backup_dir, tx_dir / "old_backup")
    for peer_id, peer_dir in plan.touched_peers:
        _copy_regular_tree_safe(peer_dir, tx_dir / "old_peers" / peer_id)
    snap_rels = _snapshot_installed_mod_files(
        target_root, [*plan.direct_created, *plan.direct_backed_up], tx_dir / "old_installed"
    )
    eff_staging = had_staging
    if snapshot_staging:
        stage_dir = _safe_child_dir(installer._staging_root, safe_id, "staging")
        eff_staging = stage_dir.is_dir()
        if eff_staging:
            _copy_regular_tree_safe(stage_dir, tx_dir / "old_staging")
    v1_marker = tx_dir / "v1_uninstalling.flag"
    if not v1_marker.exists():
        v1_marker.write_text(safe_id, encoding="utf-8")
    _record_swap_ctx(tx_ctx, target_root, tx_dir, eff_staging, game_id, snap_rels)
    _remove_live_commit_marker(backup_dir)
    rollback_fn(
        target_root, backup_dir / "files", plan.direct_created, plan.direct_backed_up,
        require_backups=True,
    )
    commit_overlapping_uninstall_plan(
        plan, backup_copy_fn=_backup_existing_target, write_json=write_json, is_sym=is_sym
    )
    rmtree_fn(backup_dir)
    with contextlib.suppress(FileNotFoundError):
        _make_writable(v1_marker)
        v1_marker.unlink()
    return snap_rels, eff_staging, True


def _swap_uninstall_prepared_tx_locked(
    installer: _ModInstallerTxHost, safe_id: str, target_game_dir: pathlib.Path | None,
    tx_dir: pathlib.Path, had_staging: bool, tx_token: str, tx_ctx: _UpdateTxContext,
) -> tuple[pathlib.Path, list[str], str]:
    """Snapshot installed v1 files & uninstall v1 right before committing verified v2."""
    with installer._lock, get_mod_stage_lock(safe_id):
        if tx_token in installer._aborted_update_tokens:
            raise FileNotFoundError(f"Mod {safe_id!r} was uninstalled during update")
        if installer._active_update_tokens.get(safe_id.casefold()) != tx_token:
            raise RuntimeError(f"Update transaction for mod {safe_id!r} is no longer active")
        backup_dir, target_root, created_raw, backed_up_raw, game_id = (
            installer._validate_update_manifest(safe_id, target_game_dir)
        )
        _prevalidate_rollback_entries(
            target_root, backup_dir / "files", created_raw, backed_up_raw, require_backups=True
        )
        try:
            snap_rels, _eff_st, _ = _snapshot_and_swap_v1_locked(
                installer, safe_id, backup_dir, target_root, created_raw, backed_up_raw,
                tx_dir, had_staging, game_id, tx_ctx, snapshot_staging=False,
            )
        except BaseException:
            if tx_ctx.swapped:
                restored = installer._try_restore_locked(
                    safe_id, target_root, tx_dir, list(tx_ctx.snap_rels), had_staging
                )
                tx_ctx.restored, tx_ctx.preserve_tx = restored, not restored
            raise
        return target_root, snap_rels, game_id


async def _shielded_abort_download(
    installer: _ModInstallerTxHost, safe_id: str, tx_dir: pathlib.Path,
    had_staging: bool, tx_token: str, *, cleanup_tx_dir: bool = False,
) -> bool:
    fut = asyncio.ensure_future(
        asyncio.to_thread(
            _abort_download_phase_locked,
            installer, safe_id, tx_dir, had_staging, tx_token, cleanup_tx_dir=cleanup_tx_dir,
        )
    )
    try:
        return await asyncio.shield(fut)
    except asyncio.CancelledError:
        await _drain_future(fut)
        raise
    except Exception:
        await _drain_future(fut)
        return False


async def _download_and_verify_update(
    installer: _ModInstallerTxHost, safe_id: str, downloader: ModDownloader,
    target_root: pathlib.Path, tx_token: str, *, nexus_api_key: str | None,
    catalog: ModCatalog | None,
) -> tuple[str, str]:
    ctx_tok = _ACTIVE_DOWNLOAD_TX_CTX.set((safe_id.casefold(), tx_token))
    try:
        staged = await downloader.download_mod(safe_id, nexus_api_key=nexus_api_key)
    finally:
        _ACTIVE_DOWNLOAD_TX_CTX.reset(ctx_tok)
    if staged.requires_manual_exec or not staged.filename.lower().endswith(".zip"):
        raise ValueError(
            f"Updated artifact for mod {safe_id!r} requires manual installation; "
            "automatic extraction is disabled."
        )
    validated_sha = await asyncio.to_thread(
        installer._prevalidate_staged_zip_for_reinstall,
        safe_id, target_root, staged.sha256, catalog,
    )
    return validated_sha, (staged.version or staged.release_tag or "")


async def _commit_swapped_update(
    installer: _ModInstallerTxHost, safe_id: str, target_root: pathlib.Path,
    ver: str, game_id: str, validated_sha: str, tx_token: str,
) -> InstalledModRecord:
    installed = await _await_worker_or_drain(
        lambda: installer.install_staged_zip(
            safe_id, target_root, version=ver, game_id=game_id,
            expected_zip_sha256=validated_sha, _update_tx_token=tx_token,
        )
    )
    if not hmac.compare_digest(installed.zip_sha256, validated_sha):
        installer._uncommit_update_tx(tx_token, safe_id)
        raise ValueError(f"Installed ZIP SHA-256 mismatch for mod {safe_id!r}")
    return installed


async def _recover_failed_update_tx(
    installer: _ModInstallerTxHost, safe_id: str, tx_ctx: _UpdateTxContext,
) -> bool:
    if tx_ctx.preserve_tx:
        return False
    if tx_ctx.restored:
        return True
    if tx_ctx.tx_dir is None or tx_ctx.target_root is None:
        return False
    if tx_ctx.swapped:
        return await installer._shielded_restore_update(
            safe_id, tx_ctx.target_root, tx_ctx.tx_dir, list(tx_ctx.snap_rels),
            tx_ctx.had_staging, tx_token=tx_ctx.tx_token, cleanup_tx_dir=True, tx_ctx=tx_ctx,
        )
    tx_ctx.cleanup_delegated = True
    return await _shielded_abort_download(
        installer, safe_id, tx_ctx.tx_dir, tx_ctx.had_staging, tx_ctx.tx_token, cleanup_tx_dir=True
    )


async def _finalize_update_tx(
    installer: _ModInstallerTxHost, safe_id: str, tx_ctx: _UpdateTxContext, tx_cleanup_ok: bool
) -> None:
    if tx_ctx.cleanup_delegated:
        return
    installer._clear_update_tx_state(safe_id, tx_ctx.tx_token)
    if tx_cleanup_ok and tx_ctx.tx_dir is not None:
        await asyncio.to_thread(_cleanup_backup_dir_quiet, tx_ctx.tx_dir)


def _resolve_effective_catalog(
    catalog: ModCatalog | None, downloader: ModDownloader
) -> ModCatalog | None:
    if catalog is not None:
        return catalog
    raw_cat = getattr(downloader, "catalog", getattr(downloader, "_catalog", None))
    return raw_cat if isinstance(raw_cat, ModCatalog) else None


async def execute_atomic_update_mod(
    installer: _ModInstallerTxHost, mod_id: str, downloader: ModDownloader, *,
    nexus_api_key: str | None = None, target_game_dir: pathlib.Path | None = None,
    game_id: str = "", catalog: ModCatalog | None = None,
) -> InstalledModRecord:
    """Download & verify new ZIP BEFORE uninstalling working mod; rollback cleanly on error."""
    safe_id = sanitize_mod_id(mod_id)
    if downloader.staging_root.resolve() != installer._staging_root:
        raise ValueError("Downloader staging_root must match ModInstaller staging_root")
    effective_catalog = _resolve_effective_catalog(catalog, downloader)
    async with installer._get_update_lock(safe_id):
        tx_ctx = _UpdateTxContext(tx_token=uuid.uuid4().hex)
        tx_cleanup_ok = True
        try:
            target_root, tx_dir, had_staging, _old_gid, tx_token = await _await_worker_or_drain(
                _prepare_download_phase_locked,
                installer, safe_id, target_game_dir, effective_catalog, tx_ctx,
            )
            validated_sha, ver = await _download_and_verify_update(
                installer, safe_id, downloader, target_root, tx_token,
                nexus_api_key=nexus_api_key, catalog=effective_catalog,
            )
            target_root, _snap_rels, old_gid = await _await_worker_or_drain(
                _swap_uninstall_prepared_tx_locked,
                installer, safe_id, target_game_dir, tx_dir, had_staging, tx_token, tx_ctx,
            )
            return await _commit_swapped_update(
                installer, safe_id, target_root, ver, game_id or old_gid, validated_sha, tx_token
            )
        except BaseException:
            if tx_ctx.prepared:
                tx_cleanup_ok = await _recover_failed_update_tx(installer, safe_id, tx_ctx)
            raise
        finally:
            await _finalize_update_tx(installer, safe_id, tx_ctx, tx_cleanup_ok)


def _parse_tx_dir_hint(name: str) -> tuple[str, str]:
    prefix = ".update_tx_"
    if not name.startswith(prefix):
        return "", ""
    rest = name[len(prefix) :]
    mod_hint, sep, token_hint = rest.rpartition("_")
    return (mod_hint, token_hint) if sep else ("", "")


def _is_tx_active_locked(installer: _ModInstallerTxHost, mod_hint: str, token_hint: str) -> bool:
    if token_hint and (
        token_hint in installer._active_update_tokens.values()
        or token_hint in installer._committed_update_tokens
        or token_hint in installer._aborted_update_tokens
    ):
        return True
    return bool(mod_hint and mod_hint.casefold() in installer._active_update_tokens)


def _parse_orphan_manifest_payload(
    old_mf: pathlib.Path,
) -> tuple[str, str, list[str], list[str]] | None:
    data = _read_manifest_dict(old_mf, "orphan update manifest")
    raw_id, raw_target = data.get("mod_id"), data.get("target_dir")
    created_raw, backed_raw = data.get("created_files", []), data.get("backed_up_files", [])
    if (
        not isinstance(raw_id, str)
        or not isinstance(raw_target, str)
        or not isinstance(created_raw, list)
        or not isinstance(backed_raw, list)
        or len(created_raw) > MAX_ZIP_FILES
        or len(backed_raw) > MAX_ZIP_FILES
        or not all(isinstance(x, str) for x in created_raw)
        or not all(isinstance(x, str) for x in backed_raw)
    ):
        return None
    return raw_id, raw_target, created_raw, backed_raw


def _recover_single_orphan_tx(installer: _ModInstallerTxHost, tx_dir: pathlib.Path) -> str | None:
    is_sym = _facade_hook("_is_symlink_or_junction", _is_symlink_or_junction)
    mod_hint, token_hint = _parse_tx_dir_hint(tx_dir.name)
    with installer._lock:
        if _is_tx_active_locked(installer, mod_hint, token_hint) or not tx_dir.exists():
            return None
        if _assert_tx_subdirs_safe(tx_dir).parent != installer._backup_root:
            return None
        old_mf = tx_dir / "old_backup" / "install_manifest.json"
        if is_sym(old_mf) or not old_mf.is_file():
            _cleanup_backup_dir_quiet(tx_dir)
            return None
        parsed = _parse_orphan_manifest_payload(old_mf)
        if parsed is None:
            return None
        raw_id, raw_target, created_raw, backed_raw = parsed
        safe_id = sanitize_mod_id(raw_id)
        if safe_id.casefold() in installer._active_update_tokens:
            return None
        with get_mod_stage_lock(safe_id):
            live_dir = _safe_child_dir(installer._backup_root, safe_id, "backup")
            if (live_dir / "install_manifest.json").is_file():
                _cleanup_backup_dir_quiet(tx_dir)
                return None
            target_root = validate_safe_game_dir(
                pathlib.Path(raw_target),
                extra_blocked_roots=(installer._staging_root, installer._backup_root),
            )
            installer._restore_update_snapshot_locked(
                safe_id, target_root, tx_dir, [*created_raw, *backed_raw],
                (tx_dir / "old_staging").is_dir(),
            )
            _cleanup_backup_dir_quiet(tx_dir)
            return safe_id


def recover_orphaned_update_transactions(installer: _ModInstallerTxHost) -> list[str]:
    """Sweep & recover orphaned .update_tx_* crash directories on startup (CJ-32)."""
    if not installer._backup_root.is_dir():
        return []
    recovered: list[str] = []
    for tx_dir in sorted(installer._backup_root.glob(".update_tx_*")):
        try:
            restored_id = _recover_single_orphan_tx(installer, tx_dir)
            if restored_id is not None:
                recovered.append(restored_id)
        except (OSError, ValueError, RecursionError) as exc:
            _LOGGER.warning(
                "Skipping unrecoverable update tx %s: %s",
                scrub_windows_paths(tx_dir.name),
                scrub_windows_paths(str(exc)),
            )
    return recovered


def rollback_game_mods(
    installer: _ModInstallerTxHost, game_id: str, *, force: bool = False
) -> dict[str, Any]:
    """Roll back all installed mods for game_id in LIFO order (Prepare for Online)."""
    clean_gid = _clean_short_tag(game_id)
    if not clean_gid:
        raise ValueError("game_id must be a non-empty identifier")
    gid_fold, targets = clean_gid.casefold(), list[tuple[int, float, str]]()
    for mf in installer.list_installed():
        mf_gid, mf_mid = _clean_short_tag(mf.get("game_id")), mf.get("mod_id")
        if not isinstance(mf_mid, str) or mf_gid.casefold() != gid_fold:
            continue
        raw_seq = mf.get("install_seq", 0)
        seq = raw_seq if (isinstance(raw_seq, int) and not isinstance(raw_seq, bool)) else 0
        targets.append((seq, _safe_manifest_ts(mf.get("installed_at", 0.0)), mf_mid))
    targets.sort(key=lambda item: (-item[0], -item[1], item[2]))
    rolled_back, failed, restored_files = list[str](), list[dict[str, str]](), 0
    for _seq, _ts, mid in targets:
        try:
            res = (
                installer.uninstall_mod(mid, force=True) if force else installer.uninstall_mod(mid)
            )
            rolled_back.append(mid)
            raw_r = res.get("restored_files", 0)
            if isinstance(raw_r, int) and not isinstance(raw_r, bool):
                restored_files += raw_r
        except (OSError, ValueError) as exc:
            failed.append({"mod_id": mid, "error": scrub_windows_paths(str(exc))})
    return {
        "game_id": clean_gid, "rolled_back": rolled_back,
        "failed": failed, "restored_files": restored_files,
    }


def install_bundle_atomic(
    installer: _ModInstallerTxHost, mod_ids: Sequence[str],
    target_game_dir: pathlib.Path, *, game_id: str = "",
) -> list[InstalledModRecord]:
    """Install an ordered list of staged mods atomically; rollback newly installed on error."""
    installed_now: list[InstalledModRecord] = []
    bundle_lock = getattr(installer, "_bundle_lock", None)
    with bundle_lock if bundle_lock is not None else contextlib.nullcontext():
        try:
            for mid in mod_ids:
                rec = installer._install_staged_zip_if_absent(
                    sanitize_mod_id(mid), target_game_dir, game_id=game_id
                )
                if rec is not None:
                    installed_now.append(rec)
        except BaseException:
            for rec in reversed(installed_now):
                with contextlib.suppress(OSError, ValueError):
                    installer.uninstall_mod(rec.mod_id)
            raise
    return installed_now


def validate_update_manifest_locked(
    installer: _ModInstallerTxHost, safe_id: str, target_game_dir: pathlib.Path | None
) -> tuple[pathlib.Path, pathlib.Path, list[str], list[str], str]:
    is_sym = _facade_hook("_is_symlink_or_junction", _is_symlink_or_junction)
    backup_dir = _safe_child_dir(installer._backup_root, safe_id, "backup")
    manifest_path = backup_dir / "install_manifest.json"
    if is_sym(manifest_path):
        raise ValueError(f"Refusing symlink/junction install manifest for mod {safe_id!r}")
    if not manifest_path.is_file():
        raise FileNotFoundError(f"No install manifest found for mod {safe_id!r}")
    data = _read_manifest_dict(manifest_path, f"install manifest for mod {safe_id!r}")
    mf_id = data.get("mod_id", safe_id)
    if not isinstance(mf_id, str) or mf_id != safe_id:
        raise ValueError(f"Install manifest mod_id mismatch for mod {safe_id!r}")
    target_raw = data.get("target_dir")
    created_raw = data.get("created_files", [])
    backed_up_raw = data.get("backed_up_files", [])
    if (
        not isinstance(target_raw, str)
        or not isinstance(created_raw, list)
        or not isinstance(backed_up_raw, list)
        or len(created_raw) > MAX_ZIP_FILES
        or len(backed_up_raw) > MAX_ZIP_FILES
        or not all(isinstance(x, str) for x in created_raw)
        or not all(isinstance(x, str) for x in backed_up_raw)
    ):
        raise ValueError(f"Corrupt install manifest for mod {safe_id!r}")
    target_root = validate_safe_game_dir(
        pathlib.Path(target_raw),
        extra_blocked_roots=(installer._staging_root, installer._backup_root),
    )
    if target_game_dir is not None:
        req_root = validate_safe_game_dir(
            target_game_dir,
            extra_blocked_roots=(installer._staging_root, installer._backup_root),
        )
        if req_root != target_root:
            raise ValueError("Target game directory does not match installed mod target")
    return (
        backup_dir,
        target_root,
        created_raw,
        backed_up_raw,
        _clean_short_tag(data.get("game_id")),
    )


def assert_auto_updatable(safe_id: str, catalog: ModCatalog | None) -> None:
    if catalog is None:
        return
    cleaned = safe_id.strip()
    entry = None
    try:
        entry = catalog.get(safe_id)
    except ValueError:
        return
    except KeyError:
        folded = cleaned.casefold()
        if not folded:
            return
        entry = next(
            (item for item in catalog.list_entries() if item.id.casefold() == folded), None
        )
    if entry is None:
        return
    if (
        entry.bridge_mode == "hardware_dongle"
        or entry.requires_manual_exec
        or entry.asset_type.lower() != "zip"
    ):
        raise ValueError(
            f"Mod {entry.id!r} requires manual installation; automatic update disabled."
        )
    if entry.id != cleaned:
        raise ValueError(
            f"Case-colliding mod_id {cleaned!r} conflicts with catalog entry {entry.id!r}"
        )


def snapshot_and_uninstall_for_update(
    installer: _ModInstallerTxHost, safe_id: str, target_game_dir: pathlib.Path | None,
    catalog: ModCatalog | None, tx_ctx: _UpdateTxContext | None = None,
) -> tuple[pathlib.Path, pathlib.Path, list[str], bool, str, str]:
    assert_auto_updatable(safe_id, catalog)
    tx_token = tx_ctx.tx_token if tx_ctx is not None else uuid.uuid4().hex
    with installer._lock, get_mod_stage_lock(safe_id):
        if safe_id.casefold() in installer._active_update_tokens:
            raise RuntimeError(f"Mod {safe_id!r} update is already in progress")
        backup_dir, target_root, created_raw, backed_up_raw, game_id = (
            installer._validate_update_manifest(safe_id, target_game_dir)
        )
        _prevalidate_rollback_entries(
            target_root, backup_dir / "files", created_raw, backed_up_raw, require_backups=True
        )
        tx_dir = installer._backup_root / f".update_tx_{safe_id}_{tx_token}"
        tx_dir.mkdir(parents=True, exist_ok=False)
        local_ctx = tx_ctx if tx_ctx is not None else _UpdateTxContext(tx_token=tx_token)
        try:
            snap_rels, had_staging, _ = _snapshot_and_swap_v1_locked(
                installer, safe_id, backup_dir, target_root, created_raw, backed_up_raw,
                tx_dir, False, game_id, local_ctx, snapshot_staging=True,
            )
        except BaseException:
            can_cleanup = not local_ctx.swapped or installer._try_restore_locked(
                safe_id, target_root, tx_dir, list(local_ctx.snap_rels), local_ctx.had_staging
            )
            if tx_ctx is not None and local_ctx.swapped:
                tx_ctx.restored, tx_ctx.preserve_tx = can_cleanup, not can_cleanup
            if can_cleanup:
                _cleanup_backup_dir_quiet(tx_dir)
            raise
        installer._active_update_tokens[safe_id.casefold()] = tx_token
        return target_root, tx_dir, snap_rels, had_staging, game_id, tx_token


def _cleanup_v2_pending_created_files(
    safe_id: str, backup_dir: pathlib.Path, safe_target: pathlib.Path,
    preserved: dict[str, pathlib.Path], is_sym: Callable[[pathlib.Path], bool],
) -> None:
    pending_path = backup_dir / "pending_install.json"
    if not pending_path.exists():
        return
    if is_sym(pending_path):
        raise ValueError(f"Refusing symlink/junction pending install marker for mod {safe_id!r}")
    data = _read_manifest_dict(pending_path, f"pending install marker for mod {safe_id!r}")
    if data.get("mod_id") != safe_id:
        raise ValueError(f"Pending install marker mod_id mismatch for mod {safe_id!r}")
    if safe_resolve_manifest_target_dir(data.get("target_dir")) != safe_target:
        raise ValueError(f"Pending install marker target_dir mismatch for mod {safe_id!r}")
    planned = data.get("planned_created_files", [])
    if not isinstance(planned, list) or len(planned) > MAX_ZIP_FILES * 2:
        return
    for raw_rel in reversed(planned):
        if not isinstance(raw_rel, str) or raw_rel.casefold() in preserved:
            continue
        rel = _validate_zip_member_relpath(raw_rel, safe_target)
        _assert_no_symlink_target(safe_target, rel)
        dest = _resolve_within_root(safe_target, rel, "V2 partial cleanup")
        if dest.is_file() and not is_sym(dest):
            _make_writable(dest)
            dest.unlink()
            _prune_empty_parents(dest, safe_target)


def _rollback_live_v2_state_locked(
    safe_id: str, backup_dir: pathlib.Path, safe_target: pathlib.Path,
    is_sym: Callable[[pathlib.Path], bool],
) -> None:
    """Restore uncommitted or committed v2 vanilla backups BEFORE deleting backup_dir (BUG-002)."""
    if is_sym(backup_dir):
        raise ValueError(f"Refusing symlink/junction backup directory for mod {safe_id!r}")
    live_mf = backup_dir / "install_manifest.json"
    if is_sym(live_mf):
        raise ValueError(f"Refusing symlink/junction install manifest for mod {safe_id!r}")
    if live_mf.exists():
        data = _read_manifest_dict(live_mf, f"v2 install manifest for mod {safe_id!r}")
        v2_c, v2_b = data.get("created_files", []), data.get("backed_up_files", [])
        if (
            data.get("mod_id") != safe_id
            or safe_resolve_manifest_target_dir(data.get("target_dir")) != safe_target
            or not isinstance(v2_c, list) or not isinstance(v2_b, list)
            or not all(isinstance(x, str) for x in v2_c)
            or not all(isinstance(x, str) for x in v2_b)
        ):
            raise ValueError(f"Corrupt live v2 install manifest for mod {safe_id!r}")
        rollback_fn = _facade_hook("_rollback_changes", _rollback_changes)
        rollback_fn(safe_target, backup_dir / "files", v2_c, v2_b, require_backups=True)
        _remove_live_commit_marker(backup_dir)
        return
    bkp_files = backup_dir / "files"
    preserved = collect_preserved_backup_rels(
        bkp_files, safe_target, max_files=MAX_ZIP_FILES, is_sym=is_sym
    )
    if preserved:
        files_root = bkp_files.resolve()
        for rel in preserved.values():
            bkp = _resolve_within_root(files_root, rel, "V2 backup restore")
            dest = _resolve_within_root(safe_target, rel, "V2 target restore")
            if bkp.is_file():
                _atomic_restore_backup_file(bkp, safe_target, rel, dest)
    _cleanup_v2_pending_created_files(safe_id, backup_dir, safe_target, preserved, is_sym)


def _restore_peer_snapshots_locked(
    installer: _ModInstallerTxHost, tx_dir: pathlib.Path, tx_resolved: pathlib.Path,
    is_sym: Callable[[pathlib.Path], bool], rmtree_fn: Callable[[pathlib.Path], None],
) -> None:
    old_peers = tx_dir / "old_peers"
    if not old_peers.is_dir():
        return
    peers_root = old_peers.resolve()
    if peers_root.parent != tx_resolved:
        raise ValueError("Peer snapshot directory resolves outside transaction dir")
    for peer_snap in sorted(peers_root.iterdir()):
        if is_sym(peer_snap) or not peer_snap.is_dir() or peer_snap.resolve().parent != peers_root:
            raise ValueError("Unsafe peer snapshot directory inside update transaction")
        safe_peer = sanitize_mod_id(peer_snap.name)
        peer_mf = peer_snap / "install_manifest.json"
        if is_sym(peer_mf) or not peer_mf.is_file():
            raise ValueError(
                f"Missing or unsafe install_manifest.json in peer snapshot {safe_peer!r}"
            )
        live_peer_dir = _safe_child_dir(installer._backup_root, safe_peer, "backup")
        peer_flag = tx_dir / f"restoring_peer_{safe_peer}.flag"
        if is_sym(peer_flag):
            raise ValueError(f"Refusing symlink/junction peer marker for {safe_peer!r}")
        if not live_peer_dir.exists() and not peer_flag.exists():
            continue
        if not peer_flag.exists():
            peer_flag.write_text(safe_peer, encoding="utf-8")
        if live_peer_dir.exists():
            rmtree_fn(live_peer_dir)
        _copy_regular_tree_safe(
            peer_snap, live_peer_dir, exclude_root_names=("install_manifest.json",)
        )
        mf_rel = pathlib.Path("install_manifest.json")
        _atomic_restore_backup_file(peer_mf, live_peer_dir, mf_rel, live_peer_dir / mf_rel)
        with contextlib.suppress(FileNotFoundError):
            _make_writable(peer_flag)
            peer_flag.unlink()


def restore_update_snapshot_locked(
    installer: _ModInstallerTxHost, safe_id: str, target_root: pathlib.Path,
    tx_dir: pathlib.Path, snap_rels: Sequence[str], had_staging: bool,
) -> None:
    is_sym = _facade_hook("_is_symlink_or_junction", _is_symlink_or_junction)
    rmtree_fn = _facade_hook("_safe_rmtree", _safe_rmtree)
    tx_resolved = _assert_tx_subdirs_safe(tx_dir)
    if is_sym(target_root):
        raise ValueError("Refusing rollback restore into symlink or junction target")
    old_backup = tx_dir / "old_backup"
    old_mf = old_backup / "install_manifest.json"
    if is_sym(old_backup) or not old_backup.is_dir() or is_sym(old_mf) or not old_mf.is_file():
        raise ValueError("Missing or unsafe install_manifest.json in update snapshot")
    safe_target = validate_safe_game_dir(
        target_root, extra_blocked_roots=(installer._staging_root, installer._backup_root)
    )
    backup_dir = _safe_child_dir(installer._backup_root, safe_id, "backup")
    v1_marker = tx_dir / "v1_uninstalling.flag"
    if is_sym(v1_marker):
        raise ValueError(f"Refusing symlink/junction v1 phase marker for mod {safe_id!r}")
    if backup_dir.exists():
        if not v1_marker.exists():
            _rollback_live_v2_state_locked(safe_id, backup_dir, safe_target, is_sym)
        rmtree_fn(backup_dir)
    if not v1_marker.exists():
        v1_marker.write_text(safe_id, encoding="utf-8")
    _restore_peer_snapshots_locked(installer, tx_dir, tx_resolved, is_sym, rmtree_fn)
    _copy_regular_tree_safe(old_backup, backup_dir, exclude_root_names=("install_manifest.json",))
    _restore_staging_only_locked(installer, safe_id, tx_dir, had_staging)
    old_installed = tx_dir / "old_installed"
    if old_installed.is_dir():
        snap_root = old_installed.resolve()
        if snap_root.parent != tx_resolved:
            raise ValueError("Rollback snapshot directory resolves outside transaction dir")
        for raw_rel in snap_rels:
            rel = _validate_zip_member_relpath(raw_rel, safe_target)
            _assert_no_symlink_target(snap_root, rel)
            _assert_no_symlink_target(safe_target, rel)
            src = _resolve_within_root(snap_root, rel, "Rollback snapshot")
            dest = _resolve_within_root(safe_target, rel, "Rollback restore")
            if src.is_file():
                _atomic_restore_backup_file(src, safe_target, rel, dest)
    mf_rel = pathlib.Path("install_manifest.json")
    _atomic_restore_backup_file(old_mf, backup_dir, mf_rel, backup_dir / mf_rel)


def prevalidate_staged_zip_for_reinstall(
    installer: _ModInstallerTxHost, safe_id: str, game_dir: pathlib.Path,
    expected_zip_sha256: str | None, catalog: ModCatalog | None,
) -> str:
    inspect_fn = _facade_hook("inspect_zip_members", inspect_zip_members)
    assert_auto_updatable(safe_id, catalog)
    with installer._lock, get_mod_stage_lock(safe_id):
        target_root = validate_safe_game_dir(
            game_dir, extra_blocked_roots=(installer._staging_root, installer._backup_root)
        )
        zip_path, raw_sha = installer._resolve_staged_zip_and_sha(safe_id)
        expected_sha = installer._resolve_pinned_expected_sha(safe_id, raw_sha, expected_zip_sha256)
        with (
            _open_verified_zip_handle(zip_path, expected_sha, safe_id) as (zip_fh, zip_sha),
            zipfile.ZipFile(zip_fh, "r") as zf,
        ):
            members = inspect_fn(
                zf, target_root, max_uncompressed_bytes=installer._max_uncompressed_bytes
            )
            installer._verify_zip_stream_bounds(zf, members)
            return zip_sha


async def execute_atomic_reinstall_staged_zip(
    installer: _ModInstallerTxHost, mod_id: str, game_dir: pathlib.Path, *,
    version: str | None = None, game_id: str = "", expected_zip_sha256: str | None = None,
    catalog: ModCatalog | None = None,
) -> InstalledModRecord:
    """Atomically reinstall or update an installed mod from a staged .zip with rollback."""
    safe_id = sanitize_mod_id(mod_id)
    async with installer._get_update_lock(safe_id):
        validated_sha = await asyncio.to_thread(
            installer._prevalidate_staged_zip_for_reinstall,
            safe_id, game_dir, expected_zip_sha256, catalog,
        )
        tx_ctx = _UpdateTxContext(tx_token=uuid.uuid4().hex)
        tx_cleanup_ok = True
        try:
            target_root, _tx_dir, _snap_rels, _had_staging, old_gid, tx_token = (
                await _await_worker_or_drain(
                    installer._snapshot_and_uninstall_for_update,
                    safe_id, game_dir, catalog, tx_ctx,
                )
            )
            installed = await _await_worker_or_drain(
                lambda: installer.install_staged_zip(
                    safe_id, target_root, version=version, game_id=game_id or old_gid,
                    expected_zip_sha256=validated_sha, _update_tx_token=tx_token,
                )
            )
            if not hmac.compare_digest(installed.zip_sha256, validated_sha):
                installer._uncommit_update_tx(tx_token, safe_id)
                raise ValueError(f"Installed ZIP SHA-256 mismatch for mod {safe_id!r}")
            return installed
        except BaseException:
            if tx_ctx.prepared:
                tx_cleanup_ok = await _recover_failed_update_tx(installer, safe_id, tx_ctx)
            raise
        finally:
            await _finalize_update_tx(installer, safe_id, tx_ctx, tx_cleanup_ok)
