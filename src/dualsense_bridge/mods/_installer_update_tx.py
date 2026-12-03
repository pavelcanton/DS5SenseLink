"""Atomic download-first mod updates, crash recovery, bundle install & game rollback (Layer 3)."""

from __future__ import annotations

import asyncio
import contextlib
import hmac
import logging
import math
import pathlib
import uuid
import zipfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, TypeVar

from dualsense_bridge.mods._fs_safe import (
    _is_symlink_or_junction,
    _make_writable,
    scrub_windows_paths,
)
from dualsense_bridge.mods._installer_archive import (
    MAX_ZIP_FILES,
    InstalledModRecord,
    _atomic_restore_backup_file,
    _clean_short_tag,
    _cleanup_backup_dir_quiet,
    _copy_regular_tree_safe,
    _facade_hook,
    _open_verified_zip_handle,
    _prevalidate_rollback_entries,
    _read_manifest_dict,
    _rollback_changes,
    _snapshot_installed_mod_files,
    inspect_zip_members,
)
from dualsense_bridge.mods._installer_paths import (
    _assert_no_symlink_target,
    _resolve_within_root,
    _safe_child_dir,
    _safe_rmtree,
    _validate_zip_member_relpath,
    validate_safe_game_dir,
)
from dualsense_bridge.mods.catalog import ModCatalog, sanitize_mod_id
from dualsense_bridge.mods.downloader import ModDownloader, get_mod_stage_lock

if TYPE_CHECKING:
    from dualsense_bridge.mods.installer import ModInstaller

_LOGGER = logging.getLogger("dualsense_bridge.mods.installer")
_R = TypeVar("_R")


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


async def _await_worker_or_drain(fn: Callable[..., _R], *args: Any) -> _R:
    """Run worker fn in a thread; on BaseException/CancelledError drain completion first."""
    fut = asyncio.ensure_future(asyncio.to_thread(fn, *args))
    try:
        return await asyncio.shield(fut)
    except BaseException:
        while not fut.done():
            try:
                await asyncio.shield(fut)
            except BaseException:
                if fut.done():
                    break
        if fut.done() and not fut.cancelled():
            with contextlib.suppress(BaseException):
                fut.exception()
        raise


def _remove_live_commit_marker(backup_dir: pathlib.Path) -> None:
    """Remove live install_manifest.json atomically before mutating target_root."""
    live_mf = backup_dir / "install_manifest.json"
    if live_mf.exists() and not _is_symlink_or_junction(live_mf):
        _make_writable(live_mf)
        live_mf.unlink()


def _restore_staging_only_locked(
    installer: ModInstaller, safe_id: str, tx_dir: pathlib.Path, had_staging: bool
) -> None:
    rmtree_fn = _facade_hook("_safe_rmtree", _safe_rmtree)
    stage_dir = _safe_child_dir(installer._staging_root, safe_id, "staging")
    if stage_dir.exists():
        rmtree_fn(stage_dir)
    if had_staging and (tx_dir / "old_staging").is_dir():
        _copy_regular_tree_safe(tx_dir / "old_staging", stage_dir)


def _prepare_download_phase_locked(
    installer: ModInstaller,
    safe_id: str,
    target_game_dir: pathlib.Path | None,
    catalog: ModCatalog | None,
    tx_ctx: _UpdateTxContext | None = None,
) -> tuple[pathlib.Path, pathlib.Path, bool, str, str]:
    """Validate installed manifest, snapshot staging & reserve tx token WITHOUT uninstalling."""
    installer._assert_auto_updatable(safe_id, catalog)
    tx_token = tx_ctx.tx_token if tx_ctx is not None else uuid.uuid4().hex
    with installer._lock, get_mod_stage_lock(safe_id):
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
            tx_ctx.target_root = target_root
            tx_ctx.tx_dir = tx_dir
            tx_ctx.had_staging = had_staging
            tx_ctx.game_id = game_id
            tx_ctx.prepared = True
        return target_root, tx_dir, had_staging, game_id, tx_token


def _log_tx_error(msg: str, *args: object) -> None:
    _LOGGER.error(msg, *args)


def _abort_download_phase_locked(
    installer: ModInstaller,
    safe_id: str,
    tx_dir: pathlib.Path,
    had_staging: bool,
    tx_token: str,
    *,
    cleanup_tx_dir: bool = False,
) -> bool:
    """Restore pre-update staging when download/prevalidation fails before uninstall."""
    restored_ok = False
    try:
        with installer._lock, get_mod_stage_lock(safe_id):
            installer._pop_update_token_locked(safe_id, tx_token)
            if tx_token not in installer._committed_update_tokens:
                _restore_staging_only_locked(installer, safe_id, tx_dir, had_staging)
        restored_ok = True
        return True
    except (OSError, ValueError) as exc:
        _log_tx_error(
            "Staging restore failed for %s: %s",
            safe_id,
            scrub_windows_paths(str(exc)),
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
    for sub_name in ("old_backup", "old_installed", "old_staging"):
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
    tx_ctx: _UpdateTxContext | None,
    target_root: pathlib.Path,
    tx_dir: pathlib.Path,
    had_staging: bool,
    game_id: str,
    snap_rels: Sequence[str],
) -> None:
    if tx_ctx is None:
        return
    tx_ctx.target_root = target_root
    tx_ctx.tx_dir = tx_dir
    tx_ctx.had_staging = had_staging
    tx_ctx.game_id = game_id
    tx_ctx.snap_rels = list(snap_rels)
    tx_ctx.prepared = True
    tx_ctx.swapped = True


def _swap_uninstall_prepared_tx_locked(
    installer: ModInstaller,
    safe_id: str,
    target_game_dir: pathlib.Path | None,
    tx_dir: pathlib.Path,
    had_staging: bool,
    tx_token: str,
    tx_ctx: _UpdateTxContext,
) -> tuple[pathlib.Path, list[str], str]:
    """Snapshot installed v1 files & uninstall v1 right before committing verified v2."""
    rollback_fn = _facade_hook("_rollback_changes", _rollback_changes)
    rmtree_fn = _facade_hook("_safe_rmtree", _safe_rmtree)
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
        snap_rels: list[str] = []
        disk_mutated = False
        try:
            _copy_regular_tree_safe(backup_dir, tx_dir / "old_backup")
            snap_rels = _snapshot_installed_mod_files(
                target_root, [*created_raw, *backed_up_raw], tx_dir / "old_installed"
            )
            _record_swap_ctx(tx_ctx, target_root, tx_dir, had_staging, game_id, snap_rels)
            disk_mutated = True
            _remove_live_commit_marker(backup_dir)
            rollback_fn(
                target_root, backup_dir / "files", created_raw, backed_up_raw,
                require_backups=True,
            )
            rmtree_fn(backup_dir)
        except BaseException:
            if disk_mutated:
                restored = installer._try_restore_locked(
                    safe_id, target_root, tx_dir, snap_rels, had_staging
                )
                tx_ctx.restored, tx_ctx.preserve_tx = restored, not restored
            raise
        return target_root, snap_rels, game_id


async def _shielded_abort_download(
    installer: ModInstaller,
    safe_id: str,
    tx_dir: pathlib.Path,
    had_staging: bool,
    tx_token: str,
    *,
    cleanup_tx_dir: bool = False,
) -> bool:
    try:
        return await asyncio.shield(
            asyncio.to_thread(
                _abort_download_phase_locked,
                installer,
                safe_id,
                tx_dir,
                had_staging,
                tx_token,
                cleanup_tx_dir=cleanup_tx_dir,
            )
        )
    except BaseException:
        return False


async def _download_and_verify_update(
    installer: ModInstaller,
    safe_id: str,
    downloader: ModDownloader,
    target_root: pathlib.Path,
    *,
    nexus_api_key: str | None,
    catalog: ModCatalog | None,
) -> tuple[str, str]:
    staged = await downloader.download_mod(safe_id, nexus_api_key=nexus_api_key)
    if staged.requires_manual_exec or not staged.filename.lower().endswith(".zip"):
        raise ValueError(
            f"Updated artifact for mod {safe_id!r} requires manual installation; "
            "automatic extraction is disabled."
        )
    validated_sha = await asyncio.to_thread(
        installer._prevalidate_staged_zip_for_reinstall,
        safe_id,
        target_root,
        staged.sha256,
        catalog,
    )
    ver = staged.version or staged.release_tag or ""
    return validated_sha, ver


async def _commit_swapped_update(
    installer: ModInstaller,
    safe_id: str,
    target_root: pathlib.Path,
    ver: str,
    game_id: str,
    validated_sha: str,
    tx_token: str,
) -> InstalledModRecord:
    installed = await asyncio.to_thread(
        installer.install_staged_zip,
        safe_id, target_root, version=ver, game_id=game_id,
        expected_zip_sha256=validated_sha, _update_tx_token=tx_token,
    )
    if not hmac.compare_digest(installed.zip_sha256, validated_sha):
        installer._uncommit_update_tx(tx_token)
        raise ValueError(f"Installed ZIP SHA-256 mismatch for mod {safe_id!r}")
    return installed


async def _recover_failed_update_tx(
    installer: ModInstaller,
    safe_id: str,
    tx_ctx: _UpdateTxContext,
) -> bool:
    if tx_ctx.preserve_tx:
        return False
    if tx_ctx.restored:
        return True
    if tx_ctx.tx_dir is None or tx_ctx.target_root is None:
        return False
    if tx_ctx.swapped:
        return await installer._shielded_restore_update(
            safe_id,
            tx_ctx.target_root,
            tx_ctx.tx_dir,
            list(tx_ctx.snap_rels),
            tx_ctx.had_staging,
            tx_token=tx_ctx.tx_token,
            cleanup_tx_dir=True,
            tx_ctx=tx_ctx,
        )
    tx_ctx.cleanup_delegated = True
    return await _shielded_abort_download(
        installer, safe_id, tx_ctx.tx_dir, tx_ctx.had_staging, tx_ctx.tx_token, cleanup_tx_dir=True
    )


async def _finalize_update_tx(
    installer: ModInstaller, safe_id: str, tx_ctx: _UpdateTxContext, tx_cleanup_ok: bool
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
    installer: ModInstaller,
    mod_id: str,
    downloader: ModDownloader,
    *,
    nexus_api_key: str | None = None,
    target_game_dir: pathlib.Path | None = None,
    game_id: str = "",
    catalog: ModCatalog | None = None,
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
                installer, safe_id, downloader, target_root,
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


def _is_tx_active_locked(installer: ModInstaller, mod_hint: str, token_hint: str) -> bool:
    if token_hint and (
        token_hint in installer._active_update_tokens.values()
        or token_hint in installer._committed_update_tokens
        or token_hint in installer._aborted_update_tokens
    ):
        return True
    return bool(mod_hint and mod_hint.casefold() in installer._active_update_tokens)


def _recover_single_orphan_tx(installer: ModInstaller, tx_dir: pathlib.Path) -> str | None:
    is_sym = _facade_hook("_is_symlink_or_junction", _is_symlink_or_junction)
    mod_hint, token_hint = _parse_tx_dir_hint(tx_dir.name)
    with installer._lock:
        if _is_tx_active_locked(installer, mod_hint, token_hint):
            return None
        if not tx_dir.exists():
            return None
        tx_resolved = _assert_tx_subdirs_safe(tx_dir)
        if tx_resolved.parent != installer._backup_root:
            return None
        old_mf = tx_dir / "old_backup" / "install_manifest.json"
        if is_sym(old_mf) or not old_mf.is_file():
            _cleanup_backup_dir_quiet(tx_dir)
            return None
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
            snap_rels = [*created_raw, *backed_raw]
            had_staging = (tx_dir / "old_staging").is_dir()
            installer._restore_update_snapshot_locked(
                safe_id, target_root, tx_dir, snap_rels, had_staging
            )
            _cleanup_backup_dir_quiet(tx_dir)
            return safe_id


def recover_orphaned_update_transactions(installer: ModInstaller) -> list[str]:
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


def rollback_game_mods(installer: ModInstaller, game_id: str) -> dict[str, Any]:
    """Roll back all installed mods for game_id in LIFO order (Prepare for Online)."""
    clean_gid = _clean_short_tag(game_id)
    if not clean_gid:
        raise ValueError("game_id must be a non-empty identifier")
    gid_fold = clean_gid.casefold()
    targets: list[tuple[int, float, str]] = []
    for mf in installer.list_installed():
        mf_gid = _clean_short_tag(mf.get("game_id"))
        mf_mid = mf.get("mod_id")
        if not isinstance(mf_mid, str) or mf_gid.casefold() != gid_fold:
            continue
        raw_seq = mf.get("install_seq", 0)
        seq = raw_seq if (isinstance(raw_seq, int) and not isinstance(raw_seq, bool)) else 0
        targets.append((seq, _safe_manifest_ts(mf.get("installed_at", 0.0)), mf_mid))
    targets.sort(key=lambda item: (-item[0], -item[1], item[2]))
    rolled_back: list[str] = []
    failed: list[dict[str, str]] = []
    restored_files = 0
    for _seq, _ts, mid in targets:
        try:
            res = installer.uninstall_mod(mid)
            rolled_back.append(mid)
            raw_r = res.get("restored_files", 0)
            if isinstance(raw_r, int) and not isinstance(raw_r, bool):
                restored_files += raw_r
        except (OSError, ValueError) as exc:
            failed.append({"mod_id": mid, "error": scrub_windows_paths(str(exc))})
    return {
        "game_id": clean_gid,
        "rolled_back": rolled_back,
        "failed": failed,
        "restored_files": restored_files,
    }


def install_bundle_atomic(
    installer: ModInstaller,
    mod_ids: Sequence[str],
    target_game_dir: pathlib.Path,
    *,
    game_id: str = "",
) -> list[InstalledModRecord]:
    """Install an ordered list of staged mods atomically; rollback newly installed on error."""
    installed_now: list[InstalledModRecord] = []
    already_set = {
        str(mf.get("mod_id", "")).casefold()
        for mf in installer.list_installed()
        if isinstance(mf.get("mod_id"), str)
    }
    try:
        for mid in mod_ids:
            safe_id = sanitize_mod_id(mid)
            if safe_id.casefold() in already_set:
                continue
            rec = installer.install_staged_zip(safe_id, target_game_dir, game_id=game_id)
            installed_now.append(rec)
            already_set.add(safe_id.casefold())
    except BaseException:
        for rec in reversed(installed_now):
            with contextlib.suppress(OSError, ValueError):
                installer.uninstall_mod(rec.mod_id)
        raise
    return installed_now


def validate_update_manifest_locked(
    installer: ModInstaller, safe_id: str, target_game_dir: pathlib.Path | None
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
    installer: ModInstaller,
    safe_id: str,
    target_game_dir: pathlib.Path | None,
    catalog: ModCatalog | None,
    tx_ctx: _UpdateTxContext | None = None,
) -> tuple[pathlib.Path, pathlib.Path, list[str], bool, str, str]:
    rollback_fn = _facade_hook("_rollback_changes", _rollback_changes)
    rmtree_fn = _facade_hook("_safe_rmtree", _safe_rmtree)
    assert_auto_updatable(safe_id, catalog)
    tx_token = tx_ctx.tx_token if tx_ctx is not None else uuid.uuid4().hex
    with installer._lock, get_mod_stage_lock(safe_id):
        backup_dir, target_root, created_raw, backed_up_raw, game_id = (
            installer._validate_update_manifest(safe_id, target_game_dir)
        )
        _prevalidate_rollback_entries(
            target_root, backup_dir / "files", created_raw, backed_up_raw, require_backups=True
        )
        tx_dir = installer._backup_root / f".update_tx_{safe_id}_{tx_token}"
        tx_dir.mkdir(parents=True, exist_ok=False)
        snap_rels: list[str] = []
        had_staging, disk_mutated = False, False
        try:
            _copy_regular_tree_safe(backup_dir, tx_dir / "old_backup")
            snap_rels = _snapshot_installed_mod_files(
                target_root, [*created_raw, *backed_up_raw], tx_dir / "old_installed"
            )
            stage_dir = _safe_child_dir(installer._staging_root, safe_id, "staging")
            had_staging = stage_dir.is_dir()
            if had_staging:
                _copy_regular_tree_safe(stage_dir, tx_dir / "old_staging")
            _record_swap_ctx(tx_ctx, target_root, tx_dir, had_staging, game_id, snap_rels)
            disk_mutated = True
            _remove_live_commit_marker(backup_dir)
            rollback_fn(
                target_root, backup_dir / "files", created_raw, backed_up_raw, require_backups=True
            )
            rmtree_fn(backup_dir)
        except BaseException:
            can_cleanup = not disk_mutated or installer._try_restore_locked(
                safe_id, target_root, tx_dir, snap_rels, had_staging
            )
            if tx_ctx is not None and disk_mutated:
                tx_ctx.restored, tx_ctx.preserve_tx = can_cleanup, not can_cleanup
            if can_cleanup:
                _cleanup_backup_dir_quiet(tx_dir)
            raise
        installer._active_update_tokens[safe_id.casefold()] = tx_token
        return target_root, tx_dir, snap_rels, had_staging, game_id, tx_token


def restore_update_snapshot_locked(
    installer: ModInstaller,
    safe_id: str,
    target_root: pathlib.Path,
    tx_dir: pathlib.Path,
    snap_rels: Sequence[str],
    had_staging: bool,
) -> None:
    is_sym = _facade_hook("_is_symlink_or_junction", _is_symlink_or_junction)
    rmtree_fn = _facade_hook("_safe_rmtree", _safe_rmtree)
    tx_resolved = _assert_tx_subdirs_safe(tx_dir)
    if is_sym(target_root):
        raise ValueError("Refusing rollback restore into symlink or junction target")
    safe_target = validate_safe_game_dir(
        target_root, extra_blocked_roots=(installer._staging_root, installer._backup_root)
    )
    backup_dir = _safe_child_dir(installer._backup_root, safe_id, "backup")
    if backup_dir.exists():
        rmtree_fn(backup_dir)
    # Strictly restore backup files, staging & old_installed BEFORE writing install_manifest.json!
    _copy_regular_tree_safe(
        tx_dir / "old_backup", backup_dir, exclude_root_names=("install_manifest.json",)
    )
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
    # Write backup_dir/install_manifest.json STRICTLY LAST as the atomic commit marker!
    old_mf = tx_dir / "old_backup" / "install_manifest.json"
    if is_sym(old_mf) or not old_mf.is_file():
        raise ValueError("Missing or unsafe install_manifest.json in update snapshot")
    mf_rel = pathlib.Path("install_manifest.json")
    _atomic_restore_backup_file(old_mf, backup_dir, mf_rel, backup_dir / mf_rel)


def prevalidate_staged_zip_for_reinstall(
    installer: ModInstaller,
    safe_id: str,
    game_dir: pathlib.Path,
    expected_zip_sha256: str | None,
    catalog: ModCatalog | None,
) -> str:
    inspect_fn = _facade_hook("inspect_zip_members", inspect_zip_members)
    assert_auto_updatable(safe_id, catalog)
    with installer._lock, get_mod_stage_lock(safe_id):
        target_root = validate_safe_game_dir(
            game_dir, extra_blocked_roots=(installer._staging_root, installer._backup_root)
        )
        zip_path, raw_sha = installer._resolve_staged_zip_and_sha(safe_id)
        expected_sha = installer._resolve_pinned_expected_sha(
            safe_id, raw_sha, expected_zip_sha256
        )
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
    installer: ModInstaller,
    mod_id: str,
    game_dir: pathlib.Path,
    *,
    version: str | None = None,
    game_id: str = "",
    expected_zip_sha256: str | None = None,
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
                    safe_id,
                    game_dir,
                    catalog,
                    tx_ctx,
                )
            )
            installed = await asyncio.to_thread(
                installer.install_staged_zip,
                safe_id, target_root, version=version, game_id=game_id or old_gid,
                expected_zip_sha256=validated_sha, _update_tx_token=tx_token,
            )
            if not hmac.compare_digest(installed.zip_sha256, validated_sha):
                installer._uncommit_update_tx(tx_token)
                raise ValueError(f"Installed ZIP SHA-256 mismatch for mod {safe_id!r}")
            return installed
        except BaseException:
            if tx_ctx.prepared:
                tx_cleanup_ok = await _recover_failed_update_tx(installer, safe_id, tx_ctx)
            raise
        finally:
            await _finalize_update_tx(installer, safe_id, tx_ctx, tx_cleanup_ok)
