"""Safe local .zip staging, Zip-Slip/symlink defense & 1-click rollback facade (Layer 3)."""

from __future__ import annotations

import asyncio
import contextlib
import hmac
import io
import logging
import pathlib
import threading
import weakref
import zipfile
from collections.abc import Collection, Mapping, Sequence
from typing import Any, BinaryIO

import dualsense_bridge.mods._fs_safe as _fs
import dualsense_bridge.mods._installer_archive as _ia
import dualsense_bridge.mods._installer_health as _ih
import dualsense_bridge.mods._installer_integrity as _ii
import dualsense_bridge.mods._installer_overlap as _io
import dualsense_bridge.mods._installer_paths as _ip
import dualsense_bridge.mods._installer_update_tx as _itx
from dualsense_bridge.core._runtime._fs_guard import CrossLoopAsyncGate
from dualsense_bridge.mods.catalog import ModCatalog, sanitize_mod_id
from dualsense_bridge.mods.downloader import (
    DEFAULT_MAX_DOWNLOAD_BYTES,
    ModDownloader,
    StagedModRecord,
    get_mod_stage_lock,
    sanitize_filename,
)
from dualsense_bridge.paths import default_mods_backup_dir, default_mods_staging_dir

_IO_REPARSE_TAG_MOUNT_POINT = _fs._IO_REPARSE_TAG_MOUNT_POINT
_is_junction_path, _is_symlink_or_junction = _fs._is_junction_path, _fs._is_symlink_or_junction
_make_writable, atomic_write_json, scrub_windows_paths = (
    _fs._make_writable, _fs.atomic_write_json, _fs.scrub_windows_paths,
)
MAX_ZIP_COMPRESSION_RATIO, MAX_ZIP_FILES = _ia.MAX_ZIP_COMPRESSION_RATIO, _ia.MAX_ZIP_FILES
MAX_ZIP_UNCOMPRESSED_BYTES, MAX_ZIP_UPLOAD_BYTES = (
    _ia.MAX_ZIP_UNCOMPRESSED_BYTES, _ia.MAX_ZIP_UPLOAD_BYTES,
)
InstalledModRecord = _ia.InstalledModRecord
_atomic_restore_backup_file, _backup_existing_target = (
    _ia._atomic_restore_backup_file, _ia._backup_existing_target,
)
_clean_short_tag, _cleanup_backup_dir_quiet = _ia._clean_short_tag, _ia._cleanup_backup_dir_quiet
_copy_regular_tree_safe, _extract_leaf_label = _ia._copy_regular_tree_safe, _ia._extract_leaf_label
_open_verified_zip_handle, _prevalidate_rollback_entries = (
    _ia._open_verified_zip_handle, _ia._prevalidate_rollback_entries,
)
_read_manifest_dict, _rollback_changes = _ia._read_manifest_dict, _ia._rollback_changes
_snapshot_installed_mod_files, _try_rollback_changes = (
    _ia._snapshot_installed_mod_files, _ia._try_rollback_changes,
)
_write_member_bounded, inspect_zip_members = _ia._write_member_bounded, _ia.inspect_zip_members
ModHealthStatus = _ih.ModHealthStatus
_check_backup_files_intact, _count_missing_installed_files = (
    _ih._check_backup_files_intact, _ih._count_missing_installed_files,
)
_parse_health_manifest_fields, _resolve_health_readiness = (
    _ih._parse_health_manifest_fields, _ih._resolve_health_readiness,
)
_ALLOWED_PF_GAME_LIBRARY_SUBPATHS = _ip._ALLOWED_PF_GAME_LIBRARY_SUBPATHS
_BLOCKED_ZIP_EXTENSIONS, _WIN_ILLEGAL_ZIP_CHARS = (
    _ip._BLOCKED_ZIP_EXTENSIONS, _ip._WIN_ILLEGAL_ZIP_CHARS,
)
_get_exact_blocked_roots, _get_program_files_roots, _get_protected_roots = (
    _ip._get_exact_blocked_roots, _ip._get_program_files_roots, _ip._get_protected_roots,
)
_is_allowed_pf_game_subdir, _normalize_for_compare = (
    _ip._is_allowed_pf_game_subdir, _ip._normalize_for_compare,
)
_prune_empty_parents, _resolve_within_root = _ip._prune_empty_parents, _ip._resolve_within_root
_safe_child_dir, _safe_rmtree = _ip._safe_child_dir, _ip._safe_rmtree
_validate_zip_member_relpath, validate_safe_game_dir = (
    _ip._validate_zip_member_relpath, _ip.validate_safe_game_dir,
)

_LOGGER = logging.getLogger(__name__)


class ModInstaller:
    """Stages local .zip drop-ins and installs/rolls back mods with automatic file backups."""

    def __init__(
        self, *, staging_root: pathlib.Path | None = None,
        backup_root: pathlib.Path | None = None,
        max_uncompressed_bytes: int = MAX_ZIP_UNCOMPRESSED_BYTES,
    ) -> None:
        self._staging_root = (staging_root or default_mods_staging_dir()).resolve()
        self._backup_root = (backup_root or default_mods_backup_dir()).resolve()
        self._max_uncompressed_bytes = _ip._validate_max_uncompressed_bytes(max_uncompressed_bytes)
        self._lock, self._bundle_lock = threading.Lock(), threading.Lock()
        self._update_locks: weakref.WeakValueDictionary[str, CrossLoopAsyncGate] = (
            weakref.WeakValueDictionary()
        )
        self._active_update_tokens: dict[str, str] = {}
        self._aborted_update_tokens: set[str] = set()
        self._committed_update_tokens: set[str] = set()
        _itx.recover_orphaned_update_transactions(self)

    @property
    def staging_root(self) -> pathlib.Path: return self._staging_root
    @property
    def backup_root(self) -> pathlib.Path: return self._backup_root

    def recover_orphaned_updates(self) -> list[str]:
        """Sweep and recover any orphaned .update_tx_* crash directories."""
        return _itx.recover_orphaned_update_transactions(self)

    def _copy_staged_zip_atomic(
        self, safe_id: str, safe_name: str, raw_bytes: bytes
    ) -> StagedModRecord:
        with self._lock, get_mod_stage_lock(safe_id):
            tok = self._active_update_tokens.get(safe_id.casefold())
            if tok is not None and not _itx.is_active_download_tx_context(safe_id, tok):
                raise RuntimeError(f"Mod {safe_id!r} update is currently in progress")
            return _ia._copy_staged_zip_atomic_impl(
                self._staging_root, safe_id, safe_name, raw_bytes
            )

    def stage_local_zip(
        self, mod_id: str, filename: str, raw_bytes: bytes
    ) -> StagedModRecord:
        """Validate and stage a user-supplied local .zip drop-in (e.g. from NexusMods)."""
        safe_id = sanitize_mod_id(mod_id)
        if not raw_bytes or len(raw_bytes) > MAX_ZIP_UPLOAD_BYTES:
            raise ValueError("ZIP upload is empty or exceeds size cap")
        safe_name = sanitize_filename(filename)
        if not safe_name.lower().endswith(".zip"):
            raise ValueError("Only .zip archives are accepted for local Mod Hub drop-in")
        with zipfile.ZipFile(io.BytesIO(raw_bytes), "r") as zf:
            members = inspect_zip_members(
                zf, self._staging_root, max_uncompressed_bytes=self._max_uncompressed_bytes
            )
            self._verify_zip_stream_bounds(zf, members)
        return self._copy_staged_zip_atomic(safe_id, safe_name, raw_bytes)

    def _resolve_manifest_staged_zip(
        self, mod_dir: pathlib.Path, safe_id: str
    ) -> tuple[pathlib.Path | None, str | None]:
        return _ia._resolve_manifest_staged_zip_impl(mod_dir, safe_id)

    def _resolve_staged_zip_and_sha(self, safe_id: str) -> tuple[pathlib.Path, str | None]:
        mod_dir = _safe_child_dir(self._staging_root, safe_id, "staging")
        staged_path, expected_sha = self._resolve_manifest_staged_zip(mod_dir, safe_id)
        if staged_path is not None:
            return staged_path, expected_sha
        zips = [
            z
            for z in sorted(mod_dir.glob("*.zip"))
            if not _is_symlink_or_junction(z) and z.resolve().parent == mod_dir and z.is_file()
        ]
        if not zips:
            raise FileNotFoundError(f"No staged .zip found for mod {safe_id!r}")
        if len(zips) > 1:
            raise ValueError(
                f"Ambiguous staged .zip archives for mod {safe_id!r} without stage_manifest.json; "
                "re-download or re-stage the mod."
            )
        return zips[0].resolve(), None

    def _find_staged_zip(self, safe_id: str) -> pathlib.Path:
        return self._resolve_staged_zip_and_sha(safe_id)[0]

    def _extract_members_atomic(
        self, zf: zipfile.ZipFile, members: list[tuple[zipfile.ZipInfo, pathlib.Path]],
        target_root: pathlib.Path, backup_files_dir: pathlib.Path,
        created_dirs_out: list[pathlib.Path] | None = None,
        rollback_state: list[bool] | None = None,
    ) -> tuple[list[str], list[str]]:
        return _ia._extract_members_atomic_impl(
            zf, members, target_root, backup_files_dir, self._max_uncompressed_bytes,
            created_dirs_out=created_dirs_out, rollback_state=rollback_state,
        )

    def _read_staged_version(self, safe_id: str) -> str:
        try:
            mod_dir = _safe_child_dir(self._staging_root, safe_id, "staging")
            manifest = mod_dir / "stage_manifest.json"
            if _is_symlink_or_junction(manifest) or not manifest.is_file():
                return ""
            meta = _read_manifest_dict(manifest, f"stage manifest for mod {safe_id!r}")
        except (OSError, ValueError, RecursionError):
            return ""
        return _clean_short_tag(meta.get("version")) or _clean_short_tag(meta.get("release_tag"))

    def _resolve_pinned_expected_sha(
        self, safe_id: str, expected_sha: str | None, expected_zip_sha256: str | None
    ) -> str | None:
        if expected_zip_sha256 is None:
            return expected_sha
        pinned = expected_zip_sha256.strip().lower()
        if expected_sha is not None and not hmac.compare_digest(expected_sha, pinned):
            raise ValueError(f"Staged ZIP SHA-256 mismatch for mod {safe_id!r}")
        return pinned

    def _install_staged_zip_locked(
        self, safe_id: str, target_game_dir: pathlib.Path, *, version: str | None = None,
        game_id: str = "", expected_zip_sha256: str | None = None,
        _update_tx_token: str | None = None,
    ) -> InstalledModRecord:
        self._check_install_tx_locked(safe_id, _update_tx_token)
        target_root = validate_safe_game_dir(
            target_game_dir, extra_blocked_roots=(self._staging_root, self._backup_root)
        )
        zip_path, raw_sha = self._resolve_staged_zip_and_sha(safe_id)
        expected_sha = self._resolve_pinned_expected_sha(safe_id, raw_sha, expected_zip_sha256)
        ver = self._read_staged_version(safe_id) if version is None else _clean_short_tag(version)
        with _open_verified_zip_handle(zip_path, expected_sha, safe_id) as (zip_fh, zip_sha):
            backup_dir = _safe_child_dir(self._backup_root, safe_id, "backup")
            bkp_files = backup_dir / "files"
            manifest_path = backup_dir / "install_manifest.json"
            preserved, pending_path, prior_created = _io.prepare_install_backup_dir_locked(
                safe_id, target_root, zip_fh, backup_dir, bkp_files, manifest_path,
                max_uncompressed_bytes=self._max_uncompressed_bytes, inspect_fn=inspect_zip_members,
                collect_preserved_fn=_ia._collect_preserved_backup_rels,
                is_sym=_is_symlink_or_junction, rmtree_fn=_safe_rmtree,
                write_json=atomic_write_json, read_manifest_fn=_read_manifest_dict,
            )
            rec = self._run_install_transaction(
                safe_id, zip_fh, zip_sha, target_root, backup_dir, bkp_files,
                manifest_path, version=ver, game_id=_clean_short_tag(game_id),
                preserved_backups=preserved, prior_created_files=prior_created,
            )
            if not _is_symlink_or_junction(pending_path) and pending_path.is_file():
                with contextlib.suppress(OSError):
                    _make_writable(pending_path)
                    pending_path.unlink()
            self._commit_install_tx_locked(safe_id, _update_tx_token)
            return rec

    def _install_staged_zip_if_absent(
        self, mod_id: str, target_game_dir: pathlib.Path, *, game_id: str = ""
    ) -> InstalledModRecord | None:
        safe_id = sanitize_mod_id(mod_id)
        with self._lock, get_mod_stage_lock(safe_id):
            bkp_dir = _safe_child_dir(self._backup_root, safe_id, "backup")
            if _ii.is_mod_already_installed_locked(
                safe_id, bkp_dir / "install_manifest.json",
                _ia._list_installed_manifests_impl(self._backup_root),
            ):
                return None
            return self._install_staged_zip_locked(safe_id, target_game_dir, game_id=game_id)

    def install_staged_zip(
        self, mod_id: str, target_game_dir: pathlib.Path, *, version: str | None = None,
        game_id: str = "", expected_zip_sha256: str | None = None,
        _update_tx_token: str | None = None,
    ) -> InstalledModRecord:
        """Extract a staged .zip into target_game_dir with full backup & atomic rollback."""
        safe_id = sanitize_mod_id(mod_id)
        with self._lock, get_mod_stage_lock(safe_id):
            return self._install_staged_zip_locked(
                safe_id, target_game_dir, version=version, game_id=game_id,
                expected_zip_sha256=expected_zip_sha256, _update_tx_token=_update_tx_token,
            )

    def _write_install_manifest(
        self, safe_id: str, target_root: pathlib.Path, zip_sha: str,
        created: list[str], backed_up: list[str], backup_dir: pathlib.Path,
        manifest_path: pathlib.Path, *, version: str = "", game_id: str = "",
        file_hashes: Mapping[str, str] | None = None,
    ) -> InstalledModRecord:
        return _ia._write_install_manifest_impl(
            safe_id, target_root, zip_sha, created, backed_up, backup_dir, manifest_path,
            version=version, game_id=game_id, file_hashes=file_hashes,
        )

    def _run_install_transaction(
        self, safe_id: str, zip_source: BinaryIO | pathlib.Path, zip_sha: str,
        target_root: pathlib.Path, backup_dir: pathlib.Path, backup_files_dir: pathlib.Path,
        manifest_path: pathlib.Path, *, version: str = "", game_id: str = "",
        preserved_backups: dict[str, pathlib.Path] | None = None,
        prior_created_files: dict[str, pathlib.Path] | None = None,
    ) -> InstalledModRecord:
        return _ia._run_install_transaction_impl(
            safe_id, zip_source, zip_sha, target_root, backup_dir, backup_files_dir,
            manifest_path, self._max_uncompressed_bytes, version=version, game_id=game_id,
            preserved_backups=preserved_backups, prior_created_files=prior_created_files,
        )

    def _parse_uninstall_manifest(
        self, manifest_path: pathlib.Path, safe_id: str
    ) -> tuple[pathlib.Path, list[str], list[str]]:
        return _ia._parse_uninstall_manifest_impl(
            manifest_path, safe_id, self._staging_root, self._backup_root
        )

    def uninstall_mod(self, mod_id: str, *, force: bool = False) -> dict[str, object]:
        """1-click rollback: remove created files and restore backed-up originals."""
        safe_id = sanitize_mod_id(mod_id)
        with self._lock, get_mod_stage_lock(safe_id):
            backup_dir = _safe_child_dir(self._backup_root, safe_id, "backup")
            manifest_path = backup_dir / "install_manifest.json"
            if _is_symlink_or_junction(manifest_path):
                raise ValueError(f"Refusing symlink/junction install manifest for mod {safe_id!r}")
            if not manifest_path.is_file():
                tok = self._active_update_tokens.pop(safe_id.casefold(), None)
                if tok is not None:
                    self._aborted_update_tokens.add(tok)
                    return {"mod_id": safe_id, "removed_files": 0, "restored_files": 0}
                raise FileNotFoundError(f"No install manifest found for mod {safe_id!r}")
            mf_data = _read_manifest_dict(manifest_path, f"install manifest for mod {safe_id!r}")
            target_root, created_raw, backed_up_raw = self._parse_uninstall_manifest(
                manifest_path, safe_id
            )
            plan = _io.plan_overlapping_uninstall_locked(
                self._backup_root, safe_id, backup_dir, target_root,
                created_raw, backed_up_raw, _ia._manifest_order_key(mf_data, safe_id),
                installed_manifests=_ia._list_installed_manifests_impl(self._backup_root),
                prevalidate_fn=_prevalidate_rollback_entries, is_sym=_is_symlink_or_junction,
            )
            _ii.assert_no_backup_restore_drift(
                safe_id, target_root, plan.direct_backed_up, mf_data,
                max_files=MAX_ZIP_FILES, backup_files_dir=backup_dir / "files", force=force,
            )
            removed_count, restored_count = _rollback_changes(
                target_root, backup_dir / "files", plan.direct_created, plan.direct_backed_up,
                require_backups=True,
            )
            _io.commit_overlapping_uninstall_plan(
                plan, backup_copy_fn=_backup_existing_target,
                write_json=atomic_write_json, is_sym=_is_symlink_or_junction,
            )
            _safe_rmtree(backup_dir)
            tok = self._active_update_tokens.pop(safe_id.casefold(), None)
            if tok is not None:
                self._aborted_update_tokens.add(tok)
            return {
                "mod_id": safe_id, "removed_files": removed_count, "restored_files": restored_count
            }

    def rollback_game_mods(self, game_id: str, *, force: bool = False) -> dict[str, Any]:
        """Roll back all installed mods for a game (Prepare for Online)."""
        return _itx.rollback_game_mods(self, game_id, force=force)

    def install_bundle(
        self, mod_ids: Sequence[str], target_game_dir: pathlib.Path, *, game_id: str = ""
    ) -> list[InstalledModRecord]:
        """Install an ordered bundle of staged mods atomically with full rollback on error."""
        return _itx.install_bundle_atomic(self, mod_ids, target_game_dir, game_id=game_id)

    def list_installed(self) -> list[dict[str, object]]:
        """List all installed mod manifests available for 1-click rollback."""
        return _ia._list_installed_manifests_impl(self._backup_root)

    def verify_installed_health(
        self, mod_id: str | None = None, *, catalog: ModCatalog | None = None,
        direct_hid_yield_games: Sequence[str] = (), dsx_udp_running: bool = False,
    ) -> list[ModHealthStatus]:
        """Verify installed mod files & backups against game-patch wipes (Zero-PII)."""
        hid_set = frozenset(
            g.strip().casefold() for g in direct_hid_yield_games if isinstance(g, str) and g.strip()
        )
        statuses: list[ModHealthStatus] = []
        for sid, bdir in _ih.collect_health_targets(self._backup_root, mod_id):
            with self._lock, get_mod_stage_lock(sid):
                mf = bdir / "install_manifest.json"
                if not _is_symlink_or_junction(mf) and not mf.exists():
                    continue
                statuses.append(_ih.inspect_single_mod_health(
                    sid, bdir, staging_root=self._staging_root, backup_root=self._backup_root,
                    catalog=catalog, direct_hid_games=hid_set, dsx_udp_running=dsx_udp_running,
                ))
        return statuses

    def build_install_plan(
        self, mod_id: str, catalog: ModCatalog, *, installed_ids: Collection[str] | None = None
    ) -> dict[str, Any]:
        """Compute topological dependency install plan for mod_id (Frozen Contract)."""
        if installed_ids is None:
            effective_installed: Collection[str] = tuple(
                str(m["mod_id"]) for m in self.list_installed() if isinstance(m.get("mod_id"), str)
            )
        else:
            effective_installed = installed_ids
        return _ih.build_install_plan(mod_id, catalog, installed_ids=effective_installed)

    def preview_install_overlap(self, mod_id: str, target_dir: pathlib.Path) -> dict[str, Any]:
        """Dry-run inspect staged ZIP for vanilla overwrites & mod overlaps (Zero-PII)."""
        safe_id = sanitize_mod_id(mod_id)
        with self._lock, get_mod_stage_lock(safe_id):
            target_root = validate_safe_game_dir(
                target_dir, extra_blocked_roots=(self._staging_root, self._backup_root)
            )
            zip_path, expected_sha = self._resolve_staged_zip_and_sha(safe_id)
            installed = _io.filter_safe_target_manifests(self.list_installed())
            with _open_verified_zip_handle(zip_path, expected_sha, safe_id) as (zip_fh, _sha):
                return _ih.preview_install_overlap_from_zip(
                    safe_id, zip_fh, target_root, installed,
                    max_uncompressed_bytes=self._max_uncompressed_bytes,
                )

    def _validate_update_manifest(
        self, safe_id: str, target_game_dir: pathlib.Path | None
    ) -> tuple[pathlib.Path, pathlib.Path, list[str], list[str], str]:
        return _itx.validate_update_manifest_locked(self, safe_id, target_game_dir)

    @staticmethod
    def _assert_auto_updatable(safe_id: str, catalog: ModCatalog | None) -> None:
        _itx.assert_auto_updatable(safe_id, catalog)

    def _snapshot_and_uninstall_for_update(
        self, safe_id: str, target_game_dir: pathlib.Path | None,
        catalog: ModCatalog | None, tx_ctx: Any = None,
    ) -> tuple[pathlib.Path, pathlib.Path, list[str], bool, str, str]:
        return _itx.snapshot_and_uninstall_for_update(
            self, safe_id, target_game_dir, catalog, tx_ctx
        )

    def _restore_update_snapshot_locked(
        self, safe_id: str, target_root: pathlib.Path, tx_dir: pathlib.Path,
        snap_rels: Sequence[str], had_staging: bool,
    ) -> None:
        _itx.restore_update_snapshot_locked(
            self, safe_id, target_root, tx_dir, snap_rels, had_staging
        )

    def _restore_update_snapshot(
        self, safe_id: str, target_root: pathlib.Path, tx_dir: pathlib.Path,
        snap_rels: Sequence[str], had_staging: bool, *, tx_token: str | None = None,
    ) -> None:
        with self._lock, get_mod_stage_lock(safe_id):
            if tx_token is not None:
                owns = self._active_update_tokens.get(safe_id.casefold()) == tx_token
                self._pop_update_token_locked(safe_id, tx_token)
                done = self._committed_update_tokens | self._aborted_update_tokens
                if not owns or tx_token in done:
                    return
            self._restore_update_snapshot_locked(
                safe_id, target_root, tx_dir, snap_rels, had_staging
            )

    def _try_restore_locked(
        self, safe_id: str, target_root: pathlib.Path, tx_dir: pathlib.Path,
        snap_rels: Sequence[str], had_staging: bool,
    ) -> bool:
        try:
            self._restore_update_snapshot_locked(
                safe_id, target_root, tx_dir, snap_rels, had_staging
            )
            return True
        except (OSError, ValueError) as rb_exc:
            _LOGGER.error(  # noqa: TRY400
                "Update rollback failed for %s: %s", safe_id, scrub_windows_paths(str(rb_exc))
            )
            return False

    def _try_restore_update_snapshot(
        self, safe_id: str, target_root: pathlib.Path, tx_dir: pathlib.Path,
        snap_rels: Sequence[str], had_staging: bool, *, tx_token: str | None = None,
        cleanup_tx_dir: bool = False,
    ) -> bool:
        restored_ok = False
        try:
            self._restore_update_snapshot(
                safe_id, target_root, tx_dir, snap_rels, had_staging, tx_token=tx_token
            )
            restored_ok = True
            return True
        except (OSError, ValueError) as rb_exc:
            _LOGGER.warning(
                "Update rollback failed for %s: %s", safe_id, scrub_windows_paths(str(rb_exc))
            )
            return False
        finally:
            if cleanup_tx_dir and restored_ok:
                _cleanup_backup_dir_quiet(tx_dir)
            if tx_token is not None:
                self._clear_update_tx_state(safe_id, tx_token)

    def _pop_update_token_locked(self, safe_id: str, tx_token: str) -> None:
        key = safe_id.casefold()
        if self._active_update_tokens.get(key) == tx_token:
            self._active_update_tokens.pop(key, None)

    def _check_install_tx_locked(self, safe_id: str, tx_token: str | None) -> None:
        key = safe_id.casefold()
        if tx_token is None:
            if key in self._active_update_tokens:
                raise RuntimeError(f"Mod {safe_id!r} update is currently in progress")
            return
        if tx_token in self._aborted_update_tokens:
            raise FileNotFoundError(f"Mod {safe_id!r} was uninstalled during update")
        if self._active_update_tokens.get(key) != tx_token:
            raise RuntimeError(f"Update transaction for mod {safe_id!r} is no longer active")

    def _commit_install_tx_locked(self, safe_id: str, tx_token: str | None) -> None:
        if tx_token is not None:
            self._committed_update_tokens.add(tx_token)
            self._pop_update_token_locked(safe_id, tx_token)

    def _uncommit_update_tx(self, tx_token: str, safe_id: str | None = None) -> None:
        with self._lock:
            self._committed_update_tokens.discard(tx_token)
            if safe_id is not None and safe_id.casefold() not in self._active_update_tokens:
                self._active_update_tokens[safe_id.casefold()] = tx_token

    def _clear_update_tx_state(self, safe_id: str, tx_token: str) -> None:
        with self._lock:
            self._pop_update_token_locked(safe_id, tx_token)
            self._aborted_update_tokens.discard(tx_token)
            self._committed_update_tokens.discard(tx_token)

    def _get_update_lock(self, safe_id: str) -> CrossLoopAsyncGate:
        key = safe_id.casefold()
        with self._lock:
            lock = self._update_locks.get(key)
            if lock is None:
                lock = CrossLoopAsyncGate()
                self._update_locks[key] = lock
            return lock

    async def _shielded_restore_update(
        self, safe_id: str, target_root: pathlib.Path, tx_dir: pathlib.Path,
        snap_rels: Sequence[str], had_staging: bool, *, tx_token: str | None = None,
        cleanup_tx_dir: bool = False, tx_ctx: Any = None,
    ) -> bool:
        if tx_ctx is not None:
            tx_ctx.cleanup_delegated = True
        fut = asyncio.ensure_future(asyncio.to_thread(
            self._try_restore_update_snapshot, safe_id, target_root, tx_dir,
            snap_rels, had_staging, tx_token=tx_token, cleanup_tx_dir=cleanup_tx_dir,
        ))
        try:
            return await asyncio.shield(fut)
        except asyncio.CancelledError:
            await _itx._drain_future(fut)
            raise
        except Exception:
            await _itx._drain_future(fut)
            return False

    def _verify_zip_stream_bounds(
        self, zf: zipfile.ZipFile, members: Sequence[tuple[zipfile.ZipInfo, pathlib.Path]]
    ) -> None:
        _ia._verify_zip_stream_bounds(zf, members, self._max_uncompressed_bytes)

    def _prevalidate_staged_zip_for_reinstall(
        self, safe_id: str, game_dir: pathlib.Path,
        expected_zip_sha256: str | None, catalog: ModCatalog | None,
    ) -> str:
        return _itx.prevalidate_staged_zip_for_reinstall(
            self, safe_id, game_dir, expected_zip_sha256, catalog
        )

    async def atomic_update_mod(
        self, mod_id: str, downloader: ModDownloader, *, nexus_api_key: str | None = None,
        target_game_dir: pathlib.Path | None = None, game_id: str = "",
        catalog: ModCatalog | None = None,
    ) -> InstalledModRecord:
        """Atomically update an installed .zip mod (download-first + verify -> swap)."""
        return await _itx.execute_atomic_update_mod(
            self, mod_id, downloader, nexus_api_key=nexus_api_key,
            target_game_dir=target_game_dir, game_id=game_id, catalog=catalog,
        )

    async def atomic_reinstall_staged_zip(
        self, mod_id: str, game_dir: pathlib.Path, *, version: str | None = None,
        game_id: str = "", expected_zip_sha256: str | None = None,
        catalog: ModCatalog | None = None,
    ) -> InstalledModRecord:
        """Atomically reinstall or update an installed mod from a staged .zip with rollback."""
        return await _itx.execute_atomic_reinstall_staged_zip(
            self, mod_id, game_dir, version=version, game_id=game_id,
            expected_zip_sha256=expected_zip_sha256, catalog=catalog,
        )

    update_installed_mod = atomic_update_mod


__all__ = [
    "DEFAULT_MAX_DOWNLOAD_BYTES", "MAX_ZIP_COMPRESSION_RATIO", "MAX_ZIP_FILES",
    "MAX_ZIP_UNCOMPRESSED_BYTES", "MAX_ZIP_UPLOAD_BYTES", "_ALLOWED_PF_GAME_LIBRARY_SUBPATHS",
    "_BLOCKED_ZIP_EXTENSIONS", "_IO_REPARSE_TAG_MOUNT_POINT", "_WIN_ILLEGAL_ZIP_CHARS",
    "InstalledModRecord", "ModHealthStatus", "ModInstaller", "_atomic_restore_backup_file",
    "_backup_existing_target", "_check_backup_files_intact", "_clean_short_tag",
    "_cleanup_backup_dir_quiet", "_copy_regular_tree_safe", "_count_missing_installed_files",
    "_extract_leaf_label", "_get_exact_blocked_roots", "_get_program_files_roots",
    "_get_protected_roots", "_is_allowed_pf_game_subdir", "_is_junction_path",
    "_is_symlink_or_junction", "_normalize_for_compare", "_open_verified_zip_handle",
    "_parse_health_manifest_fields", "_prevalidate_rollback_entries", "_prune_empty_parents",
    "_read_manifest_dict", "_resolve_health_readiness", "_resolve_within_root",
    "_rollback_changes", "_safe_rmtree", "_snapshot_installed_mod_files",
    "_try_rollback_changes", "_validate_zip_member_relpath", "_write_member_bounded",
    "atomic_write_json", "inspect_zip_members", "validate_safe_game_dir",
]
