"""Backward-compatible re-export facade for low-level FS & Zero-PII helpers (Layer 3)."""

from __future__ import annotations

from collections.abc import Callable

from dualsense_bridge.doctor._fs_primitives import (
    _FILE_ATTRIBUTE_REPARSE_POINT,
    _FILE_NAME_NORMALIZED,
    _IO_REPARSE_TAG_MOUNT_POINT,
    _LOAD_LIBRARY_SEARCH_SYSTEM32,
    _MAX_FINAL_PATH_CHARS,
    _REPARSE_TAG_NAME_SURROGATE_BIT,
    MAX_MANIFEST_BYTES,
    _get_win32_final_path_fn,
    _has_symlink_or_junction_ancestor,
    _is_junction_path,
    _is_symlink_or_junction,
    _lstat_reparse_state,
    _make_writable,
    _parse_finite_json_float,
    _reject_json_constant,
    _replace_with_retry,
    _strip_win32_extended_prefix,
    _verify_open_handle_path,
    atomic_write_bytes,
    atomic_write_json,
    read_bounded_json_file,
    scrub_url_secrets,
    scrub_windows_paths,
    stage_artifact_commit_atomic,
)

_GET_FINAL_PATH_FN: Callable[..., int] | None = None

__all__ = [
    "MAX_MANIFEST_BYTES",
    "_FILE_ATTRIBUTE_REPARSE_POINT",
    "_FILE_NAME_NORMALIZED",
    "_GET_FINAL_PATH_FN",
    "_IO_REPARSE_TAG_MOUNT_POINT",
    "_LOAD_LIBRARY_SEARCH_SYSTEM32",
    "_MAX_FINAL_PATH_CHARS",
    "_REPARSE_TAG_NAME_SURROGATE_BIT",
    "_get_win32_final_path_fn",
    "_has_symlink_or_junction_ancestor",
    "_is_junction_path",
    "_is_symlink_or_junction",
    "_lstat_reparse_state",
    "_make_writable",
    "_parse_finite_json_float",
    "_reject_json_constant",
    "_replace_with_retry",
    "_strip_win32_extended_prefix",
    "_verify_open_handle_path",
    "atomic_write_bytes",
    "atomic_write_json",
    "read_bounded_json_file",
    "scrub_url_secrets",
    "scrub_windows_paths",
    "stage_artifact_commit_atomic",
]
