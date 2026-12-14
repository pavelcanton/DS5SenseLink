"""Hypothesis stateful & property-based tests for CatalogManager, Scanner & Mod Planner."""

from __future__ import annotations

import asyncio
import json
import pathlib
import tempfile
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from hypothesis.stateful import RuleBasedStateMachine, invariant, rule

from dualsense_bridge.core.catalog_sync import (
    _DEPRECATED_SYNCED_MOD_IDS,
    BUNDLED_CATALOG_REVISION,
    CatalogManager,
    add_user_scan_dir,
    load_user_scan_dirs,
    remove_user_scan_dir,
)
from dualsense_bridge.core.game_detector import GameMetadata
from dualsense_bridge.core.game_scanner import scan_custom_dirs
from dualsense_bridge.data import load_json_resource
from dualsense_bridge.mods.catalog import ModCatalog, ModCatalogEntry
from dualsense_bridge.mods.installer import ModInstaller

_BUNDLED_GAMES_RAW: list[dict[str, Any]] = list(load_json_resource("games_catalog.json"))
_BUNDLED_MODS_RAW: list[dict[str, Any]] = list(load_json_resource("mods_catalog.json"))
_BUNDLED_GUIDE_RAW: dict[str, Any] = dict(load_json_resource("buyers_guide.json"))


def _make_user_game_payload(slot: int, rev: int) -> dict[str, Any]:
    return {
        "id": f"hyp_game_{slot}",
        "title": f"Hyp Game {slot} r{rev}",
        "exe_names": [f"HypGame{slot}.exe"],
        "profile_id": "default",
        "category": "Action",
        "native_dualsense_usb": False,
        "native_dualsense_bt": False,
        "passthrough_mode": "profile",
        "notes": f"rev {rev}",
    }


def _make_dag_mod(mod_id: str, requires: tuple[str, ...]) -> ModCatalogEntry:
    return ModCatalogEntry.model_validate(
        {
            "id": mod_id,
            "name": f"DAG Mod {mod_id}",
            "tier": "github_release",
            "category": "Game Mod",
            "games": ["rdr2"],
            "repo": f"owner/{mod_id}",
            "version": "v1.0.0",
            "license": "MIT",
            "stars": 1,
            "trust": "community",
            "bridge_mode": "dsx_udp",
            "asset_type": "zip",
            "release_api_url": f"https://api.github.com/repos/owner/{mod_id}/releases/tags/v1.0.0",
            "page_url": f"https://github.com/owner/{mod_id}/releases/tag/v1.0.0",
            "requires": list(requires),
            "notes": "DAG fuzz entry",
        }
    )


class CatalogManagerStateMachine(RuleBasedStateMachine):
    """Stateful model verifying CJ-13, CJ-16, CJ-21 invariants across arbitrary sequences."""

    def __init__(self) -> None:
        super().__init__()
        self._tmp = tempfile.TemporaryDirectory(prefix="dsb_hyp_cat_")
        self._root = pathlib.Path(self._tmp.name)
        self._cat_dir = self._root / "catalogs"
        self._cat_dir.mkdir(parents=True)
        self._drives_root = self._root / "drives"
        self._drives_root.mkdir(parents=True)

        self._remote_rev: int | None = BUNDLED_CATALOG_REVISION
        self._remote_poison = False
        self._mgr = self._build_manager()

        self._expected_user_games: dict[str, dict[str, Any]] = {}
        self._expected_rev: int = BUNDLED_CATALOG_REVISION
        self._persisted_drives: set[int] = set()
        self._unplugged_drives: set[int] = set()
        self._edit_seq = 0

    def _build_manager(self) -> CatalogManager:
        async def _fetch(url: str, _mb: int) -> bytes:
            if url.endswith("games_catalog.json"):
                g_rows = _BUNDLED_GAMES_RAW if not self._remote_poison else [
                    {**g, "recommended_mods": ["nexus_cp2077_11463", "dangling_fake_mod"]}
                    if g["id"] == "cyberpunk_2077"
                    else g
                    for g in _BUNDLED_GAMES_RAW
                ]
                if self._remote_rev is not None:
                    return json.dumps(
                        {"catalog_revision": self._remote_rev, "games": g_rows}
                    ).encode("utf-8")
                return json.dumps(g_rows).encode("utf-8")
            if url.endswith("mods_catalog.json"):
                if self._remote_rev is not None:
                    return json.dumps(
                        {"catalog_revision": self._remote_rev, "mods": _BUNDLED_MODS_RAW}
                    ).encode("utf-8")
                return json.dumps(_BUNDLED_MODS_RAW).encode("utf-8")
            guide = dict(_BUNDLED_GUIDE_RAW)
            if self._remote_rev is not None:
                guide["catalog_revision"] = self._remote_rev
            return json.dumps(guide).encode("utf-8")

        return CatalogManager(catalogs_dir=self._cat_dir, fetcher=_fetch)

    def _drive_path(self, slot: int) -> pathlib.Path:
        return self._drives_root / f"Drive_{slot}"

    def teardown(self) -> None:
        self._tmp.cleanup()

    @rule(slot=st.integers(min_value=0, max_value=4))
    def upsert_user_game(self, slot: int) -> None:
        self._edit_seq += 1
        payload = _make_user_game_payload(slot, self._edit_seq)
        self._mgr.upsert_user_game(payload)
        self._expected_user_games[payload["id"]] = payload

    @rule(slot=st.integers(min_value=0, max_value=4))
    def delete_user_game(self, slot: int) -> None:
        gid = f"hyp_game_{slot}"
        if gid in self._expected_user_games:
            self._mgr.delete_user_game(gid)
            del self._expected_user_games[gid]
        else:
            with pytest.raises(KeyError):
                self._mgr.delete_user_game(gid)

    @rule()
    def inject_corrupt_user_entry_and_reload(self) -> None:
        ufile = self._cat_dir / "user_games.json"
        existing: list[Any] = (
            json.loads(ufile.read_text(encoding="utf-8")) if ufile.exists() else []
        )
        existing.append({"id": "../corrupt", "title": "Bad", "exe_names": ["../bad.exe"]})
        ufile.write_text(json.dumps(existing), encoding="utf-8")
        self._mgr = self._build_manager()

    @rule(delta=st.integers(min_value=1, max_value=20))
    def sync_older_revision(self, delta: int) -> None:
        self._remote_rev = max(1, self._expected_rev - delta)
        self._remote_poison = True
        res = asyncio.run(self._mgr.sync_from_github())
        assert res["persisted"] is False
        assert res["skipped_stale"] is True

    @rule(delta=st.integers(min_value=0, max_value=10), poison=st.booleans())
    def sync_newer_revision(self, delta: int, poison: bool) -> None:
        target_rev = self._expected_rev + delta
        self._remote_rev = target_rev
        self._remote_poison = poison
        res = asyncio.run(self._mgr.sync_from_github())
        assert res["persisted"] is True
        assert res["skipped_stale"] is False
        self._expected_rev = target_rev

    @rule()
    def reset_synced(self) -> None:
        self._mgr.reset_synced()
        self._expected_rev = BUNDLED_CATALOG_REVISION

    @rule(slot=st.integers(min_value=0, max_value=3))
    def add_scan_dir(self, slot: int) -> None:
        if slot in self._unplugged_drives:
            return
        d = self._drive_path(slot)
        d.mkdir(exist_ok=True)
        add_user_scan_dir(d, data_dir=self._cat_dir)
        self._persisted_drives.add(slot)

    @rule(slot=st.integers(min_value=0, max_value=3))
    def remove_scan_dir(self, slot: int) -> None:
        d = self._drive_path(slot)
        if slot in self._persisted_drives:
            remove_user_scan_dir(d, data_dir=self._cat_dir)
            self._persisted_drives.discard(slot)
        else:
            with pytest.raises(KeyError):
                remove_user_scan_dir(d, data_dir=self._cat_dir)

    @rule(slot=st.integers(min_value=0, max_value=3))
    def unplug_drive(self, slot: int) -> None:
        d = self._drive_path(slot)
        if d.exists():
            d.rmdir()
        self._unplugged_drives.add(slot)

    @rule(slot=st.integers(min_value=0, max_value=3))
    def replug_drive(self, slot: int) -> None:
        d = self._drive_path(slot)
        d.mkdir(exist_ok=True)
        self._unplugged_drives.discard(slot)

    @invariant()
    def check_catalog_and_scan_dir_invariants(self) -> None:
        # 1. All valid user games survive corruption & restarts intact
        merged_by_id = {g.game_id: g for g in self._mgr.games}
        for gid, payload in self._expected_user_games.items():
            assert gid in merged_by_id
            assert merged_by_id[gid].title == payload["title"]

        # 2. Monotonic catalog_revision matches model
        assert self._mgr.get_status()["catalog_revision"] == self._expected_rev

        # 3. Zero deprecated or dangling mod IDs in any merged game's recommended_mods
        valid_mod_ids = {m.id for m in self._mgr.mods}
        for game in self._mgr.games:
            for mid in game.recommended_mods:
                assert mid.casefold() not in _DEPRECATED_SYNCED_MOD_IDS
                assert mid in valid_mod_ids

        # 4. Persisted offline drives survive add/remove of other dirs and reappear on replug
        all_persisted = {
            pathlib.Path(p).name
            for p in load_user_scan_dirs(data_dir=self._cat_dir, include_offline=True)
        }
        mounted_persisted = {
            pathlib.Path(p).name
            for p in load_user_scan_dirs(data_dir=self._cat_dir, include_offline=False)
        }
        expected_all = {f"Drive_{s}" for s in self._persisted_drives}
        expected_mounted = {
            f"Drive_{s}" for s in self._persisted_drives if s not in self._unplugged_drives
        }
        assert all_persisted == expected_all
        assert mounted_persisted == expected_mounted


TestCatalogManagerStateful = CatalogManagerStateMachine.TestCase
TestCatalogManagerStateful.settings = settings(
    max_examples=40, stateful_step_count=20, derandomize=True, deadline=None
)


@pytest.mark.unit
@given(
    layout=st.sampled_from(
        [
            ("GameRoot",),
            ("GameRoot", "bin", "x64"),
            ("GameRoot", "ProjectA", "Binaries", "Win64"),
            ("ActionCategory", "GameRoot"),
            ("ActionCategory", "GameRoot", "ProjectB", "Binaries", "Win64"),
        ]
    ),
    dummy_assets=st.integers(min_value=0, max_value=15),
)
@settings(max_examples=40, derandomize=True, deadline=None)
def test_hypothesis_custom_scanner_root_resolution_and_containment(
    layout: tuple[str, ...], dummy_assets: int
) -> None:
    """Property oracle: custom UE/nested scan never escapes scan_root or returns binary tails."""
    synthetic_game = GameMetadata(
        game_id="hyp_ue_title",
        title="Hyp UE Title",
        exe_names=("HypUE-Win64-Shipping.exe",),
        profile_id="default",
        category="Action",
        native_dualsense_usb=False,
        native_dualsense_bt=False,
        notes="Synthetic UE fuzz game",
    )
    with tempfile.TemporaryDirectory(prefix="dsb_hyp_scan_") as td:
        scan_root = pathlib.Path(td) / "Library"
        scan_root.mkdir()
        for idx in range(dummy_assets):
            (scan_root / "Noise" / "Content" / "Paks" / f"p_{idx}").mkdir(parents=True)
        exe_dir = scan_root.joinpath(*layout)
        exe_dir.mkdir(parents=True)
        if "Binaries" in layout:
            (scan_root.joinpath(*layout[: layout.index("GameRoot") + 1]) / "Engine").mkdir(
                exist_ok=True
            )
        (exe_dir / "HypUE-Win64-Shipping.exe").write_bytes(b"MZ")

        found = scan_custom_dirs([scan_root], catalog=(synthetic_game,))
        assert len(found) == 1
        resolved_install = pathlib.Path(found[0].install_dir).resolve()
        resolved_root = scan_root.resolve()
        assert resolved_install.is_relative_to(resolved_root)
        assert resolved_install.name == "GameRoot"
        pub = found[0].to_public_dict()
        assert pub["install_label"] == "GameRoot"
        assert "install_dir" not in pub


@pytest.mark.unit
@given(
    n_nodes=st.integers(min_value=2, max_value=7),
    edge_bits=st.lists(st.booleans(), min_size=28, max_size=28),
    installed_mask=st.lists(st.booleans(), min_size=7, max_size=7),
)
@settings(max_examples=80, derandomize=True, deadline=None)
def test_hypothesis_mod_plan_dag_topological_and_cycle_invariants(
    n_nodes: int, edge_bits: list[bool], installed_mask: list[bool]
) -> None:
    """Property oracle: build_install_plan produces valid topo order on any DAG & rejects cycles."""
    # Build upper-triangular DAG: node i can depend only on nodes j < i (guaranteed acyclic)
    bit_idx = 0
    reqs_by_i: dict[int, tuple[str, ...]] = {}
    for i in range(n_nodes):
        deps: list[str] = []
        for j in range(i):
            if edge_bits[bit_idx]:
                deps.append(f"m_{j}")
            bit_idx += 1
        reqs_by_i[i] = tuple(deps)
    # Connect final target node (n_nodes - 1) directly or transitively
    entries = [_make_dag_mod(f"m_{i}", reqs_by_i[i]) for i in range(n_nodes)]
    cat = ModCatalog(entries)
    installed_ids = [f"m_{i}" for i in range(n_nodes - 1) if installed_mask[i]]
    target_id = f"m_{n_nodes - 1}"

    with tempfile.TemporaryDirectory(prefix="dsb_hyp_plan_") as td:
        inst = ModInstaller(staging_root=pathlib.Path(td) / "s", backup_root=pathlib.Path(td) / "b")
        plan = inst.build_install_plan(target_id, cat, installed_ids=installed_ids)
        steps = plan["ordered_steps"]
        step_ids = [s["mod_id"] for s in steps]
        assert len(step_ids) == len(set(step_ids))
        assert step_ids[-1] == target_id
        pos = {mid: idx for idx, mid in enumerate(step_ids)}
        for step in steps:
            for dep in step["requires"]:
                assert pos[dep] < pos[step["mod_id"]]
        expected_missing = [
            s["mod_id"] for s in steps if not s["is_target"] and not s["already_installed"]
        ]
        assert plan["missing_dependencies"] == expected_missing

        # Inject a back-edge creating a cycle (m_0 -> target_id) whenever m_0 is reachable
        if "m_0" in pos:
            cyc_entries = [
                _make_dag_mod("m_0", (target_id,)),
                *entries[1:],
            ]
            with pytest.raises(ValueError, match="Cyclic mod dependency"):
                inst.build_install_plan(target_id, ModCatalog(cyc_entries))
