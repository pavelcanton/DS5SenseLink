//! Read-only 9-launcher game installation scanner (Steam, Epic, GOG, EA/Origin, Ubisoft,
//! Battle.net, Rockstar, Xbox/ModifiableWindowsApps, Playnite/Custom dirs depth <= 3).

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use ds5_safety::reparse::refuse_symlink_or_reparse;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::catalog::CatalogGame;

const MAX_CUSTOM_SCAN_DEPTH: usize = 3;
const MAX_DIRS_PER_SCAN: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedGameInstall {
    pub game_id: String,
    pub title: String,
    pub launcher: String,
    pub install_dir: PathBuf,
    pub matched_exe: String,
}

/// Scans standard Windows game launcher directories plus optional custom directories (depth <= 3)
/// strictly read-only, refusing any symlink or NTFS junction.
pub fn scan_installed_games(
    catalog: &[CatalogGame],
    custom_dirs: &[PathBuf],
) -> Vec<DetectedGameInstall> {
    let mut candidate_roots: Vec<(&'static str, PathBuf)> = Vec::new();

    // 1. Steam library roots (including libraryfolders.vdf)
    for steam_root in default_steam_roots() {
        for lib in parse_steam_library_folders(&steam_root) {
            candidate_roots.push(("Steam", lib.join("steamapps").join("common")));
        }
    }

    // 2. Epic Games LauncherInstalled.dat + common roots
    for epic_dir in parse_epic_installed_dirs() {
        candidate_roots.push(("Epic Games", epic_dir));
    }

    // 3..8. Standard Windows launcher folders (GOG, EA/Origin, Ubisoft, Battle.net, Rockstar, Xbox)
    let launcher_subpaths: &[(&str, &str)] = &[
        ("Epic Games", r"Epic Games"),
        ("GOG Galaxy", r"GOG Galaxy\Games"),
        ("EA / Origin", r"EA Games"),
        ("EA / Origin", r"Origin Games"),
        ("Ubisoft Connect", r"Ubisoft\Ubisoft Game Launcher\games"),
        ("Battle.net", r"Battle.net"),
        ("Rockstar Games", r"Rockstar Games"),
        ("Xbox / Game Pass", r"ModifiableWindowsApps"),
        ("Xbox / Game Pass", r"XboxGames"),
    ];
    for base in standard_drive_bases() {
        for &(launcher, sub) in launcher_subpaths {
            let dir = base.join(sub);
            if refuse_symlink_or_reparse(&dir).is_ok()
                && fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir())
            {
                candidate_roots.push((launcher, dir));
            }
        }
    }

    // 9. Playnite / Custom user scan directories (bounded depth <= 3)
    let mut found: Vec<DetectedGameInstall> = Vec::new();
    let mut seen_game_dirs: HashSet<(String, String)> = HashSet::new();

    for (launcher, root) in candidate_roots {
        scan_root_for_catalog(
            &root,
            launcher,
            catalog,
            MAX_CUSTOM_SCAN_DEPTH,
            &mut found,
            &mut seen_game_dirs,
        );
    }
    for custom in custom_dirs {
        let raw_custom = custom.to_string_lossy();
        if ds5_safety::paths::has_invalid_windows_path_syntax(&raw_custom) {
            continue;
        }
        let long_custom = ds5_safety::paths::resolve_longest_long_path(custom);
        if refuse_symlink_or_reparse(custom).is_ok()
            && refuse_symlink_or_reparse(&long_custom).is_ok()
            && fs::symlink_metadata(custom).is_ok_and(|m| m.is_dir())
            && !ds5_safety::paths::is_protected_user_dot_dir(custom)
            && !ds5_safety::paths::is_protected_user_dot_dir(&long_custom)
            && !ds5_safety::paths::is_protected_system_dir(custom)
            && !ds5_safety::paths::is_protected_system_dir(&long_custom)
        {
            scan_root_for_catalog(
                custom,
                "Custom",
                catalog,
                MAX_CUSTOM_SCAN_DEPTH,
                &mut found,
                &mut seen_game_dirs,
            );
        }
    }
    found
}

fn default_steam_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    for env_key in ["PROGRAMFILES(X86)", "PROGRAMFILES"] {
        if let Ok(base) = std::env::var(env_key) {
            let p = PathBuf::from(base).join("Steam");
            if refuse_symlink_or_reparse(&p).is_ok()
                && fs::symlink_metadata(&p).is_ok_and(|m| m.is_dir())
            {
                roots.push(p);
            }
        }
    }
    roots
}

fn standard_drive_bases() -> Vec<PathBuf> {
    let mut bases = Vec::new();
    for env_key in ["PROGRAMFILES", "PROGRAMFILES(X86)"] {
        if let Ok(v) = std::env::var(env_key) {
            bases.push(PathBuf::from(v));
        }
    }
    for letter in ['C', 'D', 'E', 'F', 'G'] {
        let root = PathBuf::from(format!("{letter}:\\"));
        if root.is_dir() {
            bases.push(root);
        }
    }
    bases
}

/// Parses Steam `steamapps/libraryfolders.vdf` extracting quoted `"path"` library roots safely.
pub fn parse_steam_library_folders(steam_root: &Path) -> Vec<PathBuf> {
    let mut libs = vec![steam_root.to_path_buf()];
    let vdf = steam_root.join("steamapps").join("libraryfolders.vdf");
    if refuse_symlink_or_reparse(&vdf).is_err()
        || !fs::symlink_metadata(&vdf).is_ok_and(|m| m.is_file())
    {
        return libs;
    }
    let Ok(text) = fs::read_to_string(&vdf) else {
        return libs;
    };
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("\"path\"") {
            let parts: Vec<&str> = rest.split('"').collect();
            if parts.len() >= 2 {
                let raw = parts[1].replace("\\\\", "\\");
                if ds5_safety::paths::has_invalid_windows_path_syntax(&raw) {
                    continue;
                }
                let p = PathBuf::from(raw);
                if refuse_symlink_or_reparse(&p).is_ok()
                    && fs::symlink_metadata(&p).is_ok_and(|m| m.is_dir())
                    && !libs.contains(&p)
                {
                    libs.push(p);
                }
            }
        }
    }
    libs
}

fn parse_epic_installed_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let Ok(prog_data) = std::env::var("PROGRAMDATA") else {
        return dirs;
    };
    let manifest = PathBuf::from(prog_data)
        .join("Epic")
        .join("UnrealEngineLauncher")
        .join("LauncherInstalled.dat");
    if refuse_symlink_or_reparse(&manifest).is_err()
        || !fs::symlink_metadata(&manifest).is_ok_and(|m| m.is_file())
    {
        return dirs;
    }
    let Ok(txt) = fs::read_to_string(&manifest) else {
        return dirs;
    };
    let Ok(val) = serde_json::from_str::<Value>(&txt) else {
        return dirs;
    };
    if let Some(list) = val.get("InstallationList").and_then(Value::as_array) {
        for item in list {
            if let Some(loc) = item.get("InstallLocation").and_then(Value::as_str) {
                if ds5_safety::paths::has_invalid_windows_path_syntax(loc) {
                    continue;
                }
                let p = PathBuf::from(loc);
                if refuse_symlink_or_reparse(&p).is_ok()
                    && fs::symlink_metadata(&p).is_ok_and(|m| m.is_dir())
                {
                    dirs.push(p);
                }
            }
        }
    }
    dirs
}

fn scan_root_for_catalog(
    root: &Path,
    launcher: &str,
    catalog: &[CatalogGame],
    max_depth: usize,
    out: &mut Vec<DetectedGameInstall>,
    seen: &mut HashSet<(String, String)>,
) {
    let mut queue = std::collections::VecDeque::from([(root.to_path_buf(), 0usize)]);
    let mut visited = 0usize;

    while let Some((dir, depth)) = queue.pop_front() {
        if visited >= MAX_DIRS_PER_SCAN || refuse_symlink_or_reparse(&dir).is_err() {
            continue;
        }
        visited += 1;
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        let mut exes_here: Vec<String> = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if refuse_symlink_or_reparse(&path).is_err() {
                continue;
            }
            if path.is_file() {
                if let Some(name) = path.file_name().and_then(|n| n.to_str())
                    && name.to_ascii_lowercase().ends_with(".exe")
                {
                    exes_here.push(name.to_string());
                }
            } else if path.is_dir() && depth < max_depth {
                queue.push_back((path, depth + 1));
            }
        }

        if !exes_here.is_empty() {
            for game in catalog {
                for expected in &game.exe_names {
                    if let Some(matched) =
                        exes_here.iter().find(|e| e.eq_ignore_ascii_case(expected))
                    {
                        let key = (game.id.clone(), dir.to_string_lossy().to_ascii_lowercase());
                        if seen.insert(key) {
                            out.push(DetectedGameInstall {
                                game_id: game.id.clone(),
                                title: game.title.clone(),
                                launcher: launcher.to_string(),
                                install_dir: dir.clone(),
                                matched_exe: matched.clone(),
                            });
                        }
                        break;
                    }
                }
            }
        }
    }
}
