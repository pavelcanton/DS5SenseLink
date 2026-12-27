//! Read-only 9-launcher game installation scanner (Steam, Epic, GOG, EA/Origin, Ubisoft,
//! Battle.net, Rockstar, Xbox/ModifiableWindowsApps/XboxGames, Playnite/Custom dirs depth <= 5).

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Component, Path, PathBuf};

use ds5_safety::paths::{
    has_invalid_windows_path_syntax, is_allowed_program_files_game_subpath,
    is_protected_system_dir, is_protected_user_dot_dir, resolve_longest_long_path,
};
use ds5_safety::reparse::{DirScanCache, probe_reparse_surrogate, refuse_symlink_or_reparse};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::catalog::CatalogGame;
use crate::fs_atomic::{normalize_path_key, normalized_prefix_and_segments, read_bounded_utf8_file};

const MAX_LAUNCHER_SCAN_DEPTH: usize = 5;
const MAX_DIRS_PER_SCAN: usize = 1024;
const MAX_ENTRIES_PER_DIR: usize = 4096;
const MAX_SCANNER_MANIFEST_BYTES: usize = 2 * 1024 * 1024;

const ALLOWED_PF_SCAN_PREFIXES: &[&[&str]] = &[
    &["steam"],
    &["epic games"],
    &["gog galaxy", "games"],
    &["ea games"],
    &["origin games"],
    &["ubisoft", "ubisoft game launcher", "games"],
    &["battle.net"],
    &["rockstar games"],
    &["call of duty"],
    &["modifiablewindowsapps"],
    &["xboxgames"],
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScanRootKind {
    LauncherContainer,
    SingleGameRoot,
    CustomRoot,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedGameInstall {
    pub game_id: String,
    pub title: String,
    pub launcher: String,
    pub install_dir: PathBuf,
    pub matched_exe: String,
}

fn is_allowed_pf_scan_dir(long_path: &Path, allow_launcher_root: bool) -> bool {
    if is_allowed_program_files_game_subpath(long_path) {
        return true;
    }
    let (_, segs) = normalized_prefix_and_segments(long_path);
    if segs.len() < 2 || !segs[0].starts_with("program files") {
        return false;
    }
    let after_pf = &segs[1..];
    for prefix in ALLOWED_PF_SCAN_PREFIXES {
        let min_len = if allow_launcher_root {
            prefix.len()
        } else {
            prefix.len() + 1
        };
        if after_pf.len() >= min_len
            && after_pf
                .iter()
                .zip(prefix.iter())
                .all(|(a, b)| a.as_str() == *b)
        {
            return true;
        }
    }
    false
}

fn validate_scan_dir(path: &Path, allow_pf_launcher_root: bool) -> Option<PathBuf> {
    let raw = path.to_string_lossy();
    if has_invalid_windows_path_syntax(&raw) || !path.is_absolute() {
        return None;
    }
    if refuse_symlink_or_reparse(path).is_err() {
        return None;
    }
    let long = resolve_longest_long_path(path);
    if long != path && refuse_symlink_or_reparse(&long).is_err() {
        return None;
    }
    if is_protected_user_dot_dir(path) || is_protected_user_dot_dir(&long) {
        return None;
    }
    if (is_protected_system_dir(path) || is_protected_system_dir(&long))
        && !is_allowed_pf_scan_dir(&long, allow_pf_launcher_root)
    {
        return None;
    }
    if !fs::symlink_metadata(path).is_ok_and(|m| m.is_dir()) {
        return None;
    }
    Some(path.to_path_buf())
}

/// Scans standard Windows game launcher directories across all fixed logical drives (`C..=Z`)
/// plus optional custom directories (depth <= 5) strictly read-only, refusing any symlink or NTFS junction.
pub fn scan_installed_games(
    catalog: &[CatalogGame],
    custom_dirs: &[PathBuf],
) -> Vec<DetectedGameInstall> {
    let steam_roots = default_steam_roots();
    let epic_manifest = default_epic_manifest_path();
    let drive_bases = standard_drive_bases();
    scan_installed_games_with_env(
        catalog,
        custom_dirs,
        &steam_roots,
        epic_manifest.as_deref(),
        &drive_bases,
    )
}

#[doc(hidden)]
pub fn scan_installed_games_with_env(
    catalog: &[CatalogGame],
    custom_dirs: &[PathBuf],
    steam_roots: &[PathBuf],
    epic_manifest_path: Option<&Path>,
    drive_bases: &[PathBuf],
) -> Vec<DetectedGameInstall> {
    let mut candidate_roots: Vec<(&'static str, PathBuf, ScanRootKind)> = Vec::new();
    let mut seen_roots: HashSet<String> = HashSet::new();

    let mut push_root = |launcher: &'static str, dir: PathBuf, kind: ScanRootKind| {
        let allow_pf_root = !matches!(kind, ScanRootKind::CustomRoot);
        if let Some(valid) = validate_scan_dir(&dir, allow_pf_root) {
            let key = normalize_path_key(&valid);
            if seen_roots.insert(key) {
                candidate_roots.push((launcher, valid, kind));
            }
        }
    };

    // 1. Steam library roots (including libraryfolders.vdf)
    for steam_root in steam_roots {
        for lib in parse_steam_library_folders(steam_root) {
            push_root(
                "Steam",
                lib.join("steamapps").join("common"),
                ScanRootKind::LauncherContainer,
            );
        }
    }

    // 2. Epic Games LauncherInstalled.dat per-game InstallLocation directories
    if let Some(manifest) = epic_manifest_path {
        for epic_dir in parse_epic_installed_dirs_from_manifest(manifest) {
            push_root("Epic Games", epic_dir, ScanRootKind::SingleGameRoot);
        }
    }

    // 3..8. Standard Windows launcher container folders across Program Files & fixed drives C..=Z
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
    for base in drive_bases {
        for &(launcher, sub) in launcher_subpaths {
            push_root(launcher, base.join(sub), ScanRootKind::LauncherContainer);
        }
    }

    // 9. Playnite / Custom user scan directories
    for custom in custom_dirs {
        push_root("Custom", custom.clone(), ScanRootKind::CustomRoot);
    }

    // Pre-index expected executable names O(Games * Exes) once instead of O(Dirs * Games * Exes).
    let mut exe_index: HashMap<String, Vec<&CatalogGame>> = HashMap::new();
    for game in catalog {
        if game.id.trim().is_empty() {
            continue;
        }
        for expected in &game.exe_names {
            let clean = expected.trim().to_ascii_lowercase();
            if !clean.is_empty() {
                exe_index.entry(clean).or_default().push(game);
            }
        }
    }
    if exe_index.is_empty() {
        return Vec::new();
    }

    let mut found: Vec<DetectedGameInstall> = Vec::new();
    let mut seen_game_dirs: HashSet<(String, String)> = HashSet::new();
    let mut dir_cache = DirScanCache::default();

    for (launcher, root, kind) in candidate_roots {
        scan_root_for_catalog(
            &root,
            launcher,
            kind,
            &exe_index,
            MAX_LAUNCHER_SCAN_DEPTH,
            &mut dir_cache,
            &mut found,
            &mut seen_game_dirs,
        );
    }
    found
}

fn default_steam_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    for env_key in ["PROGRAMFILES(X86)", "PROGRAMFILES"] {
        if let Ok(base) = std::env::var(env_key) {
            let trimmed = base.trim();
            if !trimmed.is_empty()
                && let Some(valid) = validate_scan_dir(&PathBuf::from(trimmed).join("Steam"), true)
            {
                roots.push(valid);
            }
        }
    }
    roots
}

fn default_epic_manifest_path() -> Option<PathBuf> {
    let prog_data = std::env::var("PROGRAMDATA").ok()?;
    let trimmed = prog_data.trim();
    if trimmed.is_empty() || has_invalid_windows_path_syntax(trimmed) {
        return None;
    }
    Some(
        PathBuf::from(trimmed)
            .join("Epic")
            .join("UnrealEngineLauncher")
            .join("LauncherInstalled.dat"),
    )
}

fn is_fixed_local_drive_root(root: &Path) -> bool {
    if probe_reparse_surrogate(root).unwrap_or(true) {
        return false;
    }
    if !fs::symlink_metadata(root).is_ok_and(|m| m.is_dir()) {
        return false;
    }
    // Skip mapped SMB network shares (whose canonical Win32 path begins with `\\?\UNC\`).
    if let Ok(canon) = fs::canonicalize(root)
        && canon
            .to_string_lossy()
            .to_ascii_uppercase()
            .starts_with(r"\\?\UNC\")
    {
        return false;
    }
    true
}

fn standard_drive_bases() -> Vec<PathBuf> {
    let mut bases = Vec::new();
    for env_key in ["PROGRAMFILES", "PROGRAMFILES(X86)"] {
        if let Ok(v) = std::env::var(env_key) {
            let trimmed = v.trim();
            if !trimmed.is_empty() && !has_invalid_windows_path_syntax(trimmed) {
                let p = PathBuf::from(trimmed);
                if p.is_absolute() && refuse_symlink_or_reparse(&p).is_ok() {
                    bases.push(p);
                }
            }
        }
    }
    for letter in 'C'..='Z' {
        let root = PathBuf::from(format!("{letter}:\\"));
        if is_fixed_local_drive_root(&root) {
            bases.push(root);
        }
    }
    bases
}

#[derive(Debug, PartialEq, Eq)]
enum VdfToken {
    LBrace,
    RBrace,
    Str(String),
}

fn tokenize_vdf(text: &str) -> Vec<VdfToken> {
    let mut tokens = Vec::new();
    let mut chars = text.chars().peekable();
    while let Some(&ch) = chars.peek() {
        if ch.is_whitespace() {
            let _ = chars.next();
            continue;
        }
        if ch == '/' {
            let _ = chars.next();
            if chars.peek() == Some(&'/') {
                for c in chars.by_ref() {
                    if c == '\n' {
                        break;
                    }
                }
            }
            continue;
        }
        if ch == '{' {
            let _ = chars.next();
            tokens.push(VdfToken::LBrace);
            continue;
        }
        if ch == '}' {
            let _ = chars.next();
            tokens.push(VdfToken::RBrace);
            continue;
        }
        if ch == '"' {
            let _ = chars.next();
            let mut val = String::new();
            while let Some(c) = chars.next() {
                if c == '\\' {
                    if let Some(esc) = chars.next() {
                        match esc {
                            '\\' => val.push('\\'),
                            '"' => val.push('"'),
                            'n' => val.push('\n'),
                            't' => val.push('\t'),
                            other => {
                                val.push('\\');
                                val.push(other);
                            }
                        }
                    }
                } else if c == '"' {
                    break;
                } else {
                    val.push(c);
                }
            }
            tokens.push(VdfToken::Str(val));
            continue;
        }
        // Unquoted bareword token
        let mut bare = String::new();
        while let Some(&c) = chars.peek() {
            if c.is_whitespace() || matches!(c, '{' | '}' | '"') {
                break;
            }
            bare.push(c);
            let _ = chars.next();
        }
        if !bare.is_empty() {
            tokens.push(VdfToken::Str(bare));
        }
    }
    tokens
}

fn extract_vdf_path_values(text: &str) -> Vec<String> {
    let tokens = tokenize_vdf(text);
    let mut paths = Vec::new();
    let mut idx = 0usize;
    while idx < tokens.len() {
        match &tokens[idx] {
            VdfToken::LBrace | VdfToken::RBrace => {
                idx += 1;
            }
            VdfToken::Str(key) => {
                match tokens.get(idx + 1) {
                    Some(VdfToken::Str(val)) => {
                        if key.eq_ignore_ascii_case("path") {
                            paths.push(val.clone());
                        }
                        idx += 2;
                    }
                    Some(VdfToken::LBrace) => {
                        idx += 2;
                    }
                    _ => {
                        idx += 1;
                    }
                }
            }
        }
    }
    paths
}

/// Parses Steam `steamapps/libraryfolders.vdf` (both multi-line and inline single-line VDF blocks)
/// case-insensitively with bounded BOM-safe reads and case/slash-normalized deduplication.
pub fn parse_steam_library_folders(steam_root: &Path) -> Vec<PathBuf> {
    let mut libs = vec![steam_root.to_path_buf()];
    let mut seen_keys = HashSet::from([normalize_path_key(steam_root)]);

    let vdf = steam_root.join("steamapps").join("libraryfolders.vdf");
    if refuse_symlink_or_reparse(&vdf).is_err()
        || !fs::symlink_metadata(&vdf).is_ok_and(|m| m.is_file())
    {
        return libs;
    }
    let Ok(text) = read_bounded_utf8_file(&vdf, MAX_SCANNER_MANIFEST_BYTES) else {
        return libs;
    };

    for raw in extract_vdf_path_values(&text) {
        let trimmed = raw.trim().trim_end_matches(['/', '\\']);
        if trimmed.is_empty() || has_invalid_windows_path_syntax(trimmed) {
            continue;
        }
        let normalized_str = if trimmed.len() == 2 && trimmed.ends_with(':') {
            format!("{trimmed}\\")
        } else {
            trimmed.replace('/', "\\")
        };
        let candidate = PathBuf::from(normalized_str);
        if let Some(valid) = validate_scan_dir(&candidate, true)
            && seen_keys.insert(normalize_path_key(&valid))
        {
            libs.push(valid);
        }
    }
    libs
}

#[doc(hidden)]
pub fn parse_epic_installed_dirs_from_manifest(manifest: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut seen = HashSet::new();
    let raw_m = manifest.to_string_lossy();
    if has_invalid_windows_path_syntax(&raw_m)
        || !manifest.is_absolute()
        || refuse_symlink_or_reparse(manifest).is_err()
        || !fs::symlink_metadata(manifest).is_ok_and(|m| m.is_file())
    {
        return dirs;
    }
    let Ok(txt) = read_bounded_utf8_file(manifest, MAX_SCANNER_MANIFEST_BYTES) else {
        return dirs;
    };
    let Ok(val) = serde_json::from_str::<Value>(&txt) else {
        return dirs;
    };
    if let Some(list) = val.get("InstallationList").and_then(Value::as_array) {
        for item in list {
            if let Some(loc) = item.get("InstallLocation").and_then(Value::as_str)
                && let Some(valid) = validate_scan_dir(Path::new(loc.trim()), true)
                && seen.insert(normalize_path_key(&valid))
            {
                dirs.push(valid);
            }
        }
    }
    dirs
}

fn derive_top_level_install_dir(root: &Path, exe_dir: &Path, kind: ScanRootKind) -> PathBuf {
    let Ok(rel) = exe_dir.strip_prefix(root) else {
        return exe_dir.to_path_buf();
    };
    let comps: Vec<&std::ffi::OsStr> = rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(os) => Some(os),
            _ => None,
        })
        .collect();

    match kind {
        ScanRootKind::SingleGameRoot => root.to_path_buf(),
        ScanRootKind::LauncherContainer => {
            if let Some(&first) = comps.first() {
                root.join(first)
            } else {
                root.to_path_buf()
            }
        }
        ScanRootKind::CustomRoot => {
            if comps.is_empty() {
                return root.to_path_buf();
            }
            let lower: Vec<String> = comps
                .iter()
                .map(|c| c.to_string_lossy().to_ascii_lowercase())
                .collect();
            let n = lower.len();
            // UE4/UE5 layout: [<Game?>, <SubProject>, "binaries", "win64"|"wingdk"]
            if n >= 3
                && lower[n - 2] == "binaries"
                && matches!(lower[n - 1].as_str(), "win64" | "wingdk" | "win32")
            {
                let keep = n - 3;
                let mut out = root.to_path_buf();
                for c in &comps[..keep] {
                    out.push(c);
                }
                return out;
            }
            // REDengine / custom engine layout: [<Game?>, "bin", "x64"|"win64"]
            if n >= 2
                && lower[n - 2] == "bin"
                && matches!(lower[n - 1].as_str(), "x64" | "win64" | "x86")
            {
                let keep = n - 2;
                let mut out = root.to_path_buf();
                for c in &comps[..keep] {
                    out.push(c);
                }
                return out;
            }
            // Xbox / GDK layout: [<Game?>, "content", ...]
            if let Some(content_pos) = lower.iter().position(|s| s == "content")
                && content_pos >= 1
            {
                let mut out = root.to_path_buf();
                for c in &comps[..content_pos] {
                    out.push(c);
                }
                return out;
            }
            exe_dir.to_path_buf()
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_root_for_catalog(
    root: &Path,
    launcher: &str,
    kind: ScanRootKind,
    exe_index: &HashMap<String, Vec<&CatalogGame>>,
    max_depth: usize,
    dir_cache: &mut DirScanCache,
    out: &mut Vec<DetectedGameInstall>,
    seen: &mut HashSet<(String, String)>,
) {
    let mut queue = VecDeque::from([(root.to_path_buf(), 0usize)]);
    let mut visited = 0usize;

    while let Some((dir, depth)) = queue.pop_front() {
        if visited >= MAX_DIRS_PER_SCAN {
            break;
        }
        if !dir_cache.is_safe_dir(&dir) {
            continue;
        }
        visited += 1;
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };

        let mut exes_here: Vec<(String, String)> = Vec::new();
        for entry in entries.take(MAX_ENTRIES_PER_DIR).flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let path = entry.path();
            if ft.is_dir() {
                if depth < max_depth
                    && visited.saturating_add(queue.len()) < MAX_DIRS_PER_SCAN
                    && !probe_reparse_surrogate(&path).unwrap_or(true)
                {
                    queue.push_back((path, depth + 1));
                }
            } else if ft.is_file()
                && let Some(name) = entry.file_name().to_str()
            {
                let low = name.to_ascii_lowercase();
                if low.ends_with(".exe")
                    && exe_index.contains_key(&low)
                    && !probe_reparse_surrogate(&path).unwrap_or(true)
                {
                    exes_here.push((low, name.to_string()));
                }
            }
        }

        if !exes_here.is_empty() {
            let install_dir = derive_top_level_install_dir(root, &dir, kind);
            let dir_key = normalize_path_key(&install_dir);
            for (exe_low, matched_name) in &exes_here {
                if let Some(games) = exe_index.get(exe_low) {
                    for game in games {
                        let key = (game.id.trim().to_ascii_lowercase(), dir_key.clone());
                        if seen.insert(key) {
                            out.push(DetectedGameInstall {
                                game_id: game.id.clone(),
                                title: game.title.clone(),
                                launcher: launcher.to_string(),
                                install_dir: install_dir.clone(),
                                matched_exe: matched_name.clone(),
                            });
                        }
                    }
                }
            }
        }
    }
}
