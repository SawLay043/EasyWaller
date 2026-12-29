use std::path::{Path, PathBuf};
use walkdir::WalkDir;

/// Scans a directory for `.exe` files.
/// When `recursive` is true, walks subdirectories (up to depth 6 to avoid runaway scans).
pub fn scan_folder_for_exes(dir: &Path, recursive: bool) -> Vec<PathBuf> {
    let max_depth = if recursive { 6 } else { 1 };
    let mut found: Vec<PathBuf> = WalkDir::new(dir)
        .max_depth(max_depth)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().is_file())
        .filter(|entry| {
            entry
                .path()
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
        })
        .map(|entry| entry.into_path())
        .collect();

    found.sort_by(|a, b| {
        a.to_string_lossy()
            .to_ascii_lowercase()
            .cmp(&b.to_string_lossy().to_ascii_lowercase())
    });
    found.dedup();
    found
}
