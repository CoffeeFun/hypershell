use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU32, Ordering},
};

pub fn fixture_root(prefix: &str) -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let root = std::env::temp_dir().join(format!(
        "hypershell-{prefix}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed),
    ));
    fs::create_dir(&root).unwrap();
    // Windows canonicalize produces a verbatim path (\\?\C:\...), but the
    // profile and Job path grammar requires a regular drive-letter path.
    #[cfg(windows)]
    let root = std::path::absolute(root).unwrap();
    #[cfg(not(windows))]
    let root = fs::canonicalize(root).unwrap();
    root
}

/// Use the host's path grammar and let each test supply its own read grants.
pub fn filesystem_profile() -> toml::Value {
    #[cfg(windows)]
    let source = include_str!("../../../../profiles/windows/tool-execution.toml");
    #[cfg(not(windows))]
    let source = include_str!("../../../../profiles/python-code.toml");
    let mut profile: toml::Value = source.parse().unwrap();
    let fs = &mut profile["filesystem"];
    fs["read_only"] = toml::Value::Array(vec![]);
    fs["read_only_if_exists"] = toml::Value::Array(vec![]);
    profile
}
