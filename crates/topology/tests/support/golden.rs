use std::path::PathBuf;

/// Compare with `tests/golden/<name>`. `UPDATE_GOLDEN=1` rewrites the file (review the diff).
pub fn check(name: &str, actual: &str) {
    let p: PathBuf = [env!("CARGO_MANIFEST_DIR"), "tests", "golden", name].iter().collect();
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, actual).unwrap();
        return;
    }
    let want = std::fs::read_to_string(&p).unwrap_or_else(|_| panic!("missing golden file {name}; run once with UPDATE_GOLDEN=1"));
    assert_eq!(actual, want, "golden file {name} differs: the canonical form changed (a format change needs a new format version)");
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
