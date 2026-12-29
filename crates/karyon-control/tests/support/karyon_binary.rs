use std::path::{Path, PathBuf};

pub(super) fn binary_path(configured: Option<PathBuf>, test_exe: &Path) -> PathBuf {
    if let Some(path) = configured {
        return path;
    }

    // Cargo places integration tests in <profile>/deps or <profile>/build/.../out.
    let profile = test_exe
        .parent()
        .and_then(|dir| {
            dir.ancestors()
                .find(|p| p.ends_with("deps") || p.ends_with("build"))
        })
        .and_then(Path::parent)
        .unwrap_or_else(|| {
            panic!(
                "unknown Cargo output layout for {}; set KARYON_RELEASE_BINARY",
                test_exe.display()
            )
        });
    profile.join(format!("karyon{}", std::env::consts::EXE_SUFFIX))
}

pub fn karyon_binary() -> PathBuf {
    let path = binary_path(
        std::env::var_os("KARYON_RELEASE_BINARY").map(PathBuf::from),
        &std::env::current_exe().expect("test executable path"),
    );
    assert!(
        path.is_file(),
        "karyon binary missing at {}; build karyon-cli in the test profile or set KARYON_RELEASE_BINARY",
        path.display()
    );
    path
}
