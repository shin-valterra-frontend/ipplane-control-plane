fn main() {
    // Release builds ask Windows for Administrator (WFP rules need it). Debug and test builds
    // stay unelevated so `cargo test` and `tauri dev` keep working from a normal shell.
    #[cfg(windows)]
    {
        if std::env::var("PROFILE").as_deref() == Ok("release") {
            let attrs = tauri_build::Attributes::new().windows_attributes(
                tauri_build::WindowsAttributes::new()
                    .app_manifest(include_str!("windows-admin.manifest")),
            );
            tauri_build::try_build(attrs).expect("tauri build script failed");
            return;
        }
    }
    tauri_build::build();
}
