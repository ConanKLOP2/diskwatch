// Links the application icon into the executables (D78). `assets/icon.res` is committed (made by
// `assets/make-icon.ps1`), and the MSVC linker takes a .res file directly, so no resource compiler
// or extra build dependency is needed.
fn link_icon() {
    println!("cargo:rerun-if-changed=../../assets/icon.res");
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default();
        println!("cargo:rustc-link-arg-bins={dir}/../../assets/icon.res");
    }
}
