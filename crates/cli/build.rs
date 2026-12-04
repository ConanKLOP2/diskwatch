// Emits DW_GIT (short commit, "-dirty" when the tree had changes); see ../build_git.rs and D48.
include!("../build_git.rs");
include!("../build_icon.rs");

fn main() {
    emit_git_env();
    link_icon();
    // diskwatch.exe is also started elevated (D75): its static imports that are not "known DLLs"
    // must come from System32, never from the folder the executable lies in.
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
    }
}
