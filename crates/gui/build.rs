// Emits DW_GIT (short commit, "-dirty" when the tree had changes); see ../build_git.rs and D48.
// Also links the application icon; see ../build_icon.rs.
include!("../build_git.rs");
include!("../build_icon.rs");

fn main() {
    emit_git_env();
    link_icon();
}
