// Emits DW_GIT (short commit, "-dirty" when the tree had changes); see ../build_git.rs and D48.
include!("../build_git.rs");

fn main() {
    emit_git_env();
}
