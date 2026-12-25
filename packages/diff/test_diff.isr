mod test_diff

import lib

fn round_trip(old: str, new: str, context: i64) -> bool {
    let patch = diff_unified(old, new, "a", "b", context)
    match diff_apply(old, patch) {
        Ok(text) => return str_eq(text, new),
        Err(_) => return false,
    }
}

fn apply_error(text: str, patch: str) -> str {
    match diff_apply(text, patch) {
        Ok(_) => return "applied",
        Err(e) => return e,
    }
}

pub fn test_unified_output() {
    let old = "one\ntwo\nthree\nfour\nfive\nsix\nseven\neight\nnine\n"
    let new = "one\ntwo\n3\nfour\nfive\nsix\nseven\neight\nnine\n"
    assert_str_eq(
        diff_unified(old, new, "a/n.txt", "b/n.txt", 3),
        "--- a/n.txt\n+++ b/n.txt\n@@ -1,6 +1,6 @@\n one\n two\n-three\n+3\n four\n five\n six\n",
    )
}

pub fn test_equal_texts_have_no_diff() {
    assert_str_eq(diff_unified("a\n", "a\n", "a", "b", 3), "")
    assert(round_trip("", "", 3))
}

pub fn test_distant_changes_make_two_hunks() {
    let old = "1\n2\n3\n4\n5\n6\n7\n8\n9\n"
    let new = "x\n2\n3\n4\n5\n6\n7\n8\ny\n"
    assert_str_eq(
        diff_unified(old, new, "a", "b", 1),
        "--- a\n+++ b\n@@ -1,2 +1,2 @@\n-1\n+x\n 2\n@@ -8,2 +8,2 @@\n 8\n-9\n+y\n",
    )
    assert(round_trip(old, new, 1))
    assert(round_trip(old, new, 0))
}

pub fn test_create_and_empty_file() {
    assert_str_eq(diff_unified("", "a\n", "a", "b", 3), "--- a\n+++ b\n@@ -0,0 +1 @@\n+a\n")
    assert(round_trip("", "a\nb\n", 3))
    assert(round_trip("a\nb\n", "", 3))
}

pub fn test_missing_final_newline() {
    assert(str_contains(diff_unified("a\n", "a", "a", "b", 3), "\\ No newline at end of file"))
    assert(round_trip("a\n", "a", 3))
    assert(round_trip("a", "a\n", 3))
    assert(round_trip("a\nb", "a\nc", 3))
    assert(round_trip("a", "a\nb", 3))
}

pub fn test_lines_that_look_like_patch_syntax() {
    assert(round_trip("-- x\n@@ -1 +1 @@\n", "++ y\n\\ z\n", 3))
}

pub fn test_stale_patch_is_refused() {
    let patch = diff_unified("a\nb\nc\n", "a\nB\nc\n", "a", "b", 3)
    assert(str_contains(apply_error("a\nx\nc\n", patch), "text does not match"))
    assert(str_contains(apply_error("new\na\nb\nc\n", patch), "text does not match"))
}

pub fn test_malformed_patches() {
    assert(str_contains(apply_error("a\n", "hello"), "expected a hunk header"))
    assert(str_contains(apply_error("a\n", "@@ -1 +1\n-a\n+b\n"), "bad hunk header"))
    assert(str_contains(apply_error("a\n", "@@ -1 +1 @@\n-a"), "ends early"))
    assert(str_contains(apply_error("a\n", "@@ -9 +9 @@\n-a\n+b\n"), "out of range"))
    assert(str_contains(apply_error("a\n", "@@ -1 +5 @@\n-a\n+b\n"), "do not add up"))
    assert(str_contains(apply_error("a\n", "--- a\n+++ b\n"), "no hunks"))
}

pub fn test_file_name_cannot_forge_lines() {
    let patch = diff_unified("a\n", "b\n", "x\n+evil", "y", 3)
    assert(str_starts_with(patch, "--- x +evil\n+++ y\n"))
}

pub fn test_stats() {
    let stats = diff_stats("a\nb\nc\n", "a\nc\nd\ne\n")
    assert_eq(stats.added, 2)
    assert_eq(stats.removed, 1)
}
