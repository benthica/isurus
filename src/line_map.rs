//! Pure Rust, zero-dependency `.isr` source line mapping and ISO C99 `#line` emitter
//! for Isurus v3.1 DWARF debug mapping (`gdb`, `lldb`, `perf`).
//!
//! Compatible with both:
//! - Byte-offset / byte-span indexing (`FileLineMap`, `SourceMap`, `ByteSpan`)
//! - Pre-computed `ast::Span { file_id, line, col }` values used in `codegen_c.rs`

use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Maximum logical line number permitted by ISO C99 §6.10.4p2 (`#line digit-sequence`).
pub const C99_MAX_LINE: usize = 2_147_483_647;

/// 1-based line and column coordinate inside a source file.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LineCol {
    /// 1-based line number (`>= 1`).
    pub line: usize,
    /// 1-based byte column within the line (`>= 1`).
    pub col: usize,
}

#[allow(dead_code)]
impl LineCol {
    #[inline]
    pub const fn new(line: usize, col: usize) -> Self {
        Self { line, col }
    }
}

/// Half-open byte span `[start, end)` within a registered file.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ByteSpan {
    pub file_id: u32,
    pub start: usize,
    pub end: usize,
}

#[allow(dead_code)]
impl ByteSpan {
    #[inline]
    pub const fn new(file_id: u32, start: usize, end: usize) -> Self {
        Self { file_id, start, end }
    }
}

/// Line-start byte offset index for a single `.isr` source file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileLineMap {
    file_id: u32,
    filename: String,
    source_len: usize,
    line_starts: Vec<usize>,
}

#[allow(dead_code)]
impl FileLineMap {
    /// Build a line index from source text.
    ///
    /// Recognizes Unix (`\n`), Windows (`\r\n`), and legacy CR (`\r`) line endings.
    pub fn new(file_id: u32, filename: impl Into<String>, source: &str) -> Self {
        let bytes = source.as_bytes();
        let mut line_starts = vec![0usize];
        let mut i = 0usize;
        while i < bytes.len() {
            match bytes[i] {
                b'\n' => {
                    line_starts.push(i + 1);
                    i += 1;
                }
                b'\r' => {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                        line_starts.push(i + 2);
                        i += 2;
                    } else {
                        line_starts.push(i + 1);
                        i += 1;
                    }
                }
                _ => i += 1,
            }
        }
        Self {
            file_id,
            filename: filename.into(),
            source_len: bytes.len(),
            line_starts,
        }
    }

    /// Create a filename-only entry when the caller already has `(line, col)`
    /// (for example from Isurus `ast::Span`) and does not retain full source text.
    pub fn filename_only(file_id: u32, filename: impl Into<String>) -> Self {
        Self {
            file_id,
            filename: filename.into(),
            source_len: 0,
            line_starts: vec![0],
        }
    }

    #[inline]
    pub fn file_id(&self) -> u32 {
        self.file_id
    }

    #[inline]
    pub fn filename(&self) -> &str {
        &self.filename
    }

    #[inline]
    pub fn source_len(&self) -> usize {
        self.source_len
    }

    #[inline]
    pub fn line_count(&self) -> usize {
        self.line_starts.len()
    }

    /// Convert a byte offset into a 1-based `(line, col)`.
    /// Offsets past EOF are clamped to `source_len`.
    pub fn offset_to_line_col(&self, offset: usize) -> LineCol {
        let clamped = offset.min(self.source_len);
        // partition_point returns the first index where start > clamped.
        let line_idx = self.line_starts.partition_point(|&start| start <= clamped);
        let zero_based_line = line_idx.saturating_sub(1);
        let line_start = self.line_starts[zero_based_line];
        LineCol {
            line: zero_based_line + 1,
            col: (clamped - line_start) + 1,
        }
    }

    /// Convert a half-open byte span `[start, end)` into start/end `(line, col)` pairs.
    pub fn span_to_line_cols(&self, start: usize, end: usize) -> (LineCol, LineCol) {
        let s = start.min(self.source_len);
        let e = end.max(s).min(self.source_len);
        (self.offset_to_line_col(s), self.offset_to_line_col(e))
    }

    /// Return the byte offset where a 1-based line begins, if in bounds.
    pub fn line_start_offset(&self, line: usize) -> Option<usize> {
        if line == 0 {
            return None;
        }
        self.line_starts.get(line - 1).copied()
    }

    /// Convert a 1-based `(line, col)` back to a byte offset, if `line` is valid.
    pub fn line_col_to_offset(&self, line: usize, col: usize) -> Option<usize> {
        if line == 0 || col == 0 {
            return None;
        }
        let start = self.line_start_offset(line)?;
        let candidate = start.checked_add(col - 1)?;
        if candidate > self.source_len {
            None
        } else {
            Some(candidate)
        }
    }
}

/// Multi-file registry mapping `file_id: u32` to `FileLineMap`.
#[derive(Debug, Default, Clone)]
pub struct SourceMap {
    files: BTreeMap<u32, FileLineMap>,
    next_id: u32,
}

#[allow(dead_code)]
impl SourceMap {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a source file and return its assigned `file_id`.
    pub fn add_file(&mut self, filename: impl Into<String>, source: &str) -> u32 {
        let id = self.next_id;
        self.next_id = self.next_id.checked_add(1).expect("SourceMap file_id overflow");
        self.files.insert(id, FileLineMap::new(id, filename, source));
        id
    }

    /// Register a source file under an explicit `file_id`.
    pub fn register_file(&mut self, file_id: u32, filename: impl Into<String>, source: &str) {
        if file_id >= self.next_id {
            self.next_id = file_id.saturating_add(1);
        }
        self.files
            .insert(file_id, FileLineMap::new(file_id, filename, source));
    }

    /// Register only the filename for an explicit `file_id` (when `ast::Span`
    /// already provides 1-based `line` and `col`).
    pub fn register_filename_only(&mut self, file_id: u32, filename: impl Into<String>) {
        if file_id >= self.next_id {
            self.next_id = file_id.saturating_add(1);
        }
        self.files
            .insert(file_id, FileLineMap::filename_only(file_id, filename));
    }

    #[inline]
    pub fn get_file(&self, file_id: u32) -> Option<&FileLineMap> {
        self.files.get(&file_id)
    }

    #[inline]
    pub fn filename(&self, file_id: u32) -> Option<&str> {
        self.files.get(&file_id).map(FileLineMap::filename)
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.files.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    pub fn offset_to_line_col(&self, file_id: u32, offset: usize) -> Option<LineCol> {
        self.files.get(&file_id).map(|f| f.offset_to_line_col(offset))
    }

    pub fn resolve_byte_span(&self, span: ByteSpan) -> Option<(&str, LineCol, LineCol)> {
        let f = self.files.get(&span.file_id)?;
        let (start, end) = f.span_to_line_cols(span.start, span.end);
        Some((f.filename(), start, end))
    }

    /// Emit a strict ISO C99 `#line` directive for a byte offset.
    pub fn line_directive_for_offset(&self, file_id: u32, offset: usize) -> Option<String> {
        let f = self.files.get(&file_id)?;
        let lc = f.offset_to_line_col(offset);
        format_line_directive(lc.line, f.filename())
    }

    /// Emit a strict ISO C99 `#line` directive for a `ByteSpan`'s start offset.
    pub fn line_directive_for_byte_span(&self, span: ByteSpan) -> Option<String> {
        self.line_directive_for_offset(span.file_id, span.start)
    }
}

/// Escape a filename for use inside an ISO C99 `#line <line> "<filename>"` directive.
///
/// Handles:
/// - `"` and `\` escaping
/// - `\n`, `\r`, `\t` and all other ASCII control characters (`0x00..=0x1f`, `0x7f`) as octal
/// - Trigraph guard: escapes `??` sequences so `-std=c99` translation phase 1 never
///   rewrites sequences like `??/` or `??(` inside paths.
pub fn escape_c_line_filename(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut prev_question = false;
    for ch in path.chars() {
        match ch {
            '"' => {
                out.push_str("\\\"");
                prev_question = false;
            }
            '\\' => {
                out.push_str("\\\\");
                prev_question = false;
            }
            '\n' => {
                out.push_str("\\n");
                prev_question = false;
            }
            '\r' => {
                out.push_str("\\r");
                prev_question = false;
            }
            '\t' => {
                out.push_str("\\t");
                prev_question = false;
            }
            '?' if prev_question => {
                out.push_str("\\?");
                prev_question = true;
            }
            '?' => {
                out.push('?');
                prev_question = true;
            }
            c if (c as u32) <= 0x1f || (c as u32) == 0x7f => {
                let _ = write!(out, "\\{:03o}", c as u32);
                prev_question = false;
            }
            c => {
                out.push(c);
                prev_question = false;
            }
        }
    }
    out
}

/// Format a strict ISO C99 `#line <line> "<escaped>"\n` directive.
///
/// Returns `None` if `line == 0` or `line > C99_MAX_LINE` (`2_147_483_647`).
pub fn format_line_directive(line: usize, filename: &str) -> Option<String> {
    if line == 0 || line > C99_MAX_LINE {
        return None;
    }
    Some(format!("#line {} \"{}\"\n", line, escape_c_line_filename(filename)))
}

/// Stateful `#line` directive emitter that suppresses duplicate consecutive directives
/// while still emitting on file switches (even when the line number matches).
#[derive(Debug, Clone)]
pub struct LineEmitter {
    enabled: bool,
    last_file_id: Option<u32>,
    last_filename: String,
    last_line: usize,
}

impl LineEmitter {
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            last_file_id: None,
            last_filename: String::new(),
            last_line: 0,
        }
    }

    #[allow(dead_code)]
    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    #[allow(dead_code)]
    #[inline]
    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }

    /// Reset deduplication state (call at the start of each emitted C function).
    pub fn reset_function(&mut self) {
        self.last_file_id = None;
        self.last_filename.clear();
        self.last_line = 0;
    }

    /// Emit a `#line` directive for `(file_id, line, filename)` if enabled and changed.
    pub fn emit_file_line(&mut self, file_id: u32, line: usize, filename: &str) -> Option<String> {
        if !self.enabled || line == 0 || line > C99_MAX_LINE {
            return None;
        }
        if self.last_file_id == Some(file_id)
            && self.last_line == line
            && self.last_filename == filename
        {
            return None;
        }
        self.last_file_id = Some(file_id);
        self.last_line = line;
        if self.last_filename != filename {
            self.last_filename.clear();
            self.last_filename.push_str(filename);
        }
        format_line_directive(line, filename)
    }

    /// Emit a `#line` directive directly from a pre-resolved `(file_id, line)` span
    /// (matches `crate::ast::Span` without coupling this module to `ast.rs`).
    pub fn emit_span(
        &mut self,
        source_map: &SourceMap,
        file_id: u32,
        line: usize,
        fallback_filename: &str,
    ) -> Option<String> {
        let filename = source_map.filename(file_id).unwrap_or(fallback_filename);
        self.emit_file_line(file_id, line, filename)
    }

    /// Emit a `#line` directive by resolving a byte offset via `SourceMap`.
    #[allow(dead_code)]
    pub fn emit_offset(
        &mut self,
        source_map: &SourceMap,
        file_id: u32,
        offset: usize,
    ) -> Option<String> {
        let file = source_map.get_file(file_id)?;
        let lc = file.offset_to_line_col(offset);
        self.emit_file_line(file_id, lc.line, file.filename())
    }

    /// Emit a `#line` directive for the start of a `ByteSpan`.
    #[allow(dead_code)]
    pub fn emit_byte_span(
        &mut self,
        source_map: &SourceMap,
        span: ByteSpan,
    ) -> Option<String> {
        self.emit_offset(source_map, span.file_id, span.start)
    }

    /// Push a `#line` directive into an output C buffer if needed.
    #[allow(dead_code)]
    pub fn push_file_line(&mut self, out: &mut String, file_id: u32, line: usize, filename: &str) {
        if let Some(dir) = self.emit_file_line(file_id, line, filename) {
            out.push_str(&dir);
        }
    }

    /// Push a `#line` directive for a pre-resolved `(file_id, line)` span into `out`.
    pub fn push_span(
        &mut self,
        out: &mut String,
        source_map: &SourceMap,
        file_id: u32,
        line: usize,
        fallback_filename: &str,
    ) {
        if let Some(dir) = self.emit_span(source_map, file_id, line, fallback_filename) {
            out.push_str(&dir);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "linux")]
    use std::fs;
    #[cfg(target_os = "linux")]
    use std::process::Command;

    #[test]
    fn offset_to_line_col_handles_lf_crlf_cr_and_eof() {
        let src = "fn main() {\n  let x = 1\r\n  return x\r}\n";
        let map = FileLineMap::new(0, "demo.isr", src);
        assert_eq!(map.line_count(), 5);
        assert_eq!(map.offset_to_line_col(0), LineCol::new(1, 1));
        assert_eq!(map.offset_to_line_col(11), LineCol::new(1, 12)); // '\n'
        assert_eq!(map.offset_to_line_col(12), LineCol::new(2, 1));  // ' '
        assert_eq!(map.offset_to_line_col(25), LineCol::new(3, 1));  // after \r\n
        assert_eq!(map.offset_to_line_col(36), LineCol::new(4, 1));  // after lone \r
        assert_eq!(map.offset_to_line_col(999), LineCol::new(5, 1)); // clamped to EOF
        assert_eq!(map.line_col_to_offset(2, 3), Some(14));
        assert_eq!(map.line_col_to_offset(0, 1), None);
        assert_eq!(map.line_col_to_offset(1, 0), None);
    }

    #[test]
    fn escape_c_line_filename_escapes_special_and_trigraph_chars() {
        let raw = "dir\\sub\"name\x1b\t??/foo.isr";
        let esc = escape_c_line_filename(raw);
        assert_eq!(esc, "dir\\\\sub\\\"name\\033\\t?\\?/foo.isr");
    }

    #[test]
    fn format_line_directive_validates_c99_bounds() {
        assert_eq!(format_line_directive(0, "a.isr"), None);
        assert_eq!(format_line_directive(C99_MAX_LINE + 1, "a.isr"), None);
        assert_eq!(
            format_line_directive(42, "src/main.isr"),
            Some("#line 42 \"src/main.isr\"\n".to_string())
        );
    }

    #[test]
    fn line_emitter_dedups_same_file_line_but_emits_on_file_switch() {
        let mut sm = SourceMap::new();
        let f0 = sm.add_file("main.isr", "a\nb\nc\n");
        let f1 = sm.add_file("helper.isr", "x\ny\nz\n");
        let mut em = LineEmitter::new(true);

        assert_eq!(
            em.emit_offset(&sm, f0, 2),
            Some("#line 2 \"main.isr\"\n".to_string())
        );
        // Same file, same line -> suppressed
        assert_eq!(em.emit_offset(&sm, f0, 2), None);
        // Different file, SAME line -> MUST emit
        assert_eq!(
            em.emit_offset(&sm, f1, 2),
            Some("#line 2 \"helper.isr\"\n".to_string())
        );
        // Reset at function boundary -> emits again
        em.reset_function();
        assert_eq!(
            em.emit_offset(&sm, f1, 2),
            Some("#line 2 \"helper.isr\"\n".to_string())
        );
    }

    #[test]
    fn line_emitter_noop_when_disabled() {
        let mut em = LineEmitter::new(false);
        assert_eq!(em.emit_file_line(0, 10, "main.isr"), None);
    }

    #[test]
    fn resolve_byte_span_multifile() {
        let mut sm = SourceMap::new();
        let src = "let a = 1\nlet b = a + 2\n";
        let id = sm.add_file("calc.isr", src);
        let span = ByteSpan::new(id, 10, 23);
        let (file, start, end) = sm.resolve_byte_span(span).expect("span should resolve");
        assert_eq!(file, "calc.isr");
        assert_eq!(start, LineCol::new(2, 1));
        assert_eq!(end, LineCol::new(2, 14));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn e2e_dwarf_line_mapping_contains_isr_filename() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "isurus_line_map_e2e_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp_dir);
        fs::create_dir_all(&tmp_dir).expect("create temp dir");

        let isr_name = "isurus_dwarf_probe.isr";
        let isr_src = "fn helper(x: i64) -> i64 {\n  return x + 1\n}\n\nfn main() -> i64 {\n  return helper(41)\n}\n";
        let mut sm = SourceMap::new();
        let fid = sm.add_file(isr_name, isr_src);
        let mut em = LineEmitter::new(true);

        let helper_ret_off = isr_src.find("return x + 1").expect("find helper return");
        let main_ret_off = isr_src.find("return helper(41)").expect("find main return");

        let mut c_code = String::from("#include <stdint.h>\n");
        em.reset_function();
        c_code.push_str(&em.emit_offset(&sm, fid, 0).expect("helper fn line"));
        c_code.push_str("static int64_t helper(int64_t x) {\n");
        c_code.push_str(&em.emit_offset(&sm, fid, helper_ret_off).expect("helper ret line"));
        c_code.push_str("    return x + 1;\n}\n");
        em.reset_function();
        c_code.push_str(&em.emit_offset(&sm, fid, isr_src.find("fn main").unwrap()).expect("main fn line"));
        c_code.push_str("int main(void) {\n");
        c_code.push_str(&em.emit_offset(&sm, fid, main_ret_off).expect("main ret line"));
        c_code.push_str("    return (int)(helper(41) - 42);\n}\n");

        let c_path = tmp_dir.join("probe.c");
        let bin_path = tmp_dir.join("probe");
        fs::write(&c_path, &c_code).expect("write probe.c");

        let cc_out = Command::new("cc")
            .args(["-g", "-std=c99", "-O0"])
            .arg(&c_path)
            .arg("-o")
            .arg(&bin_path)
            .output()
            .expect("invoke cc");
        assert!(
            cc_out.status.success(),
            "cc failed: {}",
            String::from_utf8_lossy(&cc_out.stderr)
        );

        let run_out = Command::new(&bin_path).status().expect("run probe");
        assert!(run_out.success(), "probe exited non-zero");

        let mut found = false;
        let mut diag = String::new();
        if let Ok(re_out) = Command::new("readelf")
            .args(["--debug-dump=decodedline"])
            .arg(&bin_path)
            .output()
        {
            let text = String::from_utf8_lossy(&re_out.stdout);
            if text.contains(isr_name) {
                found = true;
            }
            diag.push_str(&text);
        }
        if !found {
            let st_out = Command::new("strings")
                .arg(&bin_path)
                .output()
                .expect("invoke strings");
            let text = String::from_utf8_lossy(&st_out.stdout);
            if text.contains(isr_name) {
                found = true;
            }
            diag.push_str(&text);
        }

        let _ = fs::remove_dir_all(&tmp_dir);
        assert!(
            found,
            "expected '{}' in DWARF debug info; output:\n{}",
            isr_name, diag
        );
    }
}
