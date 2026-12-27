//! Terminal rendering for people: responsive ASCII banner logo, TrueColor/ANSI
//! theming, grouped CLI help, structured tables/status badges, contextual
//! diagnostics with source excerpts, and adaptive progress bars.
//!
//! Drawn with plain 7-bit ASCII so alignment is identical across every monospace
//! font and platform. Output that is piped or redirected stays plain and
//! script-friendly (`Diagnostic::format_human`, plain `doctor`/`test`/`version`),
//! so CI logs and automation never break.
//!
//! Environment controls:
//! - `ISURUS_DISPLAY=rich|plain` overrides TTY auto-detection.
//! - `NO_COLOR` (non-empty) or `TERM=dumb` disables ANSI colour escapes.
//! - `CLICOLOR_FORCE` / `FORCE_COLOR` / `ISURUS_FORCE_COLOR` forces colour in rich mode.
//! - `COLORTERM=truecolor|24bit` enables 24-bit TrueColor ocean gradients.
//! - `COLUMNS` overrides detected terminal width (default 80).

use crate::diag::Diagnostic;
use std::io::IsTerminal;
use std::time::Duration;

/// Default fallback terminal width when neither `COLUMNS` nor `ioctl` yields a value.
const DEFAULT_TERM_WIDTH: usize = 80;
const MIN_EXCERPT: usize = 40;
const MAX_EXCERPT: usize = 120;
const DEFAULT_BAR_WIDTH: usize = 30;

// 16-color ANSI SGR fallback codes.
const ANSI_RED: &str = "1;31";
const ANSI_GREEN: &str = "1;32";
const ANSI_YELLOW: &str = "1;33";
const ANSI_BLUE: &str = "1;34";
const ANSI_BOLD_CYAN: &str = "1;36";
const ANSI_WHITE_BOLD: &str = "1;37";
const ANSI_DIM: &str = "2";

// 24-bit TrueColor ocean / Benthica palette (bold + RGB foreground).
const TC_SKY: &str = "1;38;2;56;189;248";       // #38BDF8
const TC_CYAN: &str = "1;38;2;34;211;238";      // #22D3EE
const TC_AZURE: &str = "1;38;2;14;165;233";     // #0EA5E9
const TC_DEEP: &str = "1;38;2;2;132;199";       // #0284C7
const TC_INDIGO: &str = "1;38;2;99;102;241";    // #6366F1
const TC_EMERALD: &str = "1;38;2;52;211;153";   // #34D399
const TC_AMBER: &str = "1;38;2;251;191;36";     // #FBBF24
const TC_CORAL: &str = "1;38;2;248;113;113";    // #F87171
const TC_SLATE: &str = "38;2;148;163;184";      // #94A3B8
const TC_BRIGHT: &str = "1;38;2;241;245;249";   // #F1F5F9

/// Modern filled block wordmark (generated with `oh-my-logo --filled --block-font block` / ANSI Shadow).
const BANNER_BLOCK: &[&str] = &[
    " ██╗ ███████╗ ██╗   ██╗ ██████╗  ██╗   ██╗ ███████╗",
    " ██║ ██╔════╝ ██║   ██║ ██╔══██╗ ██║   ██║ ██╔════╝",
    " ██║ ███████╗ ██║   ██║ ██████╔╝ ██║   ██║ ███████╗",
    " ██║ ╚════██║ ██║   ██║ ██╔══██╗ ██║   ██║ ╚════██║",
    " ██║ ███████║ ╚██████╔╝ ██║  ██║ ╚██████╔╝ ███████║",
    " ╚═╝ ╚══════╝  ╚═════╝  ╚═╝  ╚═╝  ╚═════╝  ╚══════╝",
];

/// Compact box-drawing wordmark (generated with `oh-my-logo --filled --block-font chrome`).
const BANNER_CHROME: &[&str] = &[
    " ╦ ╔═╗ ╦ ╦ ╦═╗ ╦ ╦ ╔═╗",
    " ║ ╚═╗ ║ ║ ╠╦╝ ║ ║ ╚═╗",
    " ╩ ╚═╝ ╚═╝ ╩╚═ ╚═╝ ╚═╝",
];

/// Pure 7-bit ASCII fallback wordmark (used when `ISURUS_ASCII=1` or non-UTF-8 locale).
const BANNER_ASCII: &[&str] = &[
    r"  ___   ____   _   _  ____   _   _   ____",
    r" |_ _| / ___| | | | ||  _ \ | | | | / ___|",
    r"  | |  \___ \ | | | || |_) || | | | \___ \",
    r"  | |   ___) || |_| ||  _ < | |_| |  ___) |",
    r" |___| |____/  \___/ |_| \_\ \___/  |____/",
];

const BANNER_TAGLINE_UNICODE: &str = "Systems language · static capabilities · ISO C99";
const BANNER_TAGLINE_ASCII: &str = "Systems language * static capabilities * ISO C99";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ColorMode {
    None,
    Ansi16,
    TrueColor,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tone {
    BrandTop,
    BrandMid,
    BrandBot,
    BrandDeep,
    Accent,
    Primary,
    Success,
    Warning,
    Error,
    Muted,
    Bold,
}

#[derive(Clone, Copy, Debug)]
struct Style {
    rich: bool,
    color: ColorMode,
    unicode: bool,
    width: usize,
}

impl Style {
    fn detect(is_terminal: bool, fd: i32) -> Self {
        let rich = match std::env::var("ISURUS_DISPLAY").as_deref() {
            Ok("rich") => true,
            Ok("plain") => false,
            _ => is_terminal,
        };
        let set = |name: &str| std::env::var_os(name).is_some_and(|v| !v.is_empty());
        let dumb = std::env::var("TERM").is_ok_and(|t| t == "dumb");
        let force_color = set("CLICOLOR_FORCE") || set("FORCE_COLOR") || set("ISURUS_FORCE_COLOR");
        // The legacy Windows console prints escape codes as text.
        let ansi = !cfg!(windows) || set("WT_SESSION") || set("TERM");
        let color_enabled = rich && (is_terminal || force_color) && ansi && !dumb && !set("NO_COLOR");
        let color = if !color_enabled {
            ColorMode::None
        } else if is_truecolor_env() {
            ColorMode::TrueColor
        } else {
            ColorMode::Ansi16
        };
        let unicode = rich && !dumb && !set("ISURUS_ASCII") && is_unicode_env();
        let width = detect_terminal_width(is_terminal, fd);
        Style {
            rich,
            color,
            unicode,
            width,
        }
    }

    fn paint(self, tone: Tone, text: &str) -> String {
        let code = match (self.color, tone) {
            (ColorMode::None, _) => return text.to_string(),
            (ColorMode::TrueColor, Tone::BrandTop) => TC_SKY,
            (ColorMode::TrueColor, Tone::BrandMid) => TC_CYAN,
            (ColorMode::TrueColor, Tone::BrandBot) => TC_AZURE,
            (ColorMode::TrueColor, Tone::BrandDeep) => TC_INDIGO,
            (ColorMode::TrueColor, Tone::Accent) => TC_CYAN,
            (ColorMode::TrueColor, Tone::Primary) => TC_DEEP,
            (ColorMode::TrueColor, Tone::Success) => TC_EMERALD,
            (ColorMode::TrueColor, Tone::Warning) => TC_AMBER,
            (ColorMode::TrueColor, Tone::Error) => TC_CORAL,
            (ColorMode::TrueColor, Tone::Muted) => TC_SLATE,
            (ColorMode::TrueColor, Tone::Bold) => TC_BRIGHT,
            (ColorMode::Ansi16, Tone::BrandTop | Tone::BrandMid | Tone::Accent) => ANSI_BOLD_CYAN,
            (ColorMode::Ansi16, Tone::BrandBot | Tone::BrandDeep | Tone::Primary) => ANSI_BLUE,
            (ColorMode::Ansi16, Tone::Success) => ANSI_GREEN,
            (ColorMode::Ansi16, Tone::Warning) => ANSI_YELLOW,
            (ColorMode::Ansi16, Tone::Error) => ANSI_RED,
            (ColorMode::Ansi16, Tone::Muted) => ANSI_DIM,
            (ColorMode::Ansi16, Tone::Bold) => ANSI_WHITE_BOLD,
        };
        format!("\x1b[{code}m{text}\x1b[0m")
    }
}

fn is_unicode_env() -> bool {
    if cfg!(windows) {
        return std::env::var_os("WT_SESSION").is_some_and(|v| !v.is_empty());
    }
    for var in ["LC_ALL", "LC_CTYPE", "LANG"] {
        if let Ok(val) = std::env::var(var) {
            if !val.is_empty() {
                let lower = val.to_ascii_lowercase();
                return lower.contains("utf-8") || lower.contains("utf8");
            }
        }
    }
    true
}

fn is_truecolor_env() -> bool {
    if let Ok(ct) = std::env::var("COLORTERM") {
        let lower = ct.to_ascii_lowercase();
        if lower.contains("truecolor") || lower.contains("24bit") {
            return true;
        }
    }
    std::env::var_os("WT_SESSION").is_some_and(|v| !v.is_empty())
}

fn detect_terminal_width(is_terminal: bool, fd: i32) -> usize {
    if let Ok(cols) = std::env::var("COLUMNS") {
        if let Ok(n) = cols.trim().parse::<usize>() {
            if n >= 20 {
                return n;
            }
        }
    }
    if is_terminal {
        if let Some(w) = query_os_terminal_width(fd) {
            if w >= 20 {
                return w;
            }
        }
    }
    DEFAULT_TERM_WIDTH
}

#[cfg(unix)]
fn query_os_terminal_width(fd: i32) -> Option<usize> {
    #[repr(C)]
    struct Winsize {
        ws_row: u16,
        ws_col: u16,
        ws_xpixel: u16,
        ws_ypixel: u16,
    }
    extern "C" {
        fn ioctl(fd: std::ffi::c_int, request: std::ffi::c_ulong, ...) -> std::ffi::c_int;
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    const TIOCGWINSZ: std::ffi::c_ulong = 0x4008_7468;
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    )))]
    const TIOCGWINSZ: std::ffi::c_ulong = 0x5413;

    let mut ws = Winsize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: `ws` is a valid, stack-allocated `Winsize` passed to `ioctl(TIOCGWINSZ)`.
    let rc = unsafe { ioctl(fd as std::ffi::c_int, TIOCGWINSZ, &mut ws as *mut Winsize) };
    if rc == 0 && ws.ws_col > 0 {
        Some(ws.ws_col as usize)
    } else {
        None
    }
}

#[cfg(not(unix))]
fn query_os_terminal_width(_fd: i32) -> Option<usize> {
    None
}

/// Returns whether rich terminal formatting is active on stderr.
pub fn is_rich_stderr() -> bool {
    Style::detect(std::io::stderr().is_terminal(), 2).rich
}

/// Formats an elapsed duration concisely (e.g. `<1ms`, `42ms`, `1.24s`).
pub fn format_duration(d: Duration) -> String {
    let ms = d.as_millis();
    if ms == 0 {
        let us = d.as_micros();
        if us < 100 {
            "<1ms".to_string()
        } else {
            format!("0.{}ms", us / 100)
        }
    } else if ms < 1000 {
        format!("{ms}ms")
    } else {
        format!("{:.2}s", d.as_secs_f64())
    }
}

/// Formats a byte count cleanly (e.g. `512 B`, `48.2 KiB`, `2.45 MiB`).
pub fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{:.2} MiB", bytes as f64 / (1024.0 * 1024.0))
    }
}

/// Interpolates a 3-stop ocean RGB gradient: `#38BDF8` -> `#0EA5E9` -> `#6366F1`.
fn ocean_rgb(t: f64) -> (u8, u8, u8) {
    let t = t.clamp(0.0, 1.0);
    let lerp = |a: u8, b: u8, u: f64| -> u8 {
        ((a as f64) + ((b as f64) - (a as f64)) * u).round() as u8
    };
    if t <= 0.5 {
        let u = t * 2.0;
        (lerp(56, 14, u), lerp(189, 165, u), lerp(248, 233, u))
    } else {
        let u = (t - 0.5) * 2.0;
        (lerp(14, 99, u), lerp(165, 102, u), lerp(233, 241, u))
    }
}

/// Paints multi-line banner art with a smooth diagonal TrueColor ocean gradient,
/// falling back to 16-color ANSI or plain unstyled text.
fn paint_banner_lines(lines: &[&str], version: &str, style: Style) -> String {
    let max_cols = lines
        .iter()
        .map(|l| l.chars().count())
        .max()
        .unwrap_or(1)
        .max(1);
    let max_rows = lines.len().max(1);
    let tones = [
        Tone::BrandTop,
        Tone::BrandMid,
        Tone::BrandBot,
        Tone::Primary,
        Tone::BrandDeep,
        Tone::BrandDeep,
    ];
    let mut out = String::new();

    for (row, line) in lines.iter().enumerate() {
        match style.color {
            ColorMode::TrueColor => {
                for (col, ch) in line.chars().enumerate() {
                    if ch == ' ' {
                        out.push(' ');
                    } else {
                        let t = (col as f64 / max_cols as f64) * 0.75
                            + (row as f64 / max_rows as f64) * 0.25;
                        let (r, g, b) = ocean_rgb(t);
                        out.push_str(&format!("\x1b[38;2;{r};{g};{b}m{ch}"));
                    }
                }
                out.push_str("\x1b[0m");
            }
            ColorMode::Ansi16 => {
                out.push_str(&style.paint(tones[row.min(tones.len() - 1)], line));
            }
            ColorMode::None => {
                out.push_str(line);
            }
        }
        if row + 1 == lines.len() {
            out.push_str("  ");
            out.push_str(&style.paint(Tone::Success, &format!("v{version}")));
        }
        out.push('\n');
    }
    out
}

/// Renders the responsive Isurus logo banner (`oh-my-logo` ANSI Shadow / chrome in UTF-8 mode,
/// pure 7-bit ASCII wordmark when `ISURUS_ASCII=1` or non-UTF-8).
fn render_banner(version: &str, style: Style) -> String {
    let mut out = String::new();
    if style.unicode {
        if style.width >= 60 {
            out.push_str(&paint_banner_lines(BANNER_BLOCK, version, style));
            let rule_len = 50usize.min(style.width.saturating_sub(2));
            out.push(' ');
            out.push_str(&style.paint(Tone::Muted, &"─".repeat(rule_len)));
            out.push('\n');
            out.push(' ');
            out.push_str(&style.paint(Tone::Accent, BANNER_TAGLINE_UNICODE));
        } else if style.width >= 34 {
            out.push_str(&paint_banner_lines(BANNER_CHROME, version, style));
            let rule_len = 30usize.min(style.width.saturating_sub(2));
            out.push(' ');
            out.push_str(&style.paint(Tone::Muted, &"─".repeat(rule_len)));
            out.push('\n');
            out.push(' ');
            let tag = if style.width >= BANNER_TAGLINE_UNICODE.chars().count() + 1 {
                BANNER_TAGLINE_UNICODE
            } else {
                "Systems language · ISO C99"
            };
            out.push_str(&style.paint(Tone::Accent, tag));
        } else {
            out.push_str(&style.paint(Tone::BrandTop, "◆ ISURUS"));
            out.push(' ');
            out.push_str(&style.paint(Tone::Success, &format!("v{version}")));
        }
    } else if style.width >= 52 {
        out.push_str(&paint_banner_lines(BANNER_ASCII, version, style));
        let rule_len = 48usize.min(style.width.saturating_sub(2));
        out.push(' ');
        out.push_str(&style.paint(Tone::Muted, &"-".repeat(rule_len)));
        out.push('\n');
        out.push(' ');
        out.push_str(&style.paint(Tone::Accent, BANNER_TAGLINE_ASCII));
    } else {
        out.push_str(&style.paint(Tone::BrandTop, "[ISURUS"));
        out.push(' ');
        out.push_str(&style.paint(Tone::Success, &format!("v{version}")));
        out.push_str(&style.paint(Tone::BrandTop, "]"));
        out.push(' ');
        out.push_str(&style.paint(Tone::Muted, "Systems language"));
    }

    out
}

/// Prints the ASCII banner to stderr on interactive terminals (or when `ISURUS_DISPLAY=rich`).
/// Falls back to a single-line header when piped so CI logs and scripts stay compact.
pub fn eprint_banner(version: &str) {
    let style = Style::detect(std::io::stderr().is_terminal(), 2);
    if style.rich {
        eprintln!("{}", render_banner(version, style));
        eprintln!();
    } else {
        eprintln!("Isurus v{} -- Systems language (static capabilities, ISO C99)", version);
    }
}

/// Prints a styled section heading for grouped CLI help output.
pub fn eprint_section(title: &str) {
    let style = Style::detect(std::io::stderr().is_terminal(), 2);
    eprintln!("{}", style.paint(Tone::Accent, title));
}

/// Prints a styled CLI usage line (`  isurus <cmd> <args...>`), highlighting the subcommand.
pub fn eprint_usage_cmd(cmd: &str, args: &str) {
    let style = Style::detect(std::io::stderr().is_terminal(), 2);
    if !style.rich {
        if args.is_empty() {
            eprintln!("  isurus {cmd}");
        } else {
            eprintln!("  isurus {cmd} {args}");
        }
        return;
    }
    let prefix = style.paint(Tone::Muted, "isurus");
    let sub = style.paint(Tone::Bold, cmd);
    if args.is_empty() {
        eprintln!("  {prefix} {sub}");
    } else {
        eprintln!("  {prefix} {sub} {}", style.paint(Tone::Muted, args));
    }
}

/// Prints the CLI display environment controls hint at the bottom of `--help` (rich mode only).
pub fn eprint_help_footer() {
    let style = Style::detect(std::io::stderr().is_terminal(), 2);
    if !style.rich {
        return;
    }
    eprintln!();
    eprintln!("{}", style.paint(Tone::Accent, "Display:"));
    eprintln!(
        "  {}  {}",
        style.paint(Tone::Bold, "ISURUS_DISPLAY=rich|plain"),
        style.paint(Tone::Muted, "Force rich terminal UI or plain script output")
    );
    eprintln!(
        "  {}                 {}",
        style.paint(Tone::Bold, "NO_COLOR=1"),
        style.paint(Tone::Muted, "Disable ANSI colour output")
    );
    eprintln!(
        "  {}               {}",
        style.paint(Tone::Bold, "ISURUS_ASCII=1"),
        style.paint(Tone::Muted, "Use 7-bit ASCII banner instead of Unicode blocks")
    );
}

/// Prints `isurus --version` — plain single line when piped, rich banner + metadata card on TTY.
pub fn print_version(version: &str, git_sha: &str, build_date: &str) {
    let style = Style::detect(std::io::stdout().is_terminal(), 1);
    if !style.rich {
        println!("isurus {} ({} {})", version, git_sha, build_date);
        return;
    }
    println!("{}", render_version_rich(version, git_sha, build_date, style));
}

fn render_version_rich(version: &str, git_sha: &str, build_date: &str, style: Style) -> String {
    let mut out = render_banner(version, style);
    out.push_str("\n\n");
    let target = format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS);
    let color_label = match style.color {
        ColorMode::TrueColor => "truecolor",
        ColorMode::Ansi16 => "ansi-16",
        ColorMode::None => "no-color",
    };
    let rows = [
        ("Version", format!("v{version}")),
        ("Commit", git_sha.to_string()),
        ("Built", build_date.to_string()),
        ("Host", target),
        ("Display", format!("rich ({}, {} cols)", color_label, style.width)),
    ];
    for (k, v) in rows {
        out.push_str(&format!(
            "  {}  {}\n",
            style.paint(Tone::Muted, &format!("{k:<8}")),
            style.paint(Tone::Bold, &v)
        ));
    }
    out.trim_end_matches('\n').to_string()
}

/// Prints the interactive REPL welcome banner with backend & quick commands.
pub fn print_repl_banner(version: &str, backend: &str) {
    let style = Style::detect(std::io::stdout().is_terminal(), 1);
    if !style.rich {
        println!(
            "Isurus REPL v{} — type :help for commands, :quit to exit",
            version
        );
        return;
    }
    println!("{}", render_banner(version, style));
    println!();
    println!(
        "  {} {}   {} {}   {}",
        style.paint(Tone::Muted, "Mode:"),
        style.paint(Tone::Bold, "Interactive REPL"),
        style.paint(Tone::Muted, "Backend:"),
        style.paint(Tone::Accent, backend),
        style.paint(Tone::Muted, "(:help, :type <expr>, :clear, :quit)")
    );
    println!();
}

/// Returns the REPL input prompt string (styled on TTY, plain `>>> ` otherwise).
pub fn repl_prompt() -> String {
    let style = Style::detect(std::io::stdout().is_terminal(), 1);
    if !style.rich {
        return ">>> ".to_string();
    }
    format!(
        "{}{} ",
        style.paint(Tone::BrandTop, "isurus"),
        style.paint(Tone::Accent, ">")
    )
}

/// Prints the REPL `:help` command table.
pub fn print_repl_help() {
    let style = Style::detect(std::io::stdout().is_terminal(), 1);
    if !style.rich {
        println!("Isurus REPL commands:");
        println!("  :help         Show this help");
        println!("  :type <expr>  Show inferred type of an expression");
        println!("  :clear        Reset session bindings and definitions");
        println!("  :quit, :exit  Exit the REPL");
        return;
    }
    println!("{}", style.paint(Tone::Accent, "Isurus REPL commands:"));
    let cmds = [
        (":help", "Show this help"),
        (":type <expr>", "Show inferred type of an expression"),
        (":clear", "Reset session bindings and definitions"),
        (":quit, :exit", "Exit the REPL"),
    ];
    for (cmd, desc) in cmds {
        println!(
            "  {}  {}",
            style.paint(Tone::Bold, &format!("{cmd:<14}")),
            style.paint(Tone::Muted, desc)
        );
    }
}

/// Prints a REPL `:type` result.
pub fn print_repl_type(ty: &str) {
    let style = Style::detect(std::io::stdout().is_terminal(), 1);
    if !style.rich {
        println!("{ty}");
    } else {
        println!("{} {}", style.paint(Tone::Muted, "type:"), style.paint(Tone::Accent, ty));
    }
}

/// Prints a concise status line (Cargo-style aligned badge) to stderr in rich mode,
/// or a plain message in non-TTY/plain mode.
pub fn eprint_status(badge: &str, detail: &str, ok: bool) {
    let style = Style::detect(std::io::stderr().is_terminal(), 2);
    if !style.rich {
        eprintln!("isurus: {} {}", badge.to_ascii_lowercase(), detail);
        return;
    }
    let tone = if ok { Tone::Success } else { Tone::Error };
    eprintln!(
        "  {} {}",
        style.paint(tone, &format!("{badge:>9}")),
        detail
    );
}

/// Prints a concise status line to stdout in rich mode, or `plain` verbatim when piped.
pub fn print_status_or_plain(badge: &str, detail: &str, ok: bool, plain: &str) {
    let style = Style::detect(std::io::stdout().is_terminal(), 1);
    if !style.rich {
        println!("{plain}");
        return;
    }
    let tone = if ok { Tone::Success } else { Tone::Error };
    println!("  {} {}", style.paint(tone, &format!("{badge:>9}")), detail);
}

/// Renders and prints `isurus doctor` checks as a structured table in rich mode,
/// or keeps the exact legacy plain format when piped.
pub fn print_doctor_report(
    version: &str,
    checks: &[(&str, &str, String)],
    elapsed: Duration,
) {
    let style = Style::detect(std::io::stdout().is_terminal(), 1);
    if !style.rich {
        println!("isurus doctor");
        for (status, name, detail) in checks {
            let tag = format!("[{status}]");
            println!("  {:<6} {}: {}", tag, name, detail);
        }
        return;
    }
    println!("{}", render_doctor_table(version, checks, elapsed, style));
}

fn render_doctor_table(
    version: &str,
    checks: &[(&str, &str, String)],
    elapsed: Duration,
    style: Style,
) -> String {
    let mut out = String::new();
    let rule_w = style.width.clamp(44, 96);
    out.push_str(&format!(
        "{} {} {}\n",
        style.paint(Tone::BrandTop, "isurus doctor"),
        style.paint(Tone::Success, &format!("v{version}")),
        style.paint(Tone::Muted, &format!("({})", format_duration(elapsed)))
    ));
    out.push_str(&style.paint(Tone::Muted, &"-".repeat(rule_w)));
    out.push('\n');

    let name_w = checks
        .iter()
        .map(|(_, n, _)| n.len())
        .max()
        .unwrap_or(8)
        .clamp(8, 22);
    out.push_str(&format!(
        "  {}  {}  {}\n",
        style.paint(Tone::Muted, &format!("{:<6}", "STATUS")),
        style.paint(Tone::Muted, &format!("{:<name_w$}", "CHECK")),
        style.paint(Tone::Muted, "DETAIL")
    ));

    let mut ok_count = 0usize;
    let mut warn_count = 0usize;
    let mut skip_count = 0usize;
    let mut fail_count = 0usize;
    let detail_max = style.width.saturating_sub(name_w + 14).max(24);

    for (status, name, detail) in checks {
        let upper = status.to_ascii_uppercase();
        let tone = match upper.as_str() {
            "OK" | "PASS" => {
                ok_count += 1;
                Tone::Success
            }
            "WARN" => {
                warn_count += 1;
                Tone::Warning
            }
            "SKIP" => {
                skip_count += 1;
                Tone::Muted
            }
            _ => {
                fail_count += 1;
                Tone::Error
            }
        };
        let badge = format!("[{upper}]");
        let clipped = truncate_str(detail, detail_max);
        out.push_str(&format!(
            "  {}  {}  {}\n",
            style.paint(tone, &format!("{badge:<6}")),
            style.paint(Tone::Bold, &format!("{name:<name_w$}")),
            clipped
        ));
    }

    out.push_str(&style.paint(Tone::Muted, &"-".repeat(rule_w)));
    out.push('\n');
    let summary_tone = if fail_count > 0 {
        Tone::Error
    } else if warn_count > 0 {
        Tone::Warning
    } else {
        Tone::Success
    };
    let summary = if skip_count > 0 {
        format!(
            "{} OK, {} WARN, {} SKIP, {} FAIL",
            ok_count, warn_count, skip_count, fail_count
        )
    } else {
        format!("{} OK, {} WARN, {} FAIL", ok_count, warn_count, fail_count)
    };
    out.push_str(&format!(
        "  {}  {}",
        style.paint(summary_tone, &summary),
        style.paint(Tone::Muted, &format!("in {}", format_duration(elapsed)))
    ));
    out
}

/// Prints a formatted table for `isurus build --targets` matrix builds.
pub fn print_target_matrix(rows: &[(String, String, usize, String, String)], elapsed: Duration) {
    let style = Style::detect(std::io::stdout().is_terminal(), 1);
    if !style.rich {
        println!(
            "{:<28} {:<14} {:>10}  {:<16}  {}",
            "TARGET", "BACKEND", "BYTES", "SHA256", "OUTPUT"
        );
        for (t, backend, size, digest, outp) in rows {
            println!(
                "{:<28} {:<14} {:>10}  {:<16}  {}",
                t,
                backend,
                size,
                &digest[..digest.len().min(16)],
                outp
            );
        }
        return;
    }
    let rule_w = style.width.clamp(50, 108);
    println!(
        "{} {}",
        style.paint(Tone::BrandTop, "Build Matrix"),
        style.paint(
            Tone::Muted,
            &format!("({} targets in {})", rows.len(), format_duration(elapsed))
        )
    );
    println!("{}", style.paint(Tone::Muted, &"-".repeat(rule_w)));
    println!(
        "  {}  {}  {}  {}  {}",
        style.paint(Tone::Muted, &format!("{:<26}", "TARGET")),
        style.paint(Tone::Muted, &format!("{:<12}", "BACKEND")),
        style.paint(Tone::Muted, &format!("{:>10}", "SIZE")),
        style.paint(Tone::Muted, &format!("{:<16}", "SHA256")),
        style.paint(Tone::Muted, "OUTPUT")
    );
    for (t, backend, size, digest, outp) in rows {
        println!(
            "  {}  {}  {}  {}  {}",
            style.paint(Tone::Bold, &format!("{t:<26}")),
            style.paint(Tone::Accent, &format!("{backend:<12}")),
            style.paint(Tone::Success, &format!("{:>10}", format_bytes(*size as u64))),
            style.paint(Tone::Muted, &format!("{:<16}", &digest[..digest.len().min(16)])),
            outp
        );
    }
    println!("{}", style.paint(Tone::Muted, &"-".repeat(rule_w)));
}

/// Prints a full test report: styled badges + adaptive progress bar + elapsed time on TTY,
/// or exact `TestReport::format_human()` when piped.
pub fn print_test_report(report: &crate::tester::TestReport, elapsed: Duration) {
    let style = Style::detect(std::io::stdout().is_terminal(), 1);
    if !style.rich {
        print!("{}", report.format_human());
        return;
    }
    println!("{}", render_test_report(report, elapsed, style));
}

fn render_test_report(
    report: &crate::tester::TestReport,
    elapsed: Duration,
    style: Style,
) -> String {
    let mut out = String::new();
    for c in &report.cases {
        if c.passed {
            out.push_str(&format!(
                "  {} {}\n",
                style.paint(Tone::Success, "[PASS]"),
                c.name
            ));
        } else {
            out.push_str(&format!(
                "  {} {}\n",
                style.paint(Tone::Error, "[FAIL]"),
                style.paint(Tone::Bold, &c.name)
            ));
            let err = c.error.as_deref().unwrap_or("assertion failed");
            out.push_str(&format!(
                "         {}\n",
                style.paint(Tone::Error, err)
            ));
        }
    }
    let total = report.cases.len();
    if total > 0 {
        out.push_str(&render_bar_with_time(report.passed, total, Some(elapsed), style));
    } else {
        out.push_str(&format!(
            "  {} {}",
            style.paint(Tone::Muted, "0 tests ran"),
            style.paint(Tone::Muted, &format!("({})", format_duration(elapsed)))
        ));
    }
    out
}

/// Prints one diagnostic to stderr.
pub fn eprint_diag(d: &Diagnostic) {
    let style = Style::detect(std::io::stderr().is_terminal(), 2);
    if !style.rich {
        eprintln!("{}", d.format_human());
        return;
    }
    let source = std::fs::read_to_string(&d.file).ok();
    eprintln!("{}", render_diag(d, source.as_deref(), style));
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Severity {
    Error,
    Warning,
    Note,
}

fn classify_severity(code: &str) -> Severity {
    if code.starts_with('W') {
        Severity::Warning
    } else if code.starts_with('N') || code.starts_with('I') {
        Severity::Note
    } else {
        Severity::Error
    }
}

fn render_diag(d: &Diagnostic, source: Option<&str>, style: Style) -> String {
    let sev = classify_severity(d.code);
    let (sev_label, sev_tone) = match sev {
        Severity::Error => ("error", Tone::Error),
        Severity::Warning => ("warning", Tone::Warning),
        Severity::Note => ("note", Tone::Accent),
    };

    // 1:1 marks a problem with the whole file, such as a checksum mismatch.
    let lines_opt: Option<Vec<&str>> = source
        .filter(|_| d.col > 0 && (d.line, d.col) != (1, 1))
        .map(|s| s.lines().collect());
    let has_excerpt = lines_opt
        .as_ref()
        .and_then(|ls| ls.get(d.line.checked_sub(1)?))
        .is_some();

    if !has_excerpt {
        // Keep whole-file / no-source diagnostics compact and consistent with plain output.
        let mut out = format!(
            "{} {}:{}:{}: {}",
            style.paint(sev_tone, &format!("[{}]", d.code)),
            d.file,
            d.line,
            d.col,
            d.message
        );
        if let Some(patch) = &d.suggested_patch {
            out.push_str(&format!("\n  {} {}", style.paint(Tone::Accent, "hint:"), patch));
        }
        return out;
    }

    let lines = lines_opt.expect("checked has_excerpt");
    let idx = d.line - 1;
    let prev_line = idx.checked_sub(1).and_then(|i| lines.get(i).copied());
    let target_line = lines[idx];
    let next_line = lines.get(idx + 1).copied();

    let mut out = format!(
        "{}: {}\n",
        style.paint(sev_tone, &format!("{sev_label}[{}]", d.code)),
        style.paint(Tone::Bold, &d.message)
    );
    out.push_str(&render_excerpt_with_context(
        &d.file,
        d.line,
        d.col,
        prev_line,
        target_line,
        next_line,
        sev_tone,
        style,
    ));
    if let Some(patch) = &d.suggested_patch {
        out.push_str(&format!(
            "\n  {} {} {}",
            style.paint(Tone::Primary, "="),
            style.paint(Tone::Accent, "hint:"),
            patch
        ));
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn render_excerpt_with_context(
    file: &str,
    line_no: usize,
    col: usize,
    prev_line: Option<&str>,
    line: &str,
    next_line: Option<&str>,
    sev_tone: Tone,
    style: Style,
) -> String {
    let max_line_no = if next_line.is_some() { line_no + 1 } else { line_no };
    let num_w = max_line_no.to_string().len();
    let gutter = " ".repeat(num_w);
    let bar = style.paint(Tone::Primary, "|");
    let max_excerpt = style
        .width
        .saturating_sub(num_w + 10)
        .clamp(MIN_EXCERPT, MAX_EXCERPT);

    let chars: Vec<char> = line.trim_end().chars().collect();
    let at = (col - 1).min(chars.len());
    let mut end = at;
    while end < chars.len() && (chars[end].is_alphanumeric() || chars[end] == '_') {
        end += 1;
    }
    let end = end.max(at + 1);

    let start = if chars.len() > max_excerpt {
        at.saturating_sub(max_excerpt / 2)
    } else {
        0
    };
    let stop = chars.len().min(start + max_excerpt);
    let lead = if start > 0 { "..." } else { "" };
    let tail = if stop < chars.len() { "..." } else { "" };

    let clean = |c: char| match c {
        '\t' => ' ',
        c if is_unsafe_to_print(c) => '?',
        c => c,
    };
    let text: String = chars[start..stop].iter().copied().map(clean).collect();
    let width = |from: usize, to: usize| -> usize {
        chars[from.min(stop)..to.min(stop)]
            .iter()
            .map(|&c| char_width(clean(c)))
            .sum()
    };
    let pad = " ".repeat(lead.len() + width(start, at));
    let mark = format!("^{}", "~".repeat(width(at, end).saturating_sub(1)));

    let mut out = format!(
        " {gutter}{} {}:{}:{}\n {gutter} {bar}",
        style.paint(Tone::Primary, "-->"),
        file,
        line_no,
        col
    );

    if let Some(prev) = prev_line {
        let prev_text = sanitize_context_line(prev, max_excerpt);
        let pno = format!("{:>num_w$}", line_no - 1);
        out.push_str(&format!(
            "\n {} {bar} {}",
            style.paint(Tone::Muted, &pno),
            style.paint(Tone::Muted, &prev_text)
        ));
    }

    let lno = format!("{:>num_w$}", line_no);
    out.push_str(&format!(
        "\n {} {bar} {lead}{text}{tail}\n {gutter} {bar} {pad}{}",
        style.paint(Tone::Primary, &lno),
        style.paint(sev_tone, &mark)
    ));

    if let Some(next) = next_line {
        let next_text = sanitize_context_line(next, max_excerpt);
        let nno = format!("{:>num_w$}", line_no + 1);
        out.push_str(&format!(
            "\n {} {bar} {}",
            style.paint(Tone::Muted, &nno),
            style.paint(Tone::Muted, &next_text)
        ));
    }

    out
}

fn sanitize_context_line(line: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut count = 0usize;
    let trimmed = line.trim_end();
    for c in trimmed.chars() {
        if count >= max_chars {
            out.push_str("...");
            break;
        }
        let cleaned = match c {
            '\t' => ' ',
            ch if is_unsafe_to_print(ch) => '?',
            ch => ch,
        };
        out.push(cleaned);
        count += 1;
    }
    out
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max_chars || max_chars <= 3 {
        return s.to_string();
    }
    let prefix: String = chars[..max_chars - 3].iter().collect();
    format!("{prefix}...")
}

fn render_bar_with_time(
    passed: usize,
    total: usize,
    elapsed: Option<Duration>,
    style: Style,
) -> String {
    let bar_width = if style.width < 56 {
        style.width.saturating_sub(28).clamp(10, DEFAULT_BAR_WIDTH)
    } else {
        DEFAULT_BAR_WIDTH
    };
    // Rounds down, so the bar is full only when every test passed.
    let clamped = passed.min(total);
    let filled = clamped * bar_width / total;
    let pct = clamped * 100 / total;
    let tone = if passed == total { Tone::Success } else { Tone::Error };
    let bar = format!("{}{}", "#".repeat(filled), "-".repeat(bar_width - filled));
    let base = format!(
        "[{}] {}/{} passed ({}%)",
        style.paint(tone, &bar),
        passed,
        total,
        pct
    );
    match elapsed {
        Some(d) => format!("{} {}", base, style.paint(Tone::Muted, &format!("in {}", format_duration(d)))),
        None => base,
    }
}

/// Control and bidirectional characters could rewrite or reorder what the terminal shows.
fn is_unsafe_to_print(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{200b}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2066}'..='\u{2069}'
                | '\u{feff}'
        )
}

/// Terminal columns used by a character: 0 for combining marks (including Thai vowels
/// and tone marks), 2 for East Asian wide characters and emoji, otherwise 1.
fn char_width(c: char) -> usize {
    match c {
        '\u{0300}'..='\u{036f}'
        | '\u{0e31}'
        | '\u{0e34}'..='\u{0e3a}'
        | '\u{0e47}'..='\u{0e4e}'
        | '\u{fe00}'..='\u{fe0f}' => 0,
        '\u{1100}'..='\u{115f}'
        | '\u{2e80}'..='\u{a4cf}'
        | '\u{ac00}'..='\u{d7a3}'
        | '\u{f900}'..='\u{faff}'
        | '\u{fe30}'..='\u{fe6f}'
        | '\u{ff00}'..='\u{ff60}'
        | '\u{ffe0}'..='\u{ffe6}'
        | '\u{1f300}'..='\u{1f64f}'
        | '\u{1f900}'..='\u{1f9ff}'
        | '\u{20000}'..='\u{3fffd}' => 2,
        _ => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ASCII_WIDE: Style = Style {
        rich: true,
        color: ColorMode::None,
        unicode: false,
        width: 80,
    };

    const UNICODE_WIDE: Style = Style {
        rich: true,
        color: ColorMode::None,
        unicode: true,
        width: 80,
    };

    const UNICODE_COMPACT: Style = Style {
        rich: true,
        color: ColorMode::None,
        unicode: true,
        width: 48,
    };

    const ASCII_MINI: Style = Style {
        rich: true,
        color: ColorMode::None,
        unicode: false,
        width: 36,
    };

    const TRUECOLOR_WIDE: Style = Style {
        rich: true,
        color: ColorMode::TrueColor,
        unicode: true,
        width: 80,
    };

    fn diag(line: usize, col: usize) -> Diagnostic {
        Diagnostic::new("E201_UNKNOWN_SYMBOL", "a.isr", line, col, "unknown").with_patch("fix it")
    }

    #[test]
    fn banner_renders_unicode_block_chrome_and_ascii_fallback() {
        let block = render_banner("3.5.0", UNICODE_WIDE);
        assert!(block.contains("██╗"), "{block}");
        assert!(block.contains("v3.5.0"), "{block}");
        assert!(block.contains("Systems language"), "{block}");
        assert!(block.lines().all(|l| l.chars().count() <= 80), "{block}");

        let chrome = render_banner("3.5.0", UNICODE_COMPACT);
        assert!(chrome.contains("╦ ╔═╗"), "{chrome}");
        assert!(chrome.contains("v3.5.0"), "{chrome}");
        assert!(chrome.lines().all(|l| l.chars().count() <= 48), "{chrome}");

        let ascii = render_banner("3.5.0", ASCII_WIDE);
        assert!(ascii.is_ascii(), "ASCII fallback must remain 7-bit ASCII");
        assert!(ascii.contains("|_| \\_\\"), "{ascii}");
        assert!(ascii.contains("v3.5.0"), "{ascii}");

        let mini = render_banner("3.5.0", ASCII_MINI);
        assert!(mini.is_ascii());
        assert_eq!(mini.lines().count(), 1);
        assert!(mini.contains("ISURUS") && mini.contains("v3.5.0"), "{mini}");
    }

    #[test]
    fn truecolor_emits_rgb_escapes_and_no_color_strips_them() {
        let colored = render_banner("3.5.0", TRUECOLOR_WIDE);
        assert!(colored.contains("\x1b[38;2;"), "{colored}");
        let plain = render_banner("3.5.0", UNICODE_WIDE);
        assert!(!plain.contains('\x1b'), "{plain}");
    }

    #[test]
    fn excerpt_points_at_symbol_with_context_lines() {
        let src = "mod a\nlet x = total\nprint(x)\n";
        let got = render_diag(&diag(2, 9), Some(src), ASCII_WIDE);
        assert!(got.contains("error[E201_UNKNOWN_SYMBOL]: unknown"), "{got}");
        assert!(got.contains("--> a.isr:2:9"), "{got}");
        assert!(got.contains("1 | mod a"), "{got}");
        assert!(got.contains("2 | let x = total"), "{got}");
        assert!(got.contains("  |         ^~~~~"), "{got}");
        assert!(got.contains("3 | print(x)"), "{got}");
        assert!(got.contains("= hint: fix it"), "{got}");
    }

    #[test]
    fn warning_severity_uses_warning_label() {
        let w = Diagnostic::new("W010_YANKED_DEP", "a.isr", 2, 1, "dep yanked");
        let got = render_diag(&w, Some("mod a\nimport foo\n"), ASCII_WIDE);
        assert!(got.starts_with("warning[W010_YANKED_DEP]: dep yanked"), "{got}");
    }

    #[test]
    fn first_line_and_hint_match_plain_output() {
        let d = diag(1, 1);
        assert_eq!(render_diag(&d, Some("mod a\n"), ASCII_WIDE), d.format_human());
        assert_eq!(render_diag(&diag(9, 9), Some("mod a\n"), ASCII_WIDE), diag(9, 9).format_human());
        assert_eq!(render_diag(&diag(0, 0), Some("mod a\n"), ASCII_WIDE), diag(0, 0).format_human());
        assert_eq!(render_diag(&diag(2, 2), None, ASCII_WIDE), diag(2, 2).format_human());
    }

    #[test]
    fn caret_lines_up_after_thai_and_wide_text() {
        // "ที่" is one column (two marks sit above the consonant); "中" is two.
        let got = render_excerpt_with_context(
            "a.isr",
            1,
            8,
            None,
            "\"ที่中\" x",
            None,
            Tone::Error,
            ASCII_WIDE,
        );
        assert!(got.ends_with("\n   |       ^"), "{got}");
    }

    #[test]
    fn long_lines_are_cropped_around_the_caret() {
        let line = format!("{}bad{}", " ".repeat(300), "y".repeat(300));
        let got = render_excerpt_with_context(
            "a.isr",
            7,
            301,
            None,
            &line,
            None,
            Tone::Error,
            ASCII_WIDE,
        );
        for row in got.lines() {
            assert!(row.chars().count() <= 92, "{row}");
        }
        let rows: Vec<&str> = got.lines().collect();
        // rows[0] = --> a.isr:7:301, rows[1] = |, rows[2] = 7 | ...bad..., rows[3] = | ...^~~
        assert_eq!(rows[2].find("bad"), rows[3].find('^'));
    }

    #[test]
    fn source_cannot_inject_terminal_escapes() {
        let got = render_excerpt_with_context(
            "a.isr",
            1,
            1,
            None,
            "x \u{1b}[2J\u{202e}y",
            None,
            Tone::Error,
            ASCII_WIDE,
        );
        assert!(got.contains("x ?[2J?y"), "{got}");
    }

    #[test]
    fn bar_is_full_only_when_everything_passed() {
        assert_eq!(
            render_bar_with_time(3, 3, None, ASCII_WIDE),
            format!("[{}] 3/3 passed (100%)", "#".repeat(30))
        );
        assert!(render_bar_with_time(999, 1000, None, ASCII_WIDE).contains("#-]"));
        assert!(render_bar_with_time(999, 1000, None, ASCII_WIDE).contains("(99%)"));
        assert_eq!(
            render_bar_with_time(0, 2, None, ASCII_WIDE),
            format!("[{}] 0/2 passed (0%)", "-".repeat(30))
        );
        let timed = render_bar_with_time(4, 4, Some(Duration::from_millis(42)), ASCII_WIDE);
        assert!(timed.ends_with("in 42ms"), "{timed}");
    }

    #[test]
    fn doctor_table_formats_badges_and_summary() {
        let checks = vec![
            ("ok", "compiler", "clang 18.1".to_string()),
            ("warn", "lockfile", "no isurus.lock".to_string()),
            ("skip", "manifest", "skipped".to_string()),
        ];
        let out = render_doctor_table("3.5.0", &checks, Duration::from_millis(12), ASCII_WIDE);
        assert!(out.contains("isurus doctor v3.5.0 (12ms)"), "{out}");
        assert!(out.contains("[OK]"), "{out}");
        assert!(out.contains("[WARN]"), "{out}");
        assert!(out.contains("[SKIP]"), "{out}");
        assert!(out.contains("1 OK, 1 WARN, 1 SKIP, 0 FAIL"), "{out}");
    }

    #[test]
    fn version_card_contains_metadata_fields() {
        let out = render_version_rich("3.5.0", "abc1234", "2026-12-27", ASCII_WIDE);
        assert!(out.contains("v3.5.0"), "{out}");
        assert!(out.contains("abc1234"), "{out}");
        assert!(out.contains("2026-12-27"), "{out}");
        assert!(out.contains("80 cols"), "{out}");
    }
}
