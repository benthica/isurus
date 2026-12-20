#[derive(Debug, Clone)]
pub struct Diagnostic {
    pub code: &'static str,
    pub file: String,
    pub line: usize,
    pub col: usize,
    pub message: String,
    pub suggested_patch: Option<String>,
}

impl Diagnostic {
    pub fn new(
        code: &'static str,
        file: impl Into<String>,
        line: usize,
        col: usize,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code,
            file: file.into(),
            line,
            col,
            message: message.into(),
            suggested_patch: None,
        }
    }

    pub fn with_patch(mut self, patch: impl Into<String>) -> Self {
        self.suggested_patch = Some(patch.into());
        self
    }

    pub fn format_human(&self) -> String {
        let mut s = format!(
            "[{}] {}:{}:{}: {}",
            self.code, self.file, self.line, self.col, self.message
        );
        if let Some(patch) = &self.suggested_patch {
            s.push_str(&format!("\n  hint: {}", patch));
        }
        s
    }

    pub fn to_json(&self) -> String {
        let patch = match &self.suggested_patch {
            Some(p) => format!("\"{}\"", json_escape(p)),
            None => "null".to_string(),
        };
        format!(
            "{{\"code\":\"{}\",\"file\":\"{}\",\"line\":{},\"col\":{},\"message\":\"{}\",\"suggested_patch\":{}}}",
            json_escape(self.code),
            json_escape(&self.file),
            self.line,
            self.col,
            json_escape(&self.message),
            patch
        )
    }
}

pub fn format_json_report(diags: &[Diagnostic]) -> String {
    let ok = diags.is_empty();
    let items: Vec<String> = diags.iter().map(|d| d.to_json()).collect();
    format!(
        "{{\"ok\":{},\"count\":{},\"diagnostics\":[{}]}}",
        ok,
        diags.len(),
        items.join(",")
    )
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}
