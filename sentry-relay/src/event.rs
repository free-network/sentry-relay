//! Sentry events for errors in web apps: a JS `Error.stack` as Sentry frames (wasm
//! frames as code offsets in the app's wasm, which Sentry symbolicates with the debug
//! file uploaded for its build id) and the event around them.
use serde_json::{Value, json};

/// Frames oldest first, as Sentry wants them. Understands Chrome's
/// `    at name (url:wasm-function[7]:0x1a2b)` / `    at name (url:12:5)` and
/// Firefox's `name@url:wasm-function[7]:0x1a2b` / `name@url:12:5`.
pub fn frames(stack: &str) -> Vec<Value> {
    let mut out: Vec<Value> = stack.lines().filter_map(frame).collect();
    out.reverse();
    out
}

fn frame(line: &str) -> Option<Value> {
    let line = line.trim();
    let (function, location) = if let Some(rest) = line.strip_prefix("at ") {
        match rest.rsplit_once(" (") {
            Some((f, loc)) => (Some(f), loc.strip_suffix(')').unwrap_or(loc)),
            None => (None, rest),
        }
    } else if let Some((f, loc)) = line.split_once('@') {
        ((!f.is_empty()).then_some(f), loc)
    } else {
        return None;
    };
    if let Some((file, rest)) = location.split_once(":wasm-function[") {
        let addr = rest.split_once("]:")?.1;
        if !addr.starts_with("0x") {
            return None;
        }
        let mut f = json!({
            "filename": file,
            "instruction_addr": addr,
            "addr_mode": "rel:0",
            "platform": "native",
            "in_app": true,
        });
        if let Some(name) = function {
            f["function"] = name.into();
        }
        return Some(f);
    }
    // url:line:col
    let (rest, col) = location.rsplit_once(':')?;
    let (file, line) = rest.rsplit_once(':')?;
    let (line, col) = (line.parse::<u32>().ok()?, col.parse::<u32>().ok()?);
    let mut f = json!({ "filename": file, "lineno": line, "colno": col, "in_app": false });
    if let Some(name) = function {
        f["function"] = name.into();
    }
    Some(f)
}

/// An error to report.
pub struct Exception {
    /// `fatal` for a panic, `error` otherwise.
    pub level: &'static str,
    /// The exception type shown in Sentry (`panic`, `Error`, …).
    pub kind: String,
    pub message: String,
    /// `Error.stack` text; may be empty.
    pub stack: String,
    /// Where it happened, when the stack has no frames (a panic's file and line).
    pub location: Option<(String, u32)>,
}

/// Who reports: release (`app@version`) and environment.
#[derive(Clone)]
pub struct App {
    pub release: String,
    pub environment: String,
}

/// The Sentry event for `e`, at `timestamp` (seconds since 1970). `build_id` is the
/// app wasm's `build_id` section (hex): with it, wasm frames are symbolicated.
pub fn exception_event(app: &App, e: &Exception, timestamp: f64, build_id: Option<&str>) -> Value {
    let mut frames = frames(&e.stack);
    if frames.is_empty()
        && let Some((file, line)) = &e.location
    {
        frames.push(json!({ "filename": file, "lineno": line, "in_app": true }));
    }
    // Wasm frames point at image 0: the app's wasm.
    let wasm_file = frames
        .iter()
        .find(|f| f.get("addr_mode").is_some())
        .and_then(|f| f["filename"].as_str().map(str::to_owned));
    let debug_meta = match (wasm_file, build_id) {
        (Some(file), Some(id)) => json!({ "images": [wasm_image(id, &file)] }),
        _ => Value::Null,
    };
    // A panic's frames start in the same panic machinery whatever panicked, so Sentry's
    // default grouping would put every panic into one issue; group by where it happened.
    let fingerprint = match &e.location {
        Some((file, line)) => json!([e.kind, file, line.to_string()]),
        None => json!(["{{ default }}"]),
    };
    json!({
        "fingerprint": fingerprint,
        "level": e.level,
        "platform": "native",
        "timestamp": timestamp,
        "release": app.release,
        "environment": app.environment,
        "exception": { "values": [{
            "type": e.kind,
            "value": e.message,
            "stacktrace": if frames.is_empty() { Value::Null } else { json!({ "frames": frames }) },
        }]},
        "debug_meta": debug_meta,
        "extra": { "js_stack": e.stack },
    })
}

/// The Sentry debug image of a wasm module with `build_id` (its `build_id` custom
/// section, hex) loaded from `code_file`, as `@sentry/wasm` reports it.
pub fn wasm_image(build_id: &str, code_file: &str) -> Value {
    let mut debug_id: String = build_id.chars().chain(std::iter::repeat('0')).take(32).collect();
    debug_id.push('0');
    json!({ "type": "wasm", "code_id": build_id, "code_file": code_file, "debug_id": debug_id })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chrome_and_firefox_stacks() {
        let chrome = "Error\n    at clover_ui::report::capture::h1 (http://n/v1/x/assets/clover-ui_bg.wasm:wasm-function[812]:0x1a2b3)\n    at http://n/v1/x/assets/clover-ui_bg.wasm:wasm-function[9]:0xff\n    at HTMLDocument.handler (http://n/v1/x/assets/clover-ui.js:120:7)";
        let f = frames(chrome);
        assert_eq!(f.len(), 3);
        // Oldest first.
        assert_eq!(f[0]["function"], "HTMLDocument.handler");
        assert_eq!(f[0]["lineno"], 120);
        assert_eq!(f[2]["instruction_addr"], "0x1a2b3");
        assert_eq!(f[2]["addr_mode"], "rel:0");
        assert_eq!(f[2]["filename"], "http://n/v1/x/assets/clover-ui_bg.wasm");
        assert_eq!(f[2]["function"], "clover_ui::report::capture::h1");
        assert!(f[1].get("function").is_none());

        let firefox = "capture@http://n/a.wasm:wasm-function[4]:0x10\n@http://n/a.js:3:9";
        let f = frames(firefox);
        assert_eq!(f[1]["instruction_addr"], "0x10");
        assert_eq!(f[0]["colno"], 9);
        assert!(frames("Error: boom").is_empty());
    }

    #[test]
    fn event_with_wasm_image() {
        let app = App { release: "a@1".into(), environment: "production".into() };
        let e = Exception {
            level: "fatal",
            kind: "panic".into(),
            message: "boom".into(),
            stack: "Error\n    at f (http://n/a.wasm:wasm-function[1]:0x2)".into(),
            location: Some(("src/x.rs".into(), 3)),
        };
        let ev = exception_event(&app, &e, 1.5, Some("ab"));
        assert_eq!(ev["fingerprint"], json!(["panic", "src/x.rs", "3"]));
        assert_eq!(ev["debug_meta"]["images"][0]["code_file"], "http://n/a.wasm");
        assert_eq!(ev["exception"]["values"][0]["stacktrace"]["frames"][0]["instruction_addr"], "0x2");
        let e = Exception { stack: String::new(), ..e };
        let ev = exception_event(&app, &e, 1.5, None);
        assert_eq!(ev["exception"]["values"][0]["stacktrace"]["frames"][0]["lineno"], 3);
        assert!(ev["debug_meta"].is_null());
    }

    #[test]
    fn image_debug_id() {
        let i = wasm_image("ab12", "u");
        assert_eq!(i["debug_id"].as_str().unwrap().len(), 33);
        assert!(i["debug_id"].as_str().unwrap().starts_with("ab120000"));
    }
}
