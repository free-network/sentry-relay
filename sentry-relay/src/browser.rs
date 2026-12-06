//! Error reports from a Freenet web app (wasm in the browser), feature `browser`.
//!
//! [`install`] puts a panic hook in front of the current one and listens for uncaught
//! errors and unhandled rejections. While [`set_enabled`] is on, each becomes a Sentry
//! event ([`crate::event`]), sealed to the relay and pushed into the source's inbox.
//! Nothing is captured while off, and at most [`Options::max_reports`] per page load.
//!
//! Delivery survives a panic: wasm aborts right after the panic hook, so nothing
//! asynchronous in wasm would run. The hook builds, seals and encodes the whole UPDATE
//! request synchronously, and a small plain-JS sender sends it over a WebSocket of its
//! own. The inbox's key is resolved beforehand, through the app's node connection
//! ([`Node`]); reports made before that are queued until it is known (a panic in that
//! window is lost).
//!
//! Errors the app handles itself are not seen; report those with [`report`].

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use freenet_stdlib::client_api::{ClientRequest, ContractRequest};
use freenet_stdlib::prelude::{ContractInstanceId, ContractKey, StateDelta, UpdateData};
use wasm_bindgen::closure::Closure;
use wasm_bindgen::{JsCast, JsValue};

use crate::Address;
use crate::event::{App, Exception, exception_event};

/// The app's connection to its node, to resolve the relay's pointer once.
#[allow(async_fn_in_trait)] // single-threaded wasm; no Send bound wanted
pub trait Node {
    /// The state of `id` (the relay's pointer).
    async fn get_state(&self, id: ContractInstanceId) -> Result<Vec<u8>, String>;
}

pub struct Options {
    pub app: App,
    /// Reports per page load; a panic loop must not flood the inbox.
    pub max_reports: u32,
}

struct State {
    options: Options,
    address: Address,
    /// The node's WebSocket API, for the JS sender.
    url: String,
    /// `(url, bytes)`: opens a socket, sends, closes. Plain JS, so it still works after
    /// wasm aborted on a panic.
    sender: js_sys::Function,
    inbox: Option<ContractKey>,
    /// Envelopes reported before the inbox was known.
    queued: Vec<Vec<u8>>,
}

thread_local! {
    static ON: Cell<bool> = const { Cell::new(false) };
    static SENT: Cell<u32> = const { Cell::new(0) };
    /// A panic was reported: wasm has aborted, and whatever fails after it is noise.
    static DEAD: Cell<bool> = const { Cell::new(false) };
    static STATE: RefCell<Option<State>> = const { RefCell::new(None) };
}

const SENDER: &str = "const ws = new WebSocket(url); ws.binaryType = 'arraybuffer'; \
    const done = () => { try { ws.close(); } catch (e) {} }; \
    ws.onopen = () => { ws.send(bytes); setTimeout(done, 15000); }; \
    ws.onmessage = done; ws.onerror = () => console.warn('error report not sent: the node refused the socket');";

pub fn set_enabled(on: bool) {
    ON.set(on);
}

pub fn enabled() -> bool {
    ON.get()
}

/// Start capturing (sending only while enabled). Call once, after any framework that
/// sets its own panic hook has started, so this one runs first and then calls it.
pub fn install<N: Node + 'static>(address: Address, node: Rc<N>, options: Options) {
    let url = match websocket_url() {
        Ok(u) => u,
        Err(e) => {
            web_sys::console::error_1(&format!("error reports are off: {e}").into());
            return;
        }
    };
    let pointer = address.pointer_id();
    STATE.set(Some(State {
        options,
        address,
        url,
        sender: js_sys::Function::new_with_args("url, bytes", SENDER),
        inbox: None,
        queued: Vec::new(),
    }));
    // Resolve the inbox now, while wasm runs; retried a few times (the node may still
    // be connecting).
    wasm_bindgen_futures::spawn_local(async move {
        for attempt in 0..5 {
            match node.get_state(pointer).await {
                Ok(state) => {
                    let resolved = STATE.with_borrow_mut(|s| {
                        let s = s.as_mut().expect("installed");
                        s.address.inbox_key(&state).map(|k| {
                            s.inbox = Some(k);
                            std::mem::take(&mut s.queued)
                        })
                    });
                    match resolved {
                        Ok(queued) => queued.into_iter().for_each(deliver),
                        Err(e) => web_sys::console::warn_1(&format!("error reports: relay pointer: {e}").into()),
                    }
                    return;
                }
                Err(e) if attempt == 4 => {
                    web_sys::console::warn_1(&format!("error reports: relay pointer: {e}").into());
                }
                Err(_) => sleep_ms(2_000 << attempt).await,
            }
        }
    });

    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let message = info
            .payload()
            .downcast_ref::<&str>()
            .map(|s| s.to_string())
            .or_else(|| info.payload().downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "panic".into());
        report(Exception {
            level: "fatal",
            kind: "panic".into(),
            message,
            stack: stack_of(&js_sys::Error::new("")),
            location: info.location().map(|l| (l.file().to_owned(), l.line())),
        });
        previous(info);
    }));

    let Some(window) = web_sys::window() else {
        return;
    };
    let on_error = Closure::<dyn Fn(web_sys::ErrorEvent)>::new(|e: web_sys::ErrorEvent| {
        report(Exception {
            level: "error",
            kind: "Error".into(),
            message: e.message(),
            stack: stack_of(&e.error()),
            location: (!e.filename().is_empty()).then(|| (e.filename(), e.lineno())),
        });
    });
    let on_rejection = Closure::<dyn Fn(web_sys::PromiseRejectionEvent)>::new(
        |e: web_sys::PromiseRejectionEvent| {
            let reason = e.reason();
            report(Exception {
                level: "error",
                kind: "UnhandledRejection".into(),
                message: reason
                    .dyn_ref::<js_sys::Error>()
                    .map(|err| String::from(err.message()))
                    .or_else(|| reason.as_string())
                    .unwrap_or_else(|| "unhandled rejection".into()),
                stack: stack_of(&reason),
                location: None,
            });
        },
    );
    let _ = window.add_event_listener_with_callback("error", on_error.as_ref().unchecked_ref());
    let _ = window
        .add_event_listener_with_callback("unhandledrejection", on_rejection.as_ref().unchecked_ref());
    // They live as long as the page.
    on_error.forget();
    on_rejection.forget();
}

/// Report `e` (also for errors the app handles itself), if installed and enabled.
/// Report `e` (also for errors the app handles itself), if installed and enabled.
/// Synchronous: safe in a panic hook.
pub fn report(e: Exception) {
    if !ON.get() || DEAD.get() || SENT.get() >= STATE.with_borrow(|s| s.as_ref().map_or(0, |s| s.options.max_reports)) {
        return;
    }
    SENT.set(SENT.get() + 1);
    if e.level == "fatal" {
        DEAD.set(true);
    }
    let Some(event) = STATE.with_borrow(|s| {
        s.as_ref().map(|s| {
            exception_event(&s.options.app, &e, js_sys::Date::now() / 1000.0, build_id().as_deref())
        })
    }) else {
        return;
    };
    deliver(crate::event_envelope(event));
}

/// Seal `envelope` and send it, or queue it until the inbox is known.
fn deliver(envelope: Vec<u8>) {
    let ready = STATE.with_borrow_mut(|s| {
        let s = s.as_mut()?;
        match &s.inbox {
            Some(k) => Some((s.address.clone(), k.clone(), s.url.clone(), s.sender.clone())),
            None => {
                s.queued.push(envelope.clone());
                None
            }
        }
    });
    let Some((address, inbox, url, sender)) = ready else {
        return;
    };
    let request = address.push(&envelope).and_then(|delta| {
        bincode::serialize(&ClientRequest::ContractOp(ContractRequest::Update {
            key: inbox,
            data: UpdateData::Delta(StateDelta::from(delta)),
        }))
        .map_err(|e| format!("encoding the request: {e}"))
    });
    match request {
        Ok(bytes) => {
            let bytes = js_sys::Uint8Array::from(bytes.as_slice());
            if let Err(e) = sender.call2(&JsValue::NULL, &url.into(), &bytes) {
                web_sys::console::warn_1(&e);
            }
        }
        Err(e) => web_sys::console::warn_1(&format!("error report not sent: {e}").into()),
    }
}

/// `ws[s]://<page host>/v1/contract/command?encodingProtocol=native[&authToken=…]`, as
/// Freenet web apps reach their node (the node injects `__FREENET_AUTH_TOKEN__`).
fn websocket_url() -> Result<String, String> {
    let window = web_sys::window().ok_or("no window")?;
    let location = window.location();
    let host = location.host().map_err(|_| "cannot read the page's host")?;
    let scheme = if location.protocol().as_deref() == Ok("https:") { "wss:" } else { "ws:" };
    let mut url = format!("{scheme}//{host}/v1/contract/command?encodingProtocol=native");
    if let Some(token) = js_sys::Reflect::get(&window, &"__FREENET_AUTH_TOKEN__".into())
        .ok()
        .and_then(|t| t.as_string())
    {
        url += &format!("&authToken={token}");
    }
    Ok(url)
}

async fn sleep_ms(ms: i32) {
    let promise = js_sys::Promise::new(&mut |resolve, _| {
        if let Some(w) = web_sys::window() {
            let _ = w.set_timeout_with_callback_and_timeout_and_arguments_0(&resolve, ms);
        }
    });
    let _ = wasm_bindgen_futures::JsFuture::from(promise).await;
}

/// `value.stack` (js-sys has no binding for the non-standard property).
fn stack_of(value: &JsValue) -> String {
    js_sys::Reflect::get(value, &"stack".into())
        .ok()
        .and_then(|s| s.as_string())
        .unwrap_or_default()
}

/// The app wasm's `build_id` custom section (hex), which `wasm-split` adds when the
/// release build's debug file is uploaded to Sentry (README "Readable wasm frames").
fn build_id() -> Option<String> {
    let module: js_sys::WebAssembly::Module = wasm_bindgen::module().dyn_into().ok()?;
    let section = js_sys::WebAssembly::Module::custom_sections(&module, "build_id").get(0);
    if section.is_undefined() {
        return None;
    }
    let bytes = js_sys::Uint8Array::new(&section).to_vec();
    // wasm-split writes a length byte before the 16-byte id.
    let id = if bytes.len() == 17 && bytes[0] == 16 { &bytes[1..] } else { &bytes[..] };
    (!id.is_empty()).then(|| id.iter().map(|b| format!("{b:02x}")).collect())
}
