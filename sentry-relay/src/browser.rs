//! Error reports from a Freenet web app (wasm in the browser), feature `browser`.
//!
//! [`install`] puts a panic hook in front of the current one and listens for uncaught
//! errors and unhandled rejections. While [`set_enabled`] is on, each becomes a Sentry
//! event ([`crate::event`]), sealed to the relay and pushed into the source's inbox
//! through the app's own connection to its node ([`Node`]). Nothing is captured while
//! off, and at most [`Options::max_reports`] per page load.
//!
//! Errors the app handles itself are not seen; report those with [`report`].

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use freenet_stdlib::prelude::{ContractInstanceId, ContractKey};
use wasm_bindgen::closure::Closure;
use wasm_bindgen::{JsCast, JsValue};

use crate::Address;
use crate::event::{App, Exception, exception_event};

/// The app's connection to its node.
#[allow(async_fn_in_trait)] // single-threaded wasm; no Send bound wanted
pub trait Node {
    /// The state of `id` (the relay's pointer).
    async fn get_state(&self, id: ContractInstanceId) -> Result<Vec<u8>, String>;
    /// UPDATE `key` with `delta` (a report for the inbox).
    async fn update(&self, key: ContractKey, delta: Vec<u8>) -> Result<(), String>;
}

pub struct Options {
    pub app: App,
    /// Reports per page load; a panic loop must not flood the inbox.
    pub max_reports: u32,
}

type Send = Rc<dyn Fn(Vec<u8>)>;

thread_local! {
    static ON: Cell<bool> = const { Cell::new(false) };
    static SENT: Cell<u32> = const { Cell::new(0) };
    static STATE: RefCell<Option<(Options, Send)>> = const { RefCell::new(None) };
}

pub fn set_enabled(on: bool) {
    ON.set(on);
}

pub fn enabled() -> bool {
    ON.get()
}

/// Start capturing (sending only while enabled). Call once, after any framework that
/// sets its own panic hook has started, so this one runs first and then calls it.
pub fn install<N: Node + 'static>(address: Address, node: Rc<N>, options: Options) {
    let inbox: Rc<RefCell<Option<ContractKey>>> = Rc::default();
    let send: Send = Rc::new(move |envelope: Vec<u8>| {
        let (address, node, inbox) = (address.clone(), node.clone(), inbox.clone());
        wasm_bindgen_futures::spawn_local(async move {
            if let Err(e) = deliver(&address, &*node, &inbox, &envelope).await {
                web_sys::console::warn_1(&format!("error report not sent: {e}").into());
            }
        });
    });
    STATE.set(Some((options, send)));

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
pub fn report(e: Exception) {
    if !ON.get() || SENT.get() >= STATE.with_borrow(|s| s.as_ref().map_or(0, |(o, _)| o.max_reports)) {
        return;
    }
    SENT.set(SENT.get() + 1);
    let Some((event, send)) = STATE.with_borrow(|s| {
        s.as_ref().map(|(o, send)| {
            let event = exception_event(&o.app, &e, js_sys::Date::now() / 1000.0, build_id().as_deref());
            (event, send.clone())
        })
    }) else {
        return;
    };
    send(crate::event_envelope(event));
}

async fn deliver<N: Node>(
    address: &Address,
    node: &N,
    inbox: &RefCell<Option<ContractKey>>,
    envelope: &[u8],
) -> Result<(), String> {
    let delta = address.push(envelope)?;
    let key = match inbox.borrow().clone() {
        Some(k) => k,
        None => {
            let pointer = node
                .get_state(address.pointer_id())
                .await
                .map_err(|e| format!("relay pointer: {e}"))?;
            let key = address.inbox_key(&pointer)?;
            *inbox.borrow_mut() = Some(key.clone());
            key
        }
    };
    node.update(key, delta).await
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
