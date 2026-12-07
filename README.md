# sentry-relay

Sentry for Freenet web apps.

A Freenet web app runs in the node's sandboxed iframe, and the node's CSP lets it
talk to nothing but the node (`connect-src <node>`). It cannot reach sentry.io,
and Sentry's `tunnel` option needs an endpoint on the app's own origin, which is
the node. sentry-relay goes through Freenet instead:

```
app ── seal(envelope) ──► UPDATE inbox contract ──► relay daemon ── POST ──► Sentry
        HPKE / X-Wing        (one per source)        open, route,
                                                     ack (cleans up)
```

The sealing, the inbox contract, the pointer and the relay's keys are
freenet-shared's [sealed-inbox](https://github.com/free-network/freenet-shared#sealed-inbox)
in namespace `sentry-relay`; this repo adds the Sentry parts.

* **Sealed.** Each report is sealed to the relay with HPKE (RFC 9180) using the
  X-Wing KEM (X25519 + ML-KEM-768), HKDF-SHA256 and ChaCha20-Poly1305: a fresh
  ephemeral key per report, so the app holds no secret and only the relay's public
  keys are published. Inbox state is public; only the relay can read it.
* **Inbox contract** (`sealed-inbox-contract`). Params: the relay's Ed25519 key
  and a source name. Anyone can push sealed reports (≤ 32 KiB, ≤ 32 held); only
  the relay can remove them, with signed acks. Merging is a commutative set union,
  so peers converge.
* **Cleanup.** The relay acks every report it handled (forwarded, or refused for
  good). Acked reports are dropped everywhere the ack reaches; the 8 newest acks are
  kept so a lagging peer cannot resurrect them. A report that still comes back is
  forwarded again and Sentry drops it as a duplicate event id.
* **Pointer.** Apps don't hard-code the inbox's code hash. Each source has a
  pointer contract (freenet-migrate's frozen canonical pointer, `app_id`
  `sentry-relay.<source>`, signed by the relay key) naming the current inbox
  wasm, so a new inbox contract needs a `deploy`, not a rebuild of every app.
* **Sources.** One daemon serves many apps. Each source has its own inbox and
  pointer, and the relay sends its reports to that source's DSN: apps never carry a
  DSN, and a report sealed for one source cannot be opened as another's.

Limits worth knowing: anyone can fill an inbox with junk until the relay acks it
(32 reports at a time); a peer may serve an outdated pointer record until an
honest one arrives (the resolver starts without a floor).

## Running the relay

1. Build: `nix build` (or `cargo build --release -p sentry-relay --features relay`).
2. A key, kept offline-grade (it opens every report and signs the pointers):

   ```sh
   sentry-relay keygen /etc/sentry-relay/relay.key
   ```

3. Next to a Freenet node, deploy each source's inbox and pointer, then run:

   ```sh
   export SENTRY_RELAY_KEY=/etc/sentry-relay/relay.key
   export SENTRY_RELAY_SOURCES='my-app=https://<key>@o1.ingest.sentry.io/<project>,other-app=https://…'
   sentry-relay deploy
   sentry-relay run            # reads every inbox every 30 s (--interval)
   ```

   Or on NixOS:

   ```nix
   imports = [ sentry-relay.nixosModules.default ];
   services.sentry-relay = {
     enable = true;
     keyFile = "/etc/sentry-relay/relay.key";
     sources.my-app = "https://<key>@o1.ingest.sentry.io/<project>";
   };
   ```

   The service deploys on every start (idempotent) and then runs.

4. `sentry-relay status` shows each source's inbox as your node sees it: pending
   reports and kept acks.

5. Check a source end to end: `sentry-relay test my-app` pushes a test event the
   way an app does; it shows up in the source's Sentry project after the next round.

6. Give each app its address (public; one line, `<source>:<base58>`):

   ```sh
   sentry-relay address /etc/sentry-relay/relay.key my-app
   ```

## Reporting from an app

In a browser app (wasm), feature `browser` does everything: it captures panics,
uncaught errors and unhandled rejections, builds Sentry events (wasm frames included),
seals them and pushes them into the inbox through your app's node connection.

```toml
sentry-relay = { git = "https://github.com/free-network/sentry-relay", features = ["browser"] }
```

```rust
use sentry_relay::browser::{self, Node, Options};
use sentry_relay::event::App;

struct MyNode(/* your WebApi wrapper */);
impl Node for MyNode {
    // GET; used once, to resolve the relay's pointer.
    async fn get_state(&self, id: ContractInstanceId) -> Result<Vec<u8>, String> { /* GET */ }
}

let address = sentry_relay::address(ADDRESS)?;                // build-time constant
browser::install(address, Rc::new(MyNode(..)), Options {
    app: App { release: "my-app@1.0".into(), environment: "production".into() },
    max_reports: 10,
});
browser::set_enabled(user_opted_in);                          // nothing is sent while off
```

Reports are sealed and sent synchronously, from a plain-JS WebSocket of their own,
so a panic still gets out after wasm aborts. Install after any framework that sets a
panic hook has started. Errors your app handles
itself are not seen; send those with `browser::report(Exception { .. })`. Ask users
before sending reports: the relay operator reads them.

Without the feature (any target), the pieces are there to do it yourself:
`event::exception_event` builds an event from an `Error.stack`,
`event_envelope` wraps it, `Address::push` seals it into an inbox delta, and
`Address::inbox_key` finds the inbox from the pointer at `Address::pointer_id`
(`Address` is `sealed_inbox::Address`, parsed with `sentry_relay::address`).

## Readable wasm frames

Wasm frames are sent as code offsets in your wasm; Sentry turns them into function,
file and line when it has the wasm's DWARF. Build with DWARF, then before publishing
run `scripts/wasm-debug-files.sh DIR` (in the flake package:
`sentry-wasm-debug-files`) on the built files: per wasm it adds a build id, splits
the DWARF into a companion file (uploaded to Sentry with the `sentry` CLI) and leaves
the stripped wasm, function names kept. `browser` reads the build id and sends it
with every event.

```sh
SENTRY_ORG=my-org SENTRY_PROJECT=my-app-frontend sentry-wasm-debug-files dist/
```

With freenet-shared's `deploy-tool`:

```toml
[app]
type = "dioxus"
package-id = "my-ui"
debug-symbols = true

[build]
post-build = ["env", "SENTRY_ORG=my-org", "SENTRY_PROJECT=my-app-frontend", "sentry-wasm-debug-files"]
```

(binaryen cannot process Rust's DWARF, so dx then ships the wasm without wasm-opt;
after stripping it is about as large as the optimized build, compressed.)

## Building

sentry-relay depends on `../freenet-shared` by path for now (a git dependency once
freenet-shared is pushed), so check out
[freenet-shared](https://github.com/free-network/freenet-shared) next to this repo;
until then `nix build` cannot see it. The inbox wasm is committed and rebuilt
there (`sealed-inbox-contract/build-wasm.sh`); `sentry-relay code-hash` prints the
one this build uses. After it changes, run `sentry-relay deploy` so the pointers
move to the new inbox.

## License

MIT OR Apache-2.0. The binary includes freenet-migrate's canonical pointer
contract (LGPL-3.0-only, unmodified, vendored in freenet-shared's sealed-inbox);
see <https://github.com/freenet/freenet-migrate>.
