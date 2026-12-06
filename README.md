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

* **Sealed.** Each report is sealed to the relay with HPKE (RFC 9180) using the
  X-Wing KEM (X25519 + ML-KEM-768), HKDF-SHA256 and ChaCha20-Poly1305: a fresh
  ephemeral key per report, so the app holds no secret and only the relay's public
  keys are published. Inbox state is public; only the relay can read it.
* **Inbox contract** (`inbox-contract/`). Params: the relay's Ed25519 key and a
  source name. Anyone can push sealed reports (≤ 32 KiB, ≤ 32 held); only the
  relay can remove them, with signed acks. Merging is a commutative set union, so
  peers converge.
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

4. Check a source end to end: `sentry-relay test my-app` pushes a test event the
   way an app does; it shows up in the source's Sentry project after the next round.

5. Give each app its address (public; one line, `<source>:<base58>`):

   ```sh
   sentry-relay address /etc/sentry-relay/relay.key my-app
   ```

## Reporting from an app

Depend on the library (no daemon features; it builds for `wasm32-unknown-unknown`
and pulls in getrandom's `wasm_js` backend there):

```toml
sentry-relay = { git = "https://github.com/free-network/sentry-relay" }
```

```rust
let address = sentry_relay::Address::parse(ADDRESS)?;        // build-time constant
// GET address.pointer_id() from the node, then:
let inbox = address.inbox_key(&pointer_state)?;
let envelope = sentry_relay::event_envelope(serde_json::json!({
    "level": "error", "platform": "native", "release": "my-app@1.0",
    "exception": { "values": [{ "type": "panic", "value": "…" }] },
}));
// UPDATE `inbox` with this delta:
let delta = address.push(&envelope)?;
```

Any Sentry envelope works; [`event_envelope`] builds one with a single event.
Ask users before sending reports: the relay operator reads them.

## Building the inbox wasm

`inbox-contract/sentry_relay_inbox.wasm` is committed and its BLAKE3 hash is the
inbox's code hash. `inbox-contract/build-wasm.sh` rebuilds it reproducibly in the
flake's toolchain (`--check` verifies the committed one). After changing it, run
`sentry-relay deploy` so the pointers move to the new inbox.

## License

MIT OR Apache-2.0. `vendor/pointer-v1.wasm` is freenet-migrate's canonical
pointer contract (LGPL-3.0-only), shipped unmodified; see
<https://github.com/freenet/freenet-migrate>.
