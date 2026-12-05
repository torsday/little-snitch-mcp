//! Pins the README's "Stdio-only MCP transport" guarantee at build time.
//!
//! The MCP server's transport is the most security-relevant feature flag in
//! the binary: enabling `transport-sse`, `transport-streamable-http`, or any
//! future network-capable rmcp transport would expose the entire tool surface
//! to remote callers. The "Hard guarantees" bullet in README.md and the
//! threat model in docs/design.md both depend on it remaining stdio-only.
//!
//! This test parses `Cargo.toml` and asserts that the `rmcp` dependency lists
//! no `transport-*` feature at all. The server's stdio transport is rmcp's
//! AsyncRead/AsyncWrite adapter (pulled in by the `server` feature) wrapped
//! around tokio's own `stdin()`/`stdout()` handles in `main.rs`. Since rmcp
//! 3.x, `transport-io` enables `tokio/net` (for a Linux-only pipe path), so
//! it is forbidden alongside the network transports. `deny.toml` bans
//! `tokio/net` on the resolved graph as the second gate (#204).
//!
//! The check is deliberately string-based against `Cargo.toml` rather than
//! reflective against `rmcp` itself: we want a contributor who edits
//! `features = [...]` to fail the build at PR time, not at runtime.

use std::fs;

#[test]
fn rmcp_uses_only_stdio_transport() {
    let manifest = fs::read_to_string("Cargo.toml").expect("read Cargo.toml");

    // Find the rmcp dependency line. Tolerate either:
    //   rmcp = { version = "...", features = [...] }
    // or a multi-line block; we slice from "rmcp" to the next blank line.
    let rmcp_idx = manifest
        .find("rmcp")
        .expect("Cargo.toml does not mention rmcp — has the dependency been removed?");
    let rest = &manifest[rmcp_idx..];
    let block_end = rest.find("\n\n").unwrap_or(rest.len());
    let rmcp_block = &rest[..block_end];

    assert!(
        rmcp_block.contains("\"server\""),
        "rmcp dependency must enable `server`, which carries the AsyncRead/AsyncWrite \
         adapter main.rs wraps around tokio's stdin/stdout.\n\
         Found block:\n{rmcp_block}"
    );
    // Any `transport-*` feature is out: the network ones (`transport-sse*`,
    // `transport-streamable-http*`, `transport-worker`, ...) would expose the
    // tool surface remotely, and `transport-io` turns on `tokio/net` since
    // rmcp 3.x.
    assert!(
        !rmcp_block.contains("\"transport-"),
        "rmcp must not enable any `transport-*` feature. The stdio transport is \
         tokio's stdin/stdout through rmcp's `server` adapter. The README's \
         \"no network sockets\" and \"stdio-only MCP transport\" guarantees \
         depend on this. If a non-stdio transport is genuinely required, update \
         README.md, docs/design.md threat model, deny.toml, and SECURITY.md \
         before relaxing this test.\n\
         Found block:\n{rmcp_block}"
    );
}

#[test]
fn tokio_does_not_enable_net_feature() {
    let manifest = fs::read_to_string("Cargo.toml").expect("read Cargo.toml");

    let tokio_idx = manifest
        .find("\ntokio")
        .or_else(|| manifest.find("tokio ="))
        .expect("Cargo.toml does not mention tokio");
    let rest = &manifest[tokio_idx..];
    let block_end = rest.find("\n\n").unwrap_or(rest.len());
    let tokio_block = &rest[..block_end];

    // We accept these; everything else under tokio's feature flag set is
    // either irrelevant or actively dangerous for the no-network invariant.
    // `net` is the one we specifically care about — it's what would re-enable
    // TCP/UDP socket APIs.
    assert!(
        !tokio_block.contains("\"net\""),
        "tokio must not enable the `net` feature. The README's \"no network \
         sockets\" guarantee depends on the absence of TCP/UDP socket APIs.\n\
         Found block:\n{tokio_block}"
    );
}
