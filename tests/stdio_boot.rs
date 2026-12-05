//! Boots the real binary over stdio and drives an MCP session end to end.
//!
//! Pins the contract the rmcp upgrade (#204) had to keep: the server starts on
//! the stdin/stdout pair, answers `initialize`, and lists every tool, prompt,
//! resource and resource template. A transport or macro regression in rmcp
//! shows up here as a missing tool or a dead session, not at a user's desk.
//!
//! No Little Snitch install is needed: `LSMCP_LS_BIN` points at a throwaway
//! script that only answers `--version`, and `LSMCP_MANAGED_DIR` at a temp dir.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use serde_json::{Value, json};

const TIMEOUT: Duration = Duration::from_secs(20);

/// Every tool the server registers with `#[tool]`, sorted. Update when adding
/// or removing one.
const EXPECTED_TOOLS: &[&str] = &[
    "activate_profile",
    "add_rule_to_lsrules_file",
    "capture_process_traffic",
    "create_lsrules_file",
    "deactivate_all_profiles",
    "diff_lsrules_files",
    "disable_rule_group",
    "doctor",
    "echo",
    "enable_rule_group",
    "export_model_backup",
    "find_rules_for_remote",
    "get_rules_for_process",
    "list_backups",
    "list_preferences",
    "prepare_activate_profile",
    "prepare_deactivate_all_profiles",
    "prepare_disable_rule_group",
    "prepare_enable_rule_group",
    "prepare_remove_preference",
    "prepare_update_factory_rule_groups",
    "prepare_write_preference",
    "read_preference",
    "remove_preference",
    "remove_rule_from_lsrules_file",
    "set_lsrules_metadata",
    "show_restrictions",
    "tail_log",
    "tail_traffic",
    "update_factory_rule_groups",
    "update_rule_in_lsrules_file",
    "validate_lsrules",
    "warm_sudo",
    "write_preference",
];

struct Session {
    child: Child,
    stdin: Option<std::process::ChildStdin>,
    lines: mpsc::Receiver<String>,
    _dir: tempfile::TempDir,
}

impl Session {
    fn start() -> Self {
        let dir = tempfile::TempDir::new().unwrap();
        let mock = dir.path().join("littlesnitch");
        std::fs::write(&mock, "#!/bin/sh\necho \"Version 6.3.3\"\n").unwrap();
        std::fs::set_permissions(&mock, std::fs::Permissions::from_mode(0o755)).unwrap();
        let managed = dir.path().join("managed");

        let mut child = Command::new(env!("CARGO_BIN_EXE_little-snitch-mcp"))
            .env("LSMCP_LS_BIN", &mock)
            .env("LSMCP_MANAGED_DIR", &managed)
            .env("LSMCP_LOG_LEVEL", "warn")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn little-snitch-mcp");

        let stdout = child.stdout.take().unwrap();
        let (tx, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if tx.send(line).is_err() {
                    break;
                }
            }
        });

        let stdin = child.stdin.take();
        Session {
            child,
            stdin,
            lines,
            _dir: dir,
        }
    }

    fn send(&mut self, msg: Value) {
        let stdin = self.stdin.as_mut().expect("stdin open");
        writeln!(stdin, "{msg}").unwrap();
        stdin.flush().unwrap();
    }

    /// Send a request and wait for the response carrying the same id.
    fn request(&mut self, id: u64, method: &str, params: Value) -> Value {
        self.send(json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        loop {
            let line = self
                .lines
                .recv_timeout(TIMEOUT)
                .unwrap_or_else(|e| panic!("no response to {method} (id {id}): {e}"));
            let msg: Value = serde_json::from_str(&line)
                .unwrap_or_else(|e| panic!("non-JSON line on stdout: {line:?}: {e}"));
            if msg["id"] == json!(id) {
                assert!(
                    msg.get("error").is_none(),
                    "{method} returned an error: {msg}"
                );
                return msg["result"].clone();
            }
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // Closing stdin is the clean shutdown signal; kill if it lingers.
        drop(self.stdin.take());
        for _ in 0..50 {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn names(list: &Value, key: &str) -> Vec<String> {
    list[key]
        .as_array()
        .unwrap_or_else(|| panic!("`{key}` is not an array: {list}"))
        .iter()
        .map(|item| item["name"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn boots_over_stdio_and_lists_every_capability() {
    let mut s = Session::start();

    let init = s.request(
        1,
        "initialize",
        json!({
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "stdio-boot-test", "version": "0"}
        }),
    );
    assert_eq!(init["protocolVersion"], "2025-03-26");
    assert_eq!(init["serverInfo"]["name"], env!("CARGO_PKG_NAME"));
    assert_eq!(init["serverInfo"]["version"], env!("CARGO_PKG_VERSION"));
    for cap in ["tools", "prompts", "resources"] {
        assert!(
            init["capabilities"].get(cap).is_some(),
            "capability `{cap}` missing: {init}"
        );
    }

    s.send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));

    let mut tools = names(&s.request(2, "tools/list", json!({})), "tools");
    tools.sort();
    assert_eq!(tools, EXPECTED_TOOLS, "tools/list must expose every tool");

    let prompts = names(&s.request(3, "prompts/list", json!({})), "prompts");
    assert!(
        prompts.iter().any(|p| p == "audit_rules_for_process"),
        "prompts: {prompts:?}"
    );

    let resources = names(&s.request(4, "resources/list", json!({})), "resources");
    assert_eq!(resources.len(), 4, "resources: {resources:?}");

    let templates = names(
        &s.request(5, "resources/templates/list", json!({})),
        "resourceTemplates",
    );
    assert_eq!(templates.len(), 2, "templates: {templates:?}");

    // A tool call through the router, and a resource read through the handler.
    let call = s.request(
        6,
        "tools/call",
        json!({"name": "echo", "arguments": {"message": "ping"}}),
    );
    assert_eq!(call["isError"], false, "echo failed: {call}");

    let schema = s.request(
        7,
        "resources/read",
        json!({"uri": "littlesnitch://schema/lsrules"}),
    );
    assert!(
        schema["contents"][0]["text"]
            .as_str()
            .is_some_and(|t| t.contains("lsrules")),
        "schema resource: {schema}"
    );
}
