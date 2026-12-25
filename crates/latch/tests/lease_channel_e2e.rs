#![allow(clippy::unwrap_used, clippy::panic)]
//! Real-binary check of the lease channel (SEAM C1, PLAN L3): the server a route starts as
//! Browser Relay's adapter gets it on fd 3, through latch's launcher, with and without the
//! daemon; the route beside it does not.

use latch_kernel::brand;
use serde_json::{Value, json};

#[path = "support/serve_env.rs"]
mod serve_env;
use serve_env::{Env, Serve};

fn the_adapter_hears_latch_on_fd_3(daemon: bool) {
    let env = Env::new();
    let server = env.tmp.join("adapter.py");
    std::fs::write(&server, include_str!("fixtures/lease_adapter.py")).unwrap();
    std::fs::create_dir_all(&env.state).unwrap();
    let route = |name: &str, extra: &str| {
        format!(
            "[routes.{name}]\nkind = \"stdio\"\ncommand = \"/usr/bin/python3\"\n\
             lifecycle = \"keep-alive\"\nargs = [\"{}\"]\n{extra}\n",
            server.display()
        )
    };
    let config = route("browser", "lease_channel = true") + &route("other", "");
    std::fs::write(env.state.join(brand::CONFIG_FILE), config).unwrap();
    assert!(env.run(&["up"]).status.success());
    if !daemon {
        assert!(env.run(&["up", "--stop"]).status.success());
    }
    let mut serve = Serve::spawn(&env, "");
    let mut heard = |route: &str| -> Value {
        let name = format!("{route}__heard");
        let reply = serve.modern("tools/call", json!({"name": name, "arguments": {}}));
        let text = reply["result"]["content"][0]["text"].as_str();
        serde_json::from_str(text.unwrap_or_else(|| panic!("daemon={daemon}: {reply}"))).unwrap()
    };
    let browser = heard("browser");
    assert_eq!(browser[0], "socket", "daemon={daemon}: {browser}");
    assert_eq!(
        (&browser[1], &browser[2]),
        (&json!("--lease-fd"), &json!("3"))
    );
    let refused = json!({"type": "refused", "request_id": "a", "reason": "unavailable"});
    assert_eq!(browser[3], refused, "daemon={daemon}: {browser}");
    assert_eq!(browser[7], false, "named in the environment: {browser}");
    assert_eq!(heard("other"), json!(["closed", false]), "daemon={daemon}");
    // The one that listed its tools and events is the one that ran the call: it had its
    // session's channel. So too for a script's search and call.
    serve.modern("events/list", json!({}));
    let starts = || {
        let starts = std::fs::read_to_string(env.tmp.join("adapter.py.starts")).unwrap();
        starts.matches("socket").count()
    };
    assert_eq!(starts(), 1, "daemon={daemon}");
    let mut compact = Serve::spawn_as(&env, r#""$BIN" mcp serve --compact"#, "");
    let script = "latch.search('heard', 'browser') return latch.call('browser__heard', {})";
    let reply = compact.modern(
        "tools/call",
        json!({"name": "eval", "arguments": {"script": script}}),
    );
    assert_ne!(reply["result"]["isError"], true, "daemon={daemon}: {reply}");
    assert_eq!(starts(), 2, "daemon={daemon}");
    compact.close();
    serve.close();
}

#[test]
fn the_adapter_hears_latch_on_fd_3_without_the_daemon() {
    the_adapter_hears_latch_on_fd_3(false);
}

#[test]
fn the_adapter_hears_latch_on_fd_3_through_the_daemon() {
    the_adapter_hears_latch_on_fd_3(true);
}
