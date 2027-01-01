//! Moving home between machines: there and back, cut at each step, and with a login that does
//! not work on the new one. A login is always in one place, and the same command goes on.
#![allow(clippy::unwrap_used)]

#[path = "support/home.rs"]
mod support;

use std::sync::atomic::Ordering;

use latch::config::UserConfig;
use support::{KEY, Login, Net};

/// An old machine with logins, and a new one.
fn two() -> Net {
    let net = Net::new();
    net.machine("old");
    net.with_logins("old");
    net.machine("new");
    for name in ["old", "new"] {
        net.enroll(name);
    }
    net
}

/// Home is on `home` whole, `other` has no credential, and an agent on either is answered there.
fn assert_home(net: &Net, home: &str, other: &str) {
    assert_eq!(net.login(home), Login::Usable, "{home}");
    assert_eq!(net.api_key(home).as_deref(), Some(KEY), "{home}");
    assert_eq!(net.stored(other), [""; 0], "{other}");
    for agent in [home, other] {
        let called = net.ok(agent, &["mcp", "call", "files.read"]);
        assert_eq!(called.trim(), "files on old", "{agent}");
        assert_eq!(net.ok(agent, &["mcp", "call", "mail.send"]).trim(), "sent");
    }
    // No refresh token was used twice: only one machine ever had it.
    let refreshed = net.mail.refreshed.lock().unwrap();
    assert!(refreshed.iter().all(|(_, good)| *good), "{refreshed:?}");
}

#[test]
fn home_moves_with_everything_and_moves_back() {
    let net = two();
    let said = net.ok("old", &["home", "move", "me@new", "--dry-run"]);
    assert!(said.contains("nothing was moved (dry run)"), "{said}");
    assert!(said.contains("mail") && said.contains("works"), "{said}");
    assert!(net.stored("new").is_empty() && net.routes("new").is_empty());
    assert_eq!(net.login("old"), Login::Usable);

    let said = net.ok("old", &["home", "move", "me@new"]);
    assert!(said.contains("home is now me@new"), "{said}");
    for (route, what, state) in [
        ("api", "API key", "not tried"),
        ("files", "no key", "works"),
        ("mail", "login", "works"),
    ] {
        let row = said.lines().find(|l| l.trim_start().starts_with(route));
        let row = row.unwrap_or_else(|| unreachable!("{said}"));
        assert!(row.contains(what) && row.contains(state), "{row}");
    }
    assert!(!said.contains("hush"), "{said}");
    assert_home(&net, "new", "old");
    let config = UserConfig::load(&net.paths("new").config_file).unwrap();
    assert_eq!(config.routes["files"].gate_tools, ["erase"]);
    assert!(config.profiles.contains_key("work"));
    // The old one keeps what a person wrote.
    let kept = std::fs::read_to_string(net.paths("old").config_file).unwrap();
    assert!(kept.starts_with("# mine"), "{kept}");
    assert!(net.ok("old", &["home"]).contains("home is me@new"));
    let said = net.ok("old", &["home", "move", "me@new"]);
    assert!(said.contains("home is already me@new"), "{said}");

    // The new machine refreshes the login, and the old one gets the newest back.
    net.mail.taken.store(0, Ordering::SeqCst);
    let said = net.ok("old", &["home", "move", "here"]);
    assert_eq!(net.mail.refreshed.lock().unwrap().len(), 1);
    assert!(said.contains("home is now this machine"), "{said}");
    assert!(net.ok("new", &["home"]).contains("home moved to"));
    assert_eq!(net.stored("new"), [""; 0]);
    let said = net.fails("new", &["mcp", "call", "files.read"]);
    assert!(said.contains("the logins moved from here"), "{said}");
    net.ok("new", &["home", "me@old"]);
    assert_home(&net, "old", "new");
    net.assert_no_secret_in(&net.root);
    let said = net.fails("old", &["home", "move", "here"]);
    assert!(said.contains("this machine is home already"), "{said}");
}

/// Every setting of a route that decides which tool calls run.
const TOOL_RULES: &str = r#"mcp = true
blocked_tools = ["erase"]
gate_tools = ["erase"]
ungated_operations = { erase = ["look"] }
ungated_listing = ["erase"]
ungated_limits = { erase = { per_day = 3 } }
allow_destructive = true
require_env = ["TEAM"]
argument_rules = [{ name = "own-folder", tool = "read", argument = "path", allow = ["/own"] }]
"#;

/// A move takes none of them away unasked, names each that differs, and brings them all. Then they
/// hold for an agent on the other machine.
#[test]
fn every_rule_on_tools_moves_and_holds_for_the_other_machine() {
    let net = two();
    let config = |name: &str| net.paths(name).config_file;
    let write = |name: &str, text: &str| {
        std::fs::write(config(name), text).unwrap();
        net.ok(name, &["up", "--reload"]);
    };
    let plain = std::fs::read_to_string(config("old")).unwrap();
    let bare = plain.replace("gate_tools = [\"erase\"]\n", "");
    let strict = plain.replace("gate_tools = [\"erase\"]\n", TOOL_RULES);
    assert!(bare != plain && strict != plain, "{plain}");

    write("old", &bare);
    write("new", &strict);
    let said = net.fails("old", &["home", "move", "me@new"]);
    for rule in TOOL_RULES.lines() {
        let setting = rule.split(" = ").next().unwrap();
        assert!(said.contains(setting), "{setting}: {said}");
    }
    assert_eq!(std::fs::read_to_string(config("new")).unwrap(), strict);

    write("old", &strict);
    write("new", "");
    net.ok("old", &["home", "move", "me@new"]);
    let files = |name: &str| {
        let config = UserConfig::load(&config(name)).unwrap();
        toml::Table::try_from(&config.routes["files"]).unwrap()
    };
    assert_eq!(files("new"), files("old"));

    // What its own config says counts for nothing now.
    std::fs::write(config("old"), &bare).unwrap();
    for (tool, why) in [
        ("files.erase", "denied by policy"),
        ("files.read", "need is not satisfied"),
    ] {
        let said = net.fails("old", &["mcp", "call", tool]);
        assert!(said.contains(why), "{tool}: {said}");
    }
    assert!(!net.root.join("ran").exists(), "a refused tool ran");
}

/// An agent connected to the old home before it moved is told, and not answered from there.
#[test]
fn an_agent_still_connected_to_the_old_home_is_refused() {
    let net = two();
    net.ok("new", &["home", "me@old"]);
    let mut agent = support::Agent::start(&net, "old");
    let before = agent.call("read_files").to_string();
    assert!(before.contains("files on old"), "{before}");
    // Not from the agent's own machine: this test is above the agent there.
    net.ok("new", &["home", "move", "here"]);
    let after = agent.call("read_files").to_string();
    assert!(
        after.contains("moved from here") && after.contains("Restart"),
        "{after}"
    );
}

/// Every step the new machine takes, cut before it and after it, run on the old home.
#[test]
fn a_cut_move_to_another_machine_is_settled_by_the_same_command() {
    cut_each(
        &["home", "move", "me@new"],
        ("old", "new"),
        &[
            ("begin", 0),
            ("take", 0),
            ("check", 0),
            ("take", 1),
            ("check", 1),
            ("look", 1),
            ("commit", 0),
            ("finish", 0),
        ],
    );
}

/// The same for the old home's steps, run on the new machine.
#[test]
fn a_cut_move_to_this_machine_is_settled_by_the_same_command() {
    cut_each(
        &["home", "move", "here"],
        ("new", "old"),
        &[
            ("check", 0),
            ("begin", 0),
            ("offer", 0),
            ("settle", 0),
            ("offer", 1),
            ("settle", 1),
            ("look", 2),
            ("retire", 0),
        ],
    );
}

fn cut_each(command: &[&str], (run_on, remote): (&str, &str), steps: &[(&str, usize)]) {
    let one = |cut: &(&str, usize, &str)| {
        let net = two();
        if run_on == "new" {
            net.ok("new", &["home", "me@old"]);
        }
        let (step, after, lose) = *cut;
        net.cut(step, after, lose);
        let (moved, said) = net.latch(run_on, command);
        assert!(net.was_cut(), "{cut:?}: {said}");
        // Once the new machine has taken over, a lost answer is asked for again.
        let decided = (step == "commit" && lose == "reply") || ["retire", "finish"].contains(&step);
        assert_eq!(moved, decided, "{cut:?}: {said}");
        assert!(said.contains(&format!("me@{remote}")), "{cut:?}: {said}");
        // In one place: usable there, or held by the machine that offered it.
        let (old, new) = (net.login("old"), net.login("new"));
        let places = [old, new].iter().filter(|l| **l == Login::Usable).count();
        assert!(
            places == 1 || (places == 0 && old == Login::Held),
            "{cut:?}: {old:?} {new:?}: {said}"
        );
        assert!(
            net.api_key("old").is_some() || net.api_key("new").is_some(),
            "{cut:?}"
        );
        // The person is told where it is and what to do.
        if !moved && !said.contains("nothing was moved") {
            assert!(
                said.contains("Run the same command again"),
                "{cut:?}: {said}"
            );
        }
        if !moved {
            let again = net.ok(run_on, command);
            assert!(again.contains("home is now"), "{cut:?}: {again}");
        }
        if run_on == "new" {
            net.ok("old", &["home", "me@new"]);
        }
        assert_home(&net, "new", "old");
    };
    // Each on machines of its own, a few at a time.
    let cuts: Vec<_> = steps
        .iter()
        .flat_map(|(step, after)| ["request", "reply"].map(|lose| (*step, *after, lose)))
        .collect();
    for some in cuts.chunks(4) {
        std::thread::scope(|scope| {
            for cut in some {
                scope.spawn(move || one(cut));
            }
        });
    }
}

#[test]
fn a_login_that_fails_its_check_takes_all_of_them_back() {
    let net = two();
    // It lists its tools once more: on the old home, before anything moves.
    net.mail.lists.store(1, Ordering::SeqCst);
    let said = net.fails("old", &["home", "move", "me@new"]);
    assert!(
        said.contains("the check of 'mail' on me@new failed"),
        "{said}"
    );
    assert!(said.contains("Every login is back on"), "{said}");
    assert!(said.contains("home is still"), "{said}");
    assert_eq!(
        (net.login("old"), net.login("new")),
        (Login::Usable, Login::None)
    );
    assert_eq!(net.api_key("old").as_deref(), Some(KEY));
    assert!(net.ok("old", &["home"]).contains("home is this machine"));

    net.mail.lists.store(usize::MAX, Ordering::SeqCst);
    assert_eq!(net.ok("old", &["mcp", "call", "mail.send"]).trim(), "sent");
    net.ok("old", &["home", "move", "me@new"]);
    assert_home(&net, "new", "old");
}

/// Cut while it goes back, the login is held by one of the two, and the next try goes on with
/// taking it back. The one after that moves it.
#[test]
fn a_cut_on_the_way_back_is_settled_too() {
    let one = |(step, lose): (&str, &str)| {
        let net = two();
        net.mail.lists.store(1, Ordering::SeqCst);
        net.cut(step, 0, lose);
        let said = net.fails("old", &["home", "move", "me@new"]);
        assert!(net.was_cut(), "{said}");
        // A last answer that was lost is asked for again.
        let over = (step, lose) == ("finish", "reply") && net.stored("new").is_empty();
        let what = if over {
            "Every login is back on"
        } else {
            "Run the same command again"
        };
        assert!(said.contains(what), "{said}");
        let (old, new) = (net.logins("old"), net.logins("new"));
        let usable = [&old.0, &new.0].into_iter().flatten().count();
        let held = [&old.1, &new.1].into_iter().flatten().count();
        assert!(usable <= 1 && usable + held >= 1, "{old:?} {new:?}: {said}");

        net.mail.lists.store(usize::MAX, Ordering::SeqCst);
        // If the new machine was never told, the move goes on. Else everything returns first.
        if !over && (step, lose) != ("turn-back", "request") {
            let said = net.fails("old", &["home", "move", "me@new"]);
            assert!(said.contains("Every login is back on"), "{said}");
            assert_eq!(
                (net.login("old"), net.login("new")),
                (Login::Usable, Login::None)
            );
            assert_eq!(net.stored("new"), [""; 0]);
        }
        net.ok("old", &["home", "move", "me@new"]);
        assert_home(&net, "new", "old");
    };
    std::thread::scope(|scope| {
        for step in ["turn-back", "offer", "settle", "finish"] {
            for lose in ["request", "reply"] {
                scope.spawn(move || one((step, lose)));
            }
        }
    });
}

#[test]
fn a_server_that_does_not_start_there_moves_no_login() {
    let net = two();
    // Its command works with a file in the old machine's home directory only.
    std::fs::write(net.root.join("old/only-here"), "").unwrap();
    let start = net.root.join("start.sh");
    let script = "[ -f \"$HOME/only-here\" ] && exec /usr/bin/python3 \"$@\"";
    std::fs::write(&start, script).unwrap();
    let path = net.paths("old").config_file;
    let config = std::fs::read_to_string(&path).unwrap();
    let args = format!("args = [\"{}\", ", start.display());
    let config = config
        .replace("\"/usr/bin/python3\"", "\"/bin/sh\"")
        .replace("args = [", &args);
    std::fs::write(&path, config).unwrap();
    net.ok("old", &["up", "--reload"]);
    assert_eq!(
        net.ok("old", &["mcp", "call", "files.read"]).trim(),
        "files on old"
    );

    let said = net.fails("old", &["home", "move", "me@new"]);
    assert!(
        said.contains("the check of 'files' on me@new failed"),
        "{said}"
    );
    assert!(said.contains("home is still"), "{said}");
    assert_eq!(
        (net.login("old"), net.login("new")),
        (Login::Usable, Login::None)
    );
}

#[test]
fn a_dead_login_is_named_before_anything_moves() {
    let net = two();
    // The provider knows neither of its tokens any more.
    net.mail.newest.store(9, Ordering::SeqCst);
    net.mail.taken.store(9, Ordering::SeqCst);
    let said = net.fails("old", &["home", "move", "me@new"]);
    assert!(
        said.contains("the login for 'mail' does not work"),
        "{said}"
    );
    assert!(said.contains("--without mail"), "{said}");
    assert!(net.stored("new").is_empty() && net.routes("new").is_empty());

    let said = net.ok("old", &["home", "move", "me@new", "--without", "mail"]);
    assert!(
        said.contains("these stay on") && said.contains("mail"),
        "{said}"
    );
    assert_eq!(
        (net.login("old"), net.login("new")),
        (Login::Usable, Login::None)
    );
    assert_eq!(net.api_key("new").as_deref(), Some(KEY));
}

#[test]
fn another_login_there_is_not_replaced_unasked() {
    let net = two();
    net.with_logins("new");
    let said = net.fails("old", &["home", "move", "me@new"]);
    assert!(said.contains("its own credential for 'mail'"), "{said}");
    assert_eq!(
        (net.login("old"), net.login("new")),
        (Login::Usable, Login::Usable)
    );
}

/// Two homes never take each other's agents away.
#[test]
fn a_machine_that_uses_another_home_is_not_moved_to() {
    let net = two();
    net.machine("lap");
    net.ok("new", &["home", "me@lap"]);
    let said = net.fails("old", &["home", "move", "me@new"]);
    assert!(said.contains("has its own home elsewhere"), "{said}");
    assert_eq!(net.login("old"), Login::Usable);
}
