//! Moving home when something else happens too: two moves at once, a new login in between, a check
//! that fails, a lost reply. No login or key is ever lost, and what is said is true.
#![allow(clippy::unwrap_used)]

#[path = "support/home.rs"]
mod support;

use std::sync::atomic::Ordering;

use support::{Agent, KEY, Login, Net};

const MOVE: &[&str] = &["home", "move", "me@new"];
const HERE: &[&str] = &["home", "move", "here"];

/// An old machine with logins and a new one, each with a key that approves.
fn two() -> Net {
    let net = Net::new();
    for name in ["old", "new"] {
        net.machine(name);
        net.enroll(name);
    }
    net.with_logins("old");
    net
}

fn some(login: &str) -> Option<String> {
    Some(login.to_owned())
}

/// Every copy of the `mail` login on these machines, sorted.
fn all_logins(net: &Net, names: &[&str]) -> Vec<String> {
    let mut all: Vec<_> = names
        .iter()
        .flat_map(|name| <[_; 2]>::from(net.logins(name)))
        .flatten()
        .collect();
    all.sort();
    all
}

#[test]
fn two_machines_moving_to_one_lose_nothing() {
    // Held where the second would overwrite the first, or be overwritten.
    for (step, after) in [("take", 0), ("take", 1), ("check", 1)] {
        let net = Net::new();
        for name in ["a", "b", "new"] {
            net.machine(name);
            net.enroll(name);
        }
        for (name, login, key) in [("a", "login-a", "key-a"), ("b", "login-b", "key-b")] {
            net.with_logins(name);
            net.sign_in(name, login);
            net.set_key(name, key);
        }
        net.hold("a", step, after);
        let (first, second) = std::thread::scope(|scope| {
            let first = scope.spawn(|| net.latch("a", MOVE));
            net.wait_held();
            let second = net.latch("b", MOVE);
            net.release();
            (first.join().unwrap(), second)
        });
        let said = format!("{step} {after}: {first:?} {second:?}");
        assert!(!(first.0 && second.0), "{said}");
        assert!(!second.0 && second.1.contains("another move"), "{said}");
        assert!(second.1.contains("home is still"), "{said}");
        assert_eq!(
            all_logins(&net, &["a", "b", "new"]),
            ["login-a", "login-b"],
            "{said}"
        );
        let keys = ["a", "b", "new"].map(|name| net.api_key(name));
        for key in ["key-a", "key-b"] {
            assert!(keys.contains(&some(key)), "{said}: {keys:?}");
        }
        assert!(first.0, "{said}");
    }
}

/// The login never got there, and a person signed in there meanwhile.
#[test]
fn a_retry_keeps_a_login_made_there_since() {
    for replace in [false, true] {
        let net = two();
        net.cut("take", 1, "request");
        net.fails("old", MOVE);
        assert!(net.was_cut());
        net.sign_in("new", "login-new");
        let mut again = MOVE.to_vec();
        again.extend(replace.then_some("--replace"));
        let said = net.fails("old", &again);
        assert_eq!(net.logins("new"), (some("login-new"), None), "{said}");
        assert_eq!(net.logins("old"), (some("rt-hush-1"), None), "{said}");
        assert!(said.contains("mail") && said.contains("me@new"), "{said}");
    }
}

/// The same for an API key.
#[test]
fn a_retry_keeps_a_key_made_there_since() {
    for after in [0, 1] {
        let net = two();
        net.cut("take", after, "request");
        net.fails("old", MOVE);
        net.set_key("new", "key-new");
        let said = net.fails("old", MOVE);
        assert_eq!(net.api_key("new").as_deref(), Some("key-new"), "{said}");
        assert_eq!(net.api_key("old").as_deref(), Some(KEY), "{said}");
        assert_eq!(net.login("old"), Login::Usable, "{said}");
    }
}

/// Cut on its way back, and a person signed in on the old home meanwhile.
#[test]
fn a_login_on_its_way_back_replaces_no_newer_one() {
    for extra in [&[][..], &["--without", "mail"]] {
        let net = two();
        net.mail.lists.store(1, Ordering::SeqCst);
        net.cut("offer", 0, "reply");
        net.fails("old", MOVE);
        assert!(net.was_cut());
        assert_eq!(net.login("new"), Login::Held);
        net.sign_in("old", "login-old");
        net.mail.lists.store(usize::MAX, Ordering::SeqCst);
        let args = [MOVE, extra].concat();
        let (_, said) = net.latch("old", &args);
        assert_eq!(net.logins("old"), (some("login-old"), None), "{said}");
        // The other one is not lost either, and is named.
        assert_eq!(all_logins(&net, &["new"]), ["rt-hush-1"], "{said}");
        assert!(said.contains("mail"), "{said}");
    }
}

/// The new machine holds a login that a third one may have.
#[test]
fn a_login_held_for_another_machine_is_never_discarded() {
    let net = two();
    net.machine("third");
    net.enroll("third");
    net.with_logins("new");
    net.sign_in("new", "login-new");
    net.cut("take", 1, "reply");
    net.fails("new", &["home", "move", "me@third"]);
    assert_eq!(net.login("new"), Login::Held);
    let said = net.fails("old", &[MOVE, &["--replace"]].concat());
    assert_eq!(net.logins("new"), (None, some("login-new")), "{said}");
    assert_eq!(net.logins("old"), (some("rt-hush-1"), None), "{said}");
}

/// The new machine took the login, and only then it turned out not to work there.
#[test]
fn a_retry_that_fails_brings_everything_back() {
    let net = two();
    net.cut("take", 1, "reply");
    net.fails("old", MOVE);
    assert_eq!(net.logins("new"), (some("rt-hush-1"), None));
    net.mail.lists.store(0, Ordering::SeqCst);
    let said = net.fails("old", MOVE);
    assert!(said.contains("the check of 'mail'"), "{said}");
    assert_eq!(net.logins("old"), (some("rt-hush-1"), None), "{said}");
    assert_eq!(net.stored("new"), [""; 0], "{said}");
    assert_eq!(net.api_key("old").as_deref(), Some(KEY));
    assert!(said.contains("Every login is back"), "{said}");
}

/// A key that was not the moved one stays, and is named.
#[test]
fn only_the_key_that_moved_is_deleted() {
    let net = two();
    net.ok("new", &["home", "me@old"]);
    net.hold("new", "retire", 0);
    let said = std::thread::scope(|scope| {
        let moving = scope.spawn(|| net.ok("new", HERE));
        net.wait_held();
        net.set_key("old", "key-old");
        net.release();
        moving.join().unwrap()
    });
    assert_eq!(net.api_key("old").as_deref(), Some("key-old"), "{said}");
    assert_eq!(net.api_key("new").as_deref(), Some(KEY), "{said}");
    assert!(said.contains("api") && said.contains("still"), "{said}");
}

/// The old home has switched, and its answer is lost.
#[test]
fn a_lost_last_reply_does_not_hide_that_home_moved() {
    let net = two();
    net.ok("new", &["home", "me@old"]);
    net.cut("retire", 0, "reply");
    let said = net.ok("new", HERE);
    assert!(net.was_cut());
    assert!(said.contains("home is now this machine"), "{said}");
    assert_eq!(net.stored("old"), [""; 0]);
}

#[test]
fn a_login_that_works_nowhere_does_not_move() {
    let net = two();
    net.mail.lists.store(0, Ordering::SeqCst);
    let said = net.fails("old", MOVE);
    assert!(
        said.contains("'mail'") && said.contains("--without mail"),
        "{said}"
    );
    assert!(said.contains("nothing was moved"), "{said}");
    assert_eq!(net.stored("new"), [""; 0]);
    net.ok("old", &[MOVE, &["--without", "mail"]].concat());
}

/// The new machine listed the server's tools before, and can't start it any more.
#[test]
fn a_check_does_not_take_an_old_answer() {
    let net = two();
    let start = net.root.join("start.sh");
    let script = "[ -f \"$HOME/starts\" ] && exec /usr/bin/python3 \"$@\"";
    std::fs::write(&start, script).unwrap();
    let config = std::fs::read_to_string(net.paths("old").config_file).unwrap();
    let config = config
        .replace("\"/usr/bin/python3\"", "\"/bin/sh\"")
        .replace("args = [", &format!("args = [\"{}\", ", start.display()));
    for name in ["old", "new"] {
        std::fs::write(net.root.join(name).join("starts"), "").unwrap();
        let files = config.split("[routes.mail]").next().unwrap();
        let config = if name == "old" { &config } else { files };
        std::fs::write(net.paths(name).config_file, config).unwrap();
        net.ok(name, &["up", "--reload"]);
        assert!(net.ok(name, &["mcp", "list", "files"]).contains("read"));
    }
    std::fs::remove_file(net.root.join("new/starts")).unwrap();
    let said = net.fails("old", MOVE);
    assert!(said.contains("the check of 'files'"), "{said}");
    assert_eq!(net.login("old"), Login::Usable);
}

/// Started while no daemon ran, an agent runs its servers itself.
#[test]
fn an_agent_without_a_daemon_stops_answering_too() {
    for moved in [true, false] {
        let net = two();
        net.ok("old", &["up", "--stop"]);
        let mut agent = Agent::start(&net, "old");
        assert!(
            agent
                .call("read_files")
                .to_string()
                .contains("files on old")
        );
        net.ok("old", &["up"]);
        // Not from above the agent: that is no person.
        if moved {
            net.ok("new", &["home", "me@old"]);
            net.ok("new", HERE);
        } else {
            net.ok("old", &["home", "me@new"]);
        }
        let said = agent.call("read_files").to_string();
        assert!(!said.contains("files on"), "{said}");
        assert!(said.contains("Restart"), "{said}");
        let listed = agent.ask("tools/list", serde_json::json!({})).to_string();
        assert!(!listed.contains("read_files"), "{listed}");
    }
}

/// The destination now names a machine other than the one this one was told of.
#[test]
fn home_moves_only_from_the_machine_it_was() {
    let net = two();
    net.ok("new", &["home", "me@old"]);
    let file = net.paths("new").root.join("home.json");
    let mut home: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    home["machine_id"] = "another".into();
    std::fs::write(&file, home.to_string()).unwrap();
    let said = net.fails("new", HERE);
    assert!(said.contains("is not the machine it was"), "{said}");
    assert_eq!(net.login("old"), Login::Usable);
    assert_eq!(net.stored("new"), [""; 0]);
}

/// A machine that is no end of the move could read all that passes through it.
#[test]
fn a_third_machine_moves_nothing() {
    let net = two();
    net.machine("lap");
    net.ok("lap", &["home", "me@old"]);
    let said = net.fails("lap", MOVE);
    assert!(said.contains("could read every login"), "{said}");
    assert!(
        said.contains("home move me@new") && said.contains("home move here"),
        "{said}"
    );
    assert_eq!(net.login("old"), Login::Usable);
}

#[test]
fn a_new_home_where_nobody_can_approve_is_named_first() {
    for run_on in ["old", "new"] {
        let net = Net::new();
        net.machine("old");
        net.with_logins("old");
        net.machine("new");
        let command = if run_on == "old" {
            MOVE
        } else {
            net.ok("new", &["home", "me@old"]);
            HERE
        };
        let said = net.fails(run_on, command);
        assert!(said.contains("latch up --setup"), "{said}");
        assert!(said.contains("--no-approver"), "{said}");
        assert!(net.stored("new").is_empty() && net.routes("new").is_empty());
        assert_eq!(net.login("old"), Login::Usable);
        net.ok(run_on, &[command, &["--no-approver"]].concat());
        assert_eq!(net.login("new"), Login::Usable);
    }
}

#[test]
fn what_moves_nothing_changes_nothing() {
    let net = two();
    let all = || (net.settings("old"), net.settings("new"));
    let before = all();
    net.ok("old", &[MOVE, &["--dry-run"]].concat());
    assert_eq!(all(), before);
    net.fails("old", &["home", "me@old"]);
    assert_eq!(all(), before);
    net.mail.lists.store(0, Ordering::SeqCst);
    net.fails("old", MOVE);
    assert_eq!(all(), before);
}

#[test]
fn what_stays_behind_is_named_as_out_of_reach() {
    let net = two();
    let said = net.ok("old", &[MOVE, &["--without", "mail"]].concat());
    let line = said.lines().find(|l| l.contains("mail")).unwrap();
    assert!(line.contains("no longer"), "{said}");
}

/// Nobody planned for it, and it is not there.
#[test]
fn a_key_added_while_home_moves_is_named() {
    let net = two();
    net.hold("old", "commit", 0);
    let said = std::thread::scope(|scope| {
        let moving = scope.spawn(|| net.ok("old", MOVE));
        net.wait_held();
        let spec = latch::add::AddApiKeySpec {
            route_key: "late".into(),
            url: Some("https://late.example.test".into()),
            preset: None,
            header_name: None,
            header_prefix: None,
        };
        let value = zeroize::Zeroizing::new("sk-hush-late".to_owned());
        latch::add::add_api_key_route(&net.paths("old"), &net.key("old"), &spec, value).unwrap();
        net.release();
        moving.join().unwrap()
    });
    let line = said.lines().find(|l| l.contains("late")).unwrap();
    assert!(line.contains("no longer"), "{said}");
    assert_eq!(net.stored("old"), ["late"]);
}

/// `latch send` would not settle it.
#[test]
fn a_login_held_by_a_cut_move_is_settled_by_that_move() {
    let net = two();
    net.cut("take", 1, "reply");
    net.fails("old", MOVE);
    assert_eq!(net.login("old"), Login::Held);
    let custody = net.ok("old", &["custody"]);
    let (_, doctor) = net.latch("old", &["doctor"]);
    for said in [custody, doctor] {
        assert!(said.contains("latch home move me@new"), "{said}");
        assert!(!said.contains("send --move-oauth"), "{said}");
    }
}

/// A config that needs a newer latch says so on the new home too, and a route without a credential
/// moves after home did.
#[test]
fn all_of_the_config_moves() {
    let net = two();
    let path = net.paths("old").config_file;
    let config = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, format!("min_version = \"0.4.0\"\n{config}")).unwrap();
    std::fs::write(net.paths("new").config_file, "min_version = \"0.1.0\"\n").unwrap();
    net.ok("old", MOVE);
    let there = || std::fs::read_to_string(net.paths("new").config_file).unwrap();
    assert!(there().contains("min_version = \"0.4.0\""), "{}", there());

    let mut config = std::fs::read_to_string(&path).unwrap();
    config.push_str("\n[routes.later]\nkind = \"http\"\nurl = \"https://later.example.test\"\n");
    config = config.replace("kind = \"http\"", "kind = \"api-key\"");
    std::fs::write(&path, config).unwrap();
    net.ok("old", MOVE);
    assert!(there().contains("later.example.test"), "{}", there());
}
