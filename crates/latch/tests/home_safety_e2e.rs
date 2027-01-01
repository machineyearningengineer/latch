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

/// A config that needs a newer latch says so on the new home too.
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
}

/// Writes `to` in place of `from` in the config of `name`, whose daemon reads it.
fn edit(net: &Net, name: &str, from: &str, to: &str) {
    let path = net.paths(name).config_file;
    let config = std::fs::read_to_string(&path).unwrap();
    assert!(config.contains(from), "{config}");
    std::fs::write(&path, config.replace(from, to)).unwrap();
    net.ok(name, &["up", "--reload"]);
}

const LOOSE: &str = "gate_tools = [\"erase\"]";
const STRICT: &str = "gate_tools = [\"erase\", \"read\"]";

fn config(net: &Net, name: &str) -> latch::config::UserConfig {
    latch::config::UserConfig::load(&net.paths(name).config_file).unwrap()
}

#[test]
fn a_finished_move_run_again_changes_nothing() {
    let net = two();
    net.ok("old", &[MOVE, &["--without", "mail"]].concat());
    edit(&net, "new", LOOSE, STRICT);
    let before = net.settings("new");
    for args in [
        &["--without", "mail"][..],
        &["--without", "mail", "--replace"],
    ] {
        let said = net.ok("old", &[MOVE, args].concat());
        assert!(said.contains("home is already me@new"), "{said}");
        assert_eq!(net.settings("new"), before, "{said}");
    }
    // What stayed can still go. Nothing else does.
    net.ok("old", MOVE);
    assert_eq!(net.login("new"), Login::Usable);
    assert_eq!(
        config(&net, "new").routes["files"].gate_tools,
        ["erase", "read"]
    );
    let said = net.ok("old", MOVE);
    assert!(said.contains("home is already me@new"), "{said}");
}

#[test]
fn a_rule_there_is_replaced_only_when_asked() {
    let net = two();
    std::fs::copy(net.paths("old").config_file, net.paths("new").config_file).unwrap();
    edit(&net, "new", LOOSE, STRICT);
    edit(&net, "new", "[\"files\", \"mail\"]", "[\"files\"]");
    let before = net.settings("new");
    for more in [&[][..], &["--dry-run"]] {
        let said = net.fails("old", &[MOVE, more].concat());
        for named in ["'files'", "gate_tools", "profile 'work'", "--replace"] {
            assert!(said.contains(named), "{named}: {said}");
        }
        assert!(said.contains("nothing was moved"), "{said}");
        assert_eq!(net.settings("new"), before);
    }
    let said = net.ok("old", &[MOVE, &["--replace"]].concat());
    assert!(
        said.contains("files") && said.contains("profile 'work'"),
        "{said}"
    );
    assert_eq!(config(&net, "new").routes["files"].gate_tools, ["erase"]);
}

/// The rule was made after the move began, so nobody agreed to replace it.
#[test]
fn a_rule_made_there_during_a_move_stays() {
    for (after, replace) in [(0, false), (1, false), (0, true)] {
        let net = two();
        std::fs::copy(net.paths("old").config_file, net.paths("new").config_file).unwrap();
        let args = [MOVE, if replace { &["--replace"] } else { &[] }].concat();
        net.cut("take", after, "request");
        net.fails("old", &args);
        assert!(net.was_cut());
        edit(&net, "new", "[\"erase\"]", "[\"erase\", \"read\"]");
        let said = net.fails("old", &args);
        assert!(
            said.contains("files") && said.contains("home is still"),
            "{said}"
        );
        assert_eq!(
            config(&net, "new").routes["files"].gate_tools,
            ["erase", "read"]
        );
        assert_eq!(net.logins("old"), (some("rt-hush-1"), None), "{said}");
        assert_eq!(net.stored("new"), [""; 0], "{said}");
    }
}

/// No machine is left in a move.
fn assert_over(net: &Net, said: &str) {
    for name in ["old", "new"] {
        let home = net.ok(name, &["home"]);
        assert!(!home.contains("not finished"), "{name}: {home}: {said}");
    }
}

#[test]
fn a_move_of_nothing_does_not_begin() {
    let net = two();
    for more in [&[][..], &["--dry-run"]] {
        let args = [MOVE, &["--without", "api,mail,files"], more].concat();
        let said = net.fails("old", &args);
        assert!(said.contains("there is nothing to move"), "{said}");
        assert!(!said.contains("Run the same command again"), "{said}");
        assert_over(&net, &said);
    }
    net.ok("old", MOVE);
    assert_eq!(net.login("new"), Login::Usable);
}

/// Each way at once, where the other machine has no route, or one of its own.
#[test]
fn two_opposite_moves_get_in_no_ones_way() {
    for own in [false, true] {
        let net = two();
        if own {
            let other = "[routes.other]\nkind = \"api-key\"\nurl = \"https://o.example.test\"\n";
            std::fs::write(net.paths("new").config_file, other).unwrap();
        }
        let back = &["home", "move", "me@old"];
        let start = std::sync::Barrier::new(2);
        let said = std::thread::scope(|scope| {
            let run = |name, args: &'static [&str]| {
                start.wait();
                net.latch(name, args)
            };
            let first = scope.spawn(move || run("old", MOVE));
            let second = scope.spawn(move || run("new", back));
            format!("{:?} {:?}", first.join().unwrap(), second.join().unwrap())
        });
        assert_over(&net, &said);
        assert_eq!(all_logins(&net, &["old", "new"]), ["rt-hush-1"], "{said}");
    }
}

/// Cut before the other machine knew of it. That one is told how to go on, and it is so.
#[test]
fn a_move_that_only_began_is_in_the_way_until_it_is_run_again() {
    let net = two();
    let other = "[routes.other]\nkind = \"api-key\"\nurl = \"https://o.example.test\"\n";
    std::fs::write(net.paths("new").config_file, other).unwrap();
    net.cut("begin", 0, "request");
    net.fails("old", MOVE);
    let said = net.fails("new", &["home", "move", "me@old"]);
    assert!(said.contains("with `latch home move me@new`"), "{said}");
    assert!(!said.contains("Run the same command again"), "{said}");
    net.ok("old", MOVE);
    assert_over(&net, &said);
}

/// The new home took over, and a person ended the move on the old one before it knew.
#[test]
fn a_move_ended_on_one_side_says_what_ends_it() {
    let net = two();
    net.ok("new", &["home", "me@old"]);
    net.hold("new", "retire", 0);
    std::thread::scope(|scope| {
        let moving = scope.spawn(|| net.latch("new", HERE));
        net.wait_held();
        net.ok("old", &["home", "off"]);
        net.release();
        let (_, said) = moving.join().unwrap();
        assert!(!said.contains("Run the same command again"), "{said}");
        assert!(
            said.contains("End it on") && said.contains("latch home off"),
            "{said}"
        );
    });
    net.ok("new", &["home", "off"]);
    assert_over(&net, "");
    assert_eq!(all_logins(&net, &["old", "new"]), ["rt-hush-1"]);
}

/// A newer login on the old home keeps the moved one from coming back.
#[test]
fn a_login_that_did_not_come_back_is_not_said_to_be() {
    for in_return in [false, true] {
        let net = two();
        let args = if in_return {
            net.mail.lists.store(1, Ordering::SeqCst);
            net.cut("offer", 0, "reply");
            [MOVE, &["--without", "mail"]].concat()
        } else {
            net.cut("check", 1, "request");
            MOVE.to_vec()
        };
        net.fails("old", MOVE);
        assert!(net.was_cut());
        net.sign_in("old", "login-old");
        net.mail.lists.store(usize::MAX, Ordering::SeqCst);
        let said = net.fails("old", &args);
        assert!(!said.contains("Every login is back"), "{said}");
        let line = said.lines().rfind(|l| l.trim_start().starts_with("mail"));
        let line = line.unwrap_or_else(|| unreachable!("{said}"));
        assert!(line.contains("another one on me@new"), "{said}");
        assert!(line.contains("latch revoke mail"), "{said}");
        assert_eq!(
            all_logins(&net, &["old", "new"]),
            ["login-old", "rt-hush-1"]
        );
        // And that does it.
        net.ok("new", &["revoke", "mail"]);
        net.ok("old", MOVE);
        assert_eq!(net.logins("new").0, some("login-old"));
    }
}

/// The old home's record of the move is older than the move, as from a restored disk.
#[test]
fn an_older_record_gives_no_newer_login_away() {
    let net = two();
    let record = |name: &str| rusqlite::Connection::open(net.paths(name).db_file).unwrap();
    net.cut("take", 0, "request");
    net.fails("old", MOVE);
    let select = "SELECT record FROM custody_home_move";
    let earlier: String = record("old").query_row(select, [], |r| r.get(0)).unwrap();
    net.cut("check", 1, "request");
    net.fails("old", MOVE);
    assert!(net.was_cut());
    net.sign_in("old", "login-old");
    let update = "UPDATE custody_home_move SET record = ?1";
    record("old").execute(update, [earlier]).unwrap();
    let said = net.fails("old", MOVE);
    assert_eq!(
        all_logins(&net, &["old", "new"]),
        ["login-old", "rt-hush-1"],
        "{said}"
    );
    assert_over(&net, &said);
}

/// The other machine wrote it, and it may not do anything to this terminal.
#[test]
fn a_name_from_the_other_machine_is_safe_to_print() {
    let evil = "x\u{1b}[2Jevil";
    for what in ["from", "to", "route"] {
        let net = two();
        net.cut("take", 1, "request");
        net.fails("old", MOVE);
        let db = rusqlite::Connection::open(net.paths("new").db_file).unwrap();
        let select = "SELECT record FROM custody_home_move";
        let record: String = db.query_row(select, [], |r| r.get(0)).unwrap();
        let mut record: serde_json::Value = serde_json::from_str(&record).unwrap();
        if what == "route" {
            record["routes"][evil] = record["routes"]["mail"].clone();
        } else {
            record[what]["name"] = evil.into();
        }
        let update = "UPDATE custody_home_move SET record = ?1";
        db.execute(update, [record.to_string()]).unwrap();
        for args in [&[MOVE, &["--dry-run"]].concat()[..], MOVE] {
            let (_, said) = net.latch("old", args);
            assert!(!said.contains('\u{1b}'), "{what}: {said:?}");
        }
        let (_, said) = net.latch("new", &["home"]);
        assert!(!said.contains('\u{1b}'), "{what}: {said:?}");
    }
}

#[test]
fn keys_left_on_both_machines_by_a_move_ended_by_hand_are_named() {
    let net = two();
    net.cut("take", 1, "request");
    net.fails("old", MOVE);
    for name in ["old", "new"] {
        assert_eq!(net.api_key(name).as_deref(), Some(KEY));
        let said = net.ok(name, &["home", "off"]);
        let line = said.lines().find(|l| l.contains("API keys")).unwrap();
        assert!(line.contains("both machines: api."), "{said}");
    }

    // Nothing was copied yet.
    let net = two();
    net.cut("begin", 0, "request");
    net.fails("old", MOVE);
    let said = net.ok("old", &["home", "off"]);
    assert!(!said.contains("API keys"), "{said}");
}

/// Its login is on its way or there, so a new one would be wrong.
#[test]
fn a_call_during_a_move_hears_that_home_moves() {
    let net = two();
    net.hold("old", "commit", 0);
    std::thread::scope(|scope| {
        let moving = scope.spawn(|| net.ok("old", MOVE));
        net.wait_held();
        let said = net.fails("old", &["mcp", "call", "mail.send"]);
        net.release();
        moving.join().unwrap();
        assert!(said.contains("home is being moved"), "{said}");
        assert!(!said.contains("latch login"), "{said}");
    });
}

#[test]
fn nothing_is_received_or_restored_away_from_home() {
    let net = two();
    net.ok("new", &["home", "me@old"]);
    for args in [["receive", "123456@127.0.0.1:9"], ["restore", "some.latch"]] {
        let said = net.fails("new", &args);
        assert!(said.contains("the logins are on me@old"), "{said}");
        assert!(said.contains("Run this command on that machine"), "{said}");
    }
}

/// Nobody can approve it there any more, and it must not run.
#[test]
fn a_call_that_waits_for_approval_ends_when_home_moves() {
    let net = two();
    net.ok("new", &["home", "me@old"]);
    let mut agent = Agent::start(&net, "old");
    agent.send(
        "tools/call",
        serde_json::json!({"name": "erase_files", "arguments": {}}),
    );
    let gates = || {
        let store = latch::store::Store::open(&net.paths("old").db_file).unwrap();
        let now = latch::custody::oauth::now_unix_ms();
        store.list_pending_gates(now, 9).unwrap().len()
    };
    for _ in 0..200 {
        if gates() == 1 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert_eq!(gates(), 1);
    net.ok("new", HERE);
    assert_eq!(gates(), 0);
    let said = agent
        .reply_in(std::time::Duration::from_secs(10))
        .to_string();
    assert!(said.contains("moved from here"), "{said}");
    assert!(!net.root.join("ran").exists(), "a gated tool ran");
}

/// The one that is late finds that home has moved, as it was asked to.
#[test]
fn the_same_move_twice_at_once_fails_for_neither() {
    let net = two();
    net.ok("new", &["home", "me@old"]);
    net.hold("old", "commit", 0);
    std::thread::scope(|scope| {
        let first = scope.spawn(|| net.latch("old", MOVE));
        net.wait_held();
        net.ok("new", HERE);
        net.release();
        let (moved, said) = first.join().unwrap();
        assert!(moved && said.contains("home is now me@new"), "{said}");
    });
    assert_eq!(all_logins(&net, &["old", "new"]), ["rt-hush-1"]);
}
