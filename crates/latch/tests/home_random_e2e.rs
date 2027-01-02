//! Moves of home interrupted at random: first tries, retries and ways back, with two machines that
//! move to the same one at once, and logins made in between. Nothing is ever lost or in use twice.
//! `LATCH_RANDOM_MOVES` sets how many rounds run.
#![allow(clippy::unwrap_used)]

#[path = "support/home.rs"]
mod support;

use std::collections::BTreeSet;
use std::process::Stdio;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use support::Net;

/// SplitMix64, so that a round can be run again.
struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        usize::try_from((z ^ (z >> 31)) % u64::try_from(n).unwrap()).unwrap()
    }

    fn of<'a, T: ?Sized>(&mut self, all: &[&'a T]) -> &'a T {
        all[self.below(all.len())]
    }
}

/// What the other machine is asked for when a move goes well, and when it is turned back: of the
/// new home, and of the old one.
const TO: [&[&str]; 2] = [
    &["begin", "take", "check", "look", "commit", "finish"],
    &["turn-back", "offer", "settle", "finish"],
];
const FROM: [&[&str]; 2] = [
    &["check", "begin", "offer", "settle", "look", "retire"],
    &["undo", "take", "finish"],
];

/// Every login and key is somewhere, and no login is usable in two places.
fn assert_kept(net: &Net, machines: &[&str], logins: &BTreeSet<String>, keys: &[&str], at: &str) {
    let found: Vec<_> = machines.iter().map(|name| net.logins(name)).collect();
    for login in logins {
        let usable = found.iter().filter(|(u, _)| u.as_ref() == Some(login));
        let held = found.iter().filter(|(_, h)| h.as_ref() == Some(login));
        let (usable, held) = (usable.count(), held.count());
        assert!(
            usable <= 1 && usable + held >= 1,
            "{at}: {login}: {found:?}"
        );
    }
    let stored: Vec<_> = machines.iter().map(|name| net.api_key(name)).collect();
    for key in keys {
        let kept = stored.iter().any(|s| s.as_deref() == Some(key));
        assert!(kept, "{at}: {key}: {stored:?}");
    }
}

/// How many commands were interrupted, of those how many went on with a move that was cut before,
/// and how many were to be turned back.
#[derive(Debug, Default)]
struct Seen {
    cut: usize,
    again: usize,
    back: usize,
}

fn round(seed: u64) -> Seen {
    let mut random = Random(seed);
    let net = Net::new();
    // Two that each want to move to the third, or one that is moved from the other side.
    let here = random.below(3) == 0;
    let sources: &[&str] = if here { &["a"] } else { &["a", "c"] };
    let keys: Vec<_> = sources
        .iter()
        .map(|name| format!("sk-hush-{name}"))
        .collect();
    let keys: Vec<_> = keys.iter().map(String::as_str).collect();
    let mut logins = BTreeSet::new();
    for (name, key) in sources.iter().zip(&keys) {
        net.machine(name);
        net.with_logins(name);
        net.with_site(name);
        net.set_key(name, key);
        net.sign_in(name, &format!("rt-hush-{name}"));
        logins.insert(format!("rt-hush-{name}"));
        net.ok(name, &["up", "--reload"]);
    }
    net.machine("b");
    net.enroll("b");
    if here {
        net.ok("b", &["home", "me@a"]);
    }
    let machines = [sources, &["b"]].concat();
    let args = |name| match here {
        true => ("b", ["home", "move", "here"]),
        false => (name, ["home", "move", "me@b"]),
    };
    let command = |name| {
        let (name, args) = args(name);
        net.latch(name, &args)
    };
    let mut seen = Seen::default();
    for step in 0..6 {
        // The provider fails, which turns a move back.
        let fails = random.below(3) < 2;
        let lists = if fails {
            1 + random.below(2)
        } else {
            usize::MAX
        };
        net.mail.lists.store(lists, Ordering::SeqCst);
        let steps = if here { FROM } else { TO };
        let at_step = random.of(steps[usize::from(fails)]);
        let lose = random.of(&["request", "reply"]);
        net.cut(at_step, random.below(2), lose);
        let at = format!("round {seed} step {step}");
        let under_way = net.ok("b", &["home"]).contains("not finished");
        let mut stopped = true;
        if random.below(4) == 0 {
            // The command itself is killed, wherever it is.
            let (name, args) = args(random.of(sources));
            let mut child = net.command(name, env!("CARGO_BIN_EXE_latch"));
            let child = child.args(args).stdout(Stdio::null()).stderr(Stdio::null());
            let mut child = child.spawn().unwrap();
            let after = u64::try_from(100 + random.below(500)).unwrap();
            std::thread::sleep(Duration::from_millis(after));
            stopped = child.try_wait().unwrap().is_none();
            let _ = child.kill();
            child.wait().unwrap();
            // What it asked for last may still be done.
            std::thread::sleep(Duration::from_millis(200));
        } else if !here && random.below(2) == 0 {
            // Two machines at once, or one twice.
            let both = [sources[0], random.of(sources)];
            std::thread::scope(|scope| {
                for name in both {
                    scope.spawn(|| command(name));
                }
            });
        } else {
            command(random.of(sources));
            stopped = net.was_cut();
        }
        if stopped {
            seen.cut += 1;
            seen.again += usize::from(under_way);
            seen.back += usize::from(fails);
        }
        assert_kept(&net, &machines, &logins, &keys, &at);
        // Somebody signs in on the new machine while nothing of its own is there.
        if random.below(4) == 0 && net.logins("b") == (None, None) {
            let login = format!("rt-hush-own-{step}");
            net.sign_in("b", &login);
            logins.insert(login);
            assert_kept(&net, &machines, &logins, &keys, &at);
        }
        let moved = |name: &&str| {
            let said = net.ok(name, &["home"]);
            said.contains("home is me@b") || said.contains("home moved to")
        };
        if sources.iter().any(moved) {
            break;
        }
    }

    // Left alone, each command ends what it began.
    let _ = std::fs::remove_file(net.root.join("cut"));
    net.mail.lists.store(usize::MAX, Ordering::SeqCst);
    let mut said = String::new();
    for _ in 0..4 {
        for name in sources {
            said.push_str(&command(name).1);
        }
    }
    let at = format!("round {seed} at the end");
    assert_kept(&net, &machines, &logins, &keys, &at);
    for name in &machines {
        assert_eq!(net.logins(name).1, None, "{at}: held on {name}: {said}");
        let home = net.ok(name, &["home"]);
        assert!(!home.contains("not finished"), "{at}: {name}: {home}");
    }
    seen
}

#[test]
fn a_move_interrupted_anywhere_loses_nothing() {
    let rounds = std::env::var("LATCH_RANDOM_MOVES").map_or(12, |n| n.parse().unwrap());
    let first: u64 = std::env::var("LATCH_RANDOM_SEED").map_or(1, |n| n.parse().unwrap());
    let (next, all) = (AtomicU64::new(first), Mutex::new(Seen::default()));
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                loop {
                    let seed = next.fetch_add(1, Ordering::SeqCst);
                    if seed >= first + rounds {
                        break;
                    }
                    let seen = round(seed);
                    let mut all = all.lock().unwrap();
                    all.cut += seen.cut;
                    all.again += seen.again;
                    all.back += seen.back;
                }
            });
        }
    });
    let all = all.into_inner().unwrap();
    println!("{rounds} rounds: {all:?}");
    assert!(all.again > 0 && all.back > 0, "{all:?}");
}
