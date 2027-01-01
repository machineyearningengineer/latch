#![allow(clippy::unwrap_used)]
use super::super::end::Route;
use super::*;
use crate::store::home_move::Machine;

fn route(has: Has) -> Route {
    Route {
        lists: true,
        has,
        ..Route::default()
    }
}

fn set(what: &str, to: &str) -> BTreeMap<String, String> {
    BTreeMap::from([(what.to_owned(), to.to_owned())])
}

fn machine(id: &str, routes: Vec<(&str, Has)>) -> Look {
    Look {
        machine_id: id.into(),
        enrolled: true,
        home: None,
        moving: None,
        took: BTreeSet::new(),
        settings: routes
            .iter()
            .map(|(name, _)| ((*name).to_owned(), set("url", "same")))
            .collect(),
        routes: routes
            .into_iter()
            .map(|(name, has)| (name.to_owned(), route(has)))
            .collect(),
    }
}

fn key(id: &str) -> Has {
    Has::Key(id.into())
}

fn login(id: &str) -> Has {
    Has::Login(id.into())
}

#[test]
fn everything_moves_to_an_empty_machine() {
    let from = machine(
        "a",
        vec![
            ("api", key("k")),
            ("files", Has::Nothing),
            ("mail", login("l")),
        ],
    );
    let plan = plan(&from, &machine("b", vec![]), &Options::default()).unwrap();
    let routes: Vec<_> = plan.routes.iter().map(|(n, w)| (n.as_str(), *w)).collect();
    assert_eq!(
        routes,
        [
            ("api", What::Key),
            ("files", What::Settings),
            ("mail", What::Login)
        ]
    );
}

/// What runs on the old home alone stays. A server elsewhere moves, without a credential too, and
/// so does all that a build says nothing of.
#[test]
fn only_what_runs_there_without_a_credential_stays() {
    let config: crate::config::UserConfig = toml::from_str(
        "[routes.app]\nkind = \"stdio\"\ncommand = \"app\"\n[routes.keyed]\nkind = \"stdio\"\ncommand = \"app\"\n[routes.both]\nkind = \"stdio\"\ncommand = \"app\"\n[routes.far]\nkind = \"http\"\nurl = \"https://far.example.test/mcp\"\n",
    )
    .unwrap();
    let routes = ["app", "both", "far", "keyed"].map(|name| {
        let has = if name == "keyed" {
            key("k")
        } else {
            Has::Nothing
        };
        (name, has)
    });
    let mut from = machine("a", routes.to_vec());
    let to = machine("b", vec![("both", Has::Nothing)]);
    let older = plan(&from, &to, &Options::default()).unwrap();
    assert_eq!(older.routes.len(), 4);
    assert!(older.local.is_empty() && older.taken.is_empty());

    for (name, route) in &mut from.routes {
        route.local = config.runs_here(name);
    }
    let plan = plan(&from, &to, &Options::default()).unwrap();
    let moves: Vec<_> = plan.routes.iter().map(|(n, w)| (n.as_str(), *w)).collect();
    assert_eq!(moves, [("far", What::Settings), ("keyed", What::Key)]);
    assert_eq!(
        (plan.local, plan.taken),
        (vec!["app".into()], vec!["both".into()])
    );
}

#[test]
fn another_credential_there_stops_the_move_unless_it_is_replaced() {
    let from = machine("a", vec![("api", key("k")), ("mail", login("l"))]);
    let to = machine("b", vec![("api", key("other")), ("mail", login("own"))]);
    let wrong = plan(&from, &to, &Options::default()).unwrap_err();
    assert_eq!(wrong.len(), 2, "{wrong:?}");
    let replace = Options {
        replace: true,
        ..Options::default()
    };
    assert!(plan(&from, &to, &replace).is_ok());
    // The same key is no conflict: an earlier try copied it.
    let to = machine("b", vec![("api", key("k"))]);
    assert!(plan(&from, &to, &Options::default()).is_ok());
}

/// A login on its way to another machine may be there by now, whatever a person says.
#[test]
fn a_held_login_stops_the_move() {
    let replace = Options {
        replace: true,
        ..Options::default()
    };
    let (empty, held) = (
        machine("a", vec![]),
        machine("b", vec![("mail", Has::Held)]),
    );
    assert!(plan(&held, &empty, &replace).is_err());
    for has in [login("l"), key("k"), Has::Nothing] {
        let from = machine("a", vec![("mail", has)]);
        assert!(plan(&from, &held, &replace).is_err());
    }
}

/// A credential there is not given to a route with other settings.
#[test]
fn a_credential_there_keeps_the_settings_it_is_for() {
    let from = machine("a", vec![("api", Has::Nothing)]);
    let mut to = machine("b", vec![("api", key("k"))]);
    assert!(plan(&from, &to, &Options::default()).is_ok());
    to.settings.insert("api".into(), set("url", "other"));
    assert!(plan(&from, &to, &Options::default()).is_err());
    to.routes.get_mut("api").unwrap().has = Has::Nothing;
    let wrong = plan(&from, &to, &Options::default()).unwrap_err();
    assert!(wrong[0].contains("'api' (url)"), "{wrong:?}");
    let replace = Options {
        replace: true,
        ..Options::default()
    };
    assert_eq!(plan(&from, &to, &replace).unwrap().changed, ["api"]);
}

fn record(id: u128, from: &str, to: &str, phase: Phase) -> Record {
    let machine = |id: &str| Machine {
        id: id.into(),
        name: id.into(),
    };
    Record {
        id: uuid::Uuid::from_u128(id),
        from: machine(from),
        to: machine(to),
        ssh: None,
        phase,
        routes: BTreeMap::new(),
        settings: BTreeMap::new(),
    }
}

#[test]
fn only_the_move_both_know_is_gone_on_with() {
    let found = |old: Option<Record>, new: Option<Record>| {
        let (mut a, mut b) = (machine("a", vec![]), machine("b", vec![]));
        (a.moving, b.moving) = (old, new);
        if only_begun(&a, &b).is_some() {
            a.moving = None;
        }
        under_way(("a", &a), ("b", &b)).map(|r| r.map(|r| r.phase))
    };
    let ours = |id, phase| Some(record(id, "a", "b", phase));
    assert_eq!(found(None, None), Ok(None));
    assert_eq!(
        found(ours(1, Phase::Ended), ours(1, Phase::Ended)),
        Ok(None)
    );
    // The new home's phase decides.
    for (old, new) in [
        (Phase::Moving, Phase::Moving),
        (Phase::Moving, Phase::Taken),
        (Phase::Ended, Phase::Back),
    ] {
        assert_eq!(found(ours(1, old), ours(1, new)), Ok(Some(new)));
    }
    let begun = found(ours(1, Phase::Begun), None);
    assert_eq!(begun, Ok(None));
    // Ended by a person on one side, or another move.
    assert!(found(ours(1, Phase::Moving), ours(1, Phase::Ended)).is_err());
    assert!(found(ours(1, Phase::Ended), ours(1, Phase::Taken)).is_err());
    assert!(found(ours(1, Phase::Ended), ours(1, Phase::Moving)).is_err());
    assert!(found(ours(1, Phase::Moving), ours(2, Phase::Moving)).is_err());
    assert!(found(None, ours(1, Phase::Moving)).is_err());
    let other = Some(record(3, "c", "b", Phase::Moving));
    assert!(found(None, other.clone()).is_err());
    assert!(found(ours(1, Phase::Begun), other).is_err());
}

#[test]
fn what_cannot_move_is_named_before_anything_does() {
    let mut from = machine("a", vec![("api", key("k")), ("aws", Has::Nothing)]);
    from.routes.get_mut("api").unwrap().misfit = true;
    from.settings.insert("aws".into(), set(EXCHANGE, "own"));
    let to = machine("b", vec![]);
    let wrong = plan(&from, &to, &Options::default()).unwrap_err();
    assert!(
        wrong.iter().all(|why| why.contains("--without")),
        "{wrong:?}"
    );
    let without = |names: &[&str]| Options {
        without: names.iter().map(|n| (*n).to_owned()).collect(),
        ..Options::default()
    };
    let left = plan(&from, &to, &without(&["api", "aws"])).unwrap();
    assert_eq!(left.stay, ["api"]);
    assert!(left.routes.is_empty());
    assert!(plan(&from, &to, &without(&["typo"])).is_err());
}

#[test]
fn a_machine_with_another_home_is_not_taken_over() {
    let (a, mut b) = (machine("a", vec![]), machine("b", vec![]));
    assert!(ensure_fit(("a", &a), ("b", &b)).is_ok());
    assert!(ensure_fit(("a", &a), ("a", &a)).is_err());
    for (id, fits) in [("a", true), ("c", false)] {
        b.home = Some(Home::At {
            ssh: "x".into(),
            machine_id: id.into(),
        });
        assert_eq!(ensure_fit(("a", &a), ("b", &b)).is_ok(), fits);
    }
}
