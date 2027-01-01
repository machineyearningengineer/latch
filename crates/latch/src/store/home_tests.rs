#![allow(clippy::unwrap_used)]
use super::*;

fn changing(root: &Path) -> Changing {
    std::fs::create_dir_all(root.join("locks")).unwrap();
    Changing::take(root).unwrap()
}

/// An unreadable file may say that home is elsewhere, so nothing here answers.
#[test]
fn a_home_file_that_cannot_be_read_answers_no_agent() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    assert_eq!(load(dir.path()), Ok(None));
    assert!(elsewhere(dir.path()).is_none());
    assert!(ensure_enrolled(Some(&db)).is_ok());

    std::fs::write(dir.path().join("home.json"), "{\"home\":\"new\"}").unwrap();
    assert!(elsewhere(dir.path()).is_some());
    assert!(ensure_enrolled(Some(&db)).is_err());

    let changing = changing(dir.path());
    assert!(changing.share().is_err());
    changing.save(None).unwrap();
    assert!(ensure_enrolled(Some(&db)).is_ok());
    // From the first connection of another machine on.
    changing.share().unwrap();
    assert!(elsewhere(dir.path()).is_none());
    assert!(matches!(
        ensure_enrolled(Some(&db)),
        Err(StoreError::NotEnrolled(_))
    ));
    // Where home is says nothing about that.
    changing.save(None).unwrap();
    assert!(ensure_enrolled(Some(&db)).is_err());
    changing.withdraw().unwrap();
    changing.withdraw().unwrap();
    assert!(ensure_enrolled(Some(&db)).is_ok());
}

/// The forms another version reads.
#[test]
fn stored_forms_stay() {
    let dir = tempfile::tempdir().unwrap();
    for (text, home) in [
        (
            r#"{"home":"at","ssh":"me@box","machine_id":"m"}"#,
            Home::At {
                ssh: "me@box".into(),
                machine_id: "m".into(),
            },
        ),
        (
            r#"{"home":"moved","to":"box","machine_id":"m"}"#,
            Home::Moved {
                to: "box".into(),
                machine_id: "m".into(),
            },
        ),
    ] {
        std::fs::write(dir.path().join("home.json"), text).unwrap();
        assert_eq!(load(dir.path()), Ok(Some(home.clone())));
        assert_eq!(serde_json::to_string(&home).unwrap(), text);
        changing(dir.path()).save(Some(&home)).unwrap();
        assert_eq!(load(dir.path()), Ok(Some(home)));
    }
}

#[test]
fn only_a_socket_in_the_home_directory_leads_away() {
    assert!(leads_away(Path::new("/x/home/12.sock")));
    assert!(!leads_away(Path::new("/x/data.sock")));
}
