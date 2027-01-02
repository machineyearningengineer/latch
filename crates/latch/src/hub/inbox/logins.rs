//! Stored logins that only a new sign-in helps, as [`crate::custody`] found when it tried to renew
//! them, in whatever process. They are told, not asked: there is nothing here to approve.

use serde_json::{Value, json};

use super::Host;
use crate::action_card::escape_controls;
use crate::store::{Store, StoreError};

/// Every ended login an agent still uses, with why it was not renewed and what to run.
pub(super) fn ended(state: &dyn Host, store: &Store) -> Result<Vec<Value>, StoreError> {
    let logins = store.ended_logins(state.owner_id())?.into_iter();
    Ok(logins
        .filter_map(|login| {
            let (machine, command) = state.sign_in(&login.route_key)?;
            let text = format!(
                "The login for '{}' on {machine} was not renewed: {}.",
                login.route_key, login.why
            );
            Some(json!({
                "id": login.id,
                "text": escape_controls(&text),
                "command": escape_controls(&command),
            }))
        })
        .collect())
}

/// The ended logins to push now.
pub(super) fn to_announce(
    state: &dyn Host,
    store: &Store,
    now: i64,
) -> Result<Vec<String>, StoreError> {
    let mut ids = Vec::new();
    for login in store.ended_logins(state.owner_id())? {
        if store.claim_login_notice(&login.id, now)? && state.sign_in(&login.route_key).is_some() {
            ids.push(login.id);
        }
    }
    Ok(ids)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::hub::state::HubState;
    use crate::store::inbox::LOGIN_RETRY_MS;
    use crate::store::{FailedRenewal, UpsertAccount};

    #[tokio::test]
    async fn a_hub_tells_of_its_own_login_until_a_push_went_out() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("hub.toml");
        std::fs::write(
            &config,
            "[hub]\npublic_url = \"https://hub.test\"\n[[routes]]\nkey = \"mail\"\nkind = \"oauth2\"\nurl = \"https://mail.test\"\n",
        )
        .unwrap();
        let key = dir.path().join("master.key");
        let state = HubState::init(dir.path().join("state"), config, Some(&key)).unwrap();
        let mut store = Store::open(&state.db_path).unwrap();
        assert!(ended(&*state, &store).unwrap().is_empty());
        for route_key in ["mail", "gone"] {
            let account = store
                .upsert_account(&UpsertAccount {
                    owner_id: state.hub_owner_id,
                    route_key,
                    kind: "oauth2",
                    destination_origin: "https://mail.test",
                    issuer: None,
                    token_origin: None,
                    config_json: "{}",
                    now_ms: 1,
                })
                .unwrap();
            store.replace_secret(account.id, b"sealed", 1).unwrap();
            let failed = FailedRenewal {
                why: "no\nmore".to_owned(),
                needs_login: true,
                at_ms: 1,
            };
            assert!(
                store
                    .record_failed_renewal(account.id, b"sealed", &failed)
                    .unwrap()
            );
        }
        let listed = ended(&*state, &store).unwrap();
        assert_eq!(listed.len(), 1, "{listed:?}");
        assert_eq!(
            listed[0]["text"],
            r"The login for 'mail' on the Hub hub.test was not renewed: no\nmore."
        );
        assert_eq!(listed[0]["command"], "latch login mail --hub <hub>");

        // Until a push reached someone, the next goes a minute later; then none.
        let announced = |now| to_announce(&*state, &store, now).unwrap();
        let id = listed[0]["id"].as_str().unwrap().to_owned();
        assert_eq!(announced(5), std::slice::from_ref(&id));
        assert!(announced(4 + LOGIN_RETRY_MS).is_empty());
        assert_eq!(announced(5 + LOGIN_RETRY_MS), std::slice::from_ref(&id));
        store.login_notice_sent(&id).unwrap();
        let later = 5 + 100 * crate::store::inbox::NOTIFIED_KEEP_MS;
        store.mark_inbox_notified("another", later).unwrap();
        assert!(announced(later).is_empty());
    }
}
