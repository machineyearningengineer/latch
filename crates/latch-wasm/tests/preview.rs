use latch_wasm::{compile, verify};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
struct Fixture {
    policy: Value,
    cases: Vec<(Value, String, String, Option<String>)>,
}

#[test]
fn native_policy_vectors() -> Result<(), String> {
    let fixture: Fixture =
        serde_json::from_str(include_str!("vectors.json")).map_err(|e| e.to_string())?;
    let engine = compile(&fixture.policy.to_string())?;
    for (request, verdict, reason, estimate) in fixture.cases {
        let actual: Value = serde_json::from_str(&engine.evaluate(&request.to_string(), 0)?)
            .map_err(|e| e.to_string())?;
        assert_eq!(
            actual,
            json!({"verdict": verdict, "reason":reason, "estimatedMicros":estimate, "budgetMicros":"50000"})
        );
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Snapshot {
    payload: String,
    signature: String,
    public_key: String,
}

#[test]
fn signed_snapshot_v1() -> Result<(), String> {
    let Snapshot {
        payload,
        signature,
        public_key,
    } = serde_json::from_str(include_str!("snapshot-v1.json")).map_err(|e| e.to_string())?;
    let expiry = 4_102_444_800_000;
    let request = r#"{"route":"github","tool":"inspect"}"#;
    let engine = verify(&payload, &signature, &public_key, expiry - 1)?;
    assert!(engine.evaluate(request, expiry - 1)?.contains("allow"));
    assert!(engine.evaluate(request, expiry).is_err());
    assert!(verify(&payload, &signature, &public_key, expiry).is_err());
    assert!(verify(&format!("{payload} "), &signature, &public_key, 0).is_err());
    Ok(())
}
