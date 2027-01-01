use super::*;

#[test]
fn a_login_pushed_as_a_key_is_refused() {
    let login = r#"{"access_token":"at","token_type":"Bearer","client_id":"c","token_endpoint":"https://mcp.example/token","token_endpoint_auth_method":"none","issuer":"https://mcp.example"}"#;
    let check = |secret: &str| {
        let spec = serde_json::json!({
            "key": "linear",
            "url": "https://mcp.example/mcp",
            "credential_kind": "api-key",
            "secret_value": secret,
        });
        validate_push_spec(&serde_json::from_value(spec).unwrap())
    };
    assert!(check(login).unwrap_err().contains("is a login"));
    assert!(check("key-1").is_ok());
    let unset = serde_json::json!({
        "key": "linear", "url": "https://mcp.example/mcp", "secret_value": login,
    });
    assert!(validate_push_spec(&serde_json::from_value(unset).unwrap()).is_err());
}
