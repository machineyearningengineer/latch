#![allow(clippy::unwrap_used)]
use super::*;

fn tightened(mut schema: Value) -> Value {
    strict(&mut schema).unwrap();
    schema
}

fn object(properties: Value) -> Value {
    json!({"type":"object","properties":properties})
}

#[test]
fn nested_unions_accept_each_shape_and_still_reject_typos() {
    // Shaped like a search tool whose sources are names or objects.
    let s = tightened(object(json!({"sources":{"type":"array","items":{"anyOf":[
        {"type":"string","enum":["web","news"]},
        {"type":"object","properties":{"type":{"type":"string"}},"required":["type"]}
    ]}}})));
    check(&s, &json!({"sources":["web",{"type":"news"}]})).unwrap();
    for bad in [
        json!(["pdf"]),
        json!([{"kind":"web"}]),
        json!([{"type":"web","x":1}]),
    ] {
        let err = check(&s, &json!({"sources":bad})).unwrap_err();
        assert!(err.starts_with("arguments.sources[0] "), "{err}");
    }
}

#[test]
fn a_union_beside_properties_does_not_reject_their_fields() {
    let s = tightened(object(json!({"person":{
        "type":"object",
        "properties":{"email":{"type":"string"},"name":{"type":"string"}},
        "anyOf":[{"properties":{"email":{"pattern":"\\S"}},"required":["email"]},{"required":["name"]}]
    }})));
    check(&s, &json!({"person":{"email":"a","name":"b"}})).unwrap();
    assert!(check(&s, &json!({"person":{}})).is_err());
}

#[test]
fn free_form_objects_and_maps_stay_open() {
    let s = tightened(object(json!({
        "metadata":{"type":"object"},
        "anything":{},
        "labels":{"type":"object","additionalProperties":{"type":"string"}},
        "nested":{"type":"object","properties":{"id":{"type":"integer"}}}
    })));
    check(
        &s,
        &json!({"metadata":{"a":{"b":1}},"anything":{"c":[1]},"labels":{"env":"dev"}}),
    )
    .unwrap();
    assert!(check(&s, &json!({"labels":{"env":1}})).is_err());
    assert_eq!(
        check(&s, &json!({"nested":{"id":1,"idd":2}})).unwrap_err(),
        "arguments.nested.idd is not a declared field"
    );
    // The root closes over its declared fields even when the upstream left it open.
    let mut open = object(json!({"q":{"type":"string"}}));
    open["additionalProperties"] = json!(true);
    assert!(check(&tightened(open), &json!({"q":"a","extra":1})).is_err());
}

#[test]
fn local_references_resolve_and_recursion_ends() {
    let s = tightened(json!({
        "type":"object",
        "properties":{"tree":{"$ref":"#/$defs/Node"},"loop":{"$ref":"#/$defs/Loop"}},
        "$defs":{
            "Node":{"type":"object","properties":{"kids":{"type":"array","items":{"$ref":"#/$defs/Node"}}}},
            "Loop":{"$ref":"#/$defs/Loop"}
        }
    }));
    check(&s, &json!({"tree":{"kids":[{"kids":[]}]}})).unwrap();
    assert!(check(&s, &json!({"tree":{"kids":[{"kid":[]}]}})).is_err());
    assert!(check(&s, &json!({"loop":1})).is_err());
}

#[test]
fn all_of_members_share_one_object() {
    let s = tightened(json!({
        "type":"object",
        "properties":{"job":{"allOf":[{"$ref":"#/$defs/A"},{"properties":{"b":{"type":"integer"}}}]}},
        "$defs":{"A":{"type":"object","properties":{"a":{"type":"integer"}}}}
    }));
    check(&s, &json!({"job":{"a":1,"b":2}})).unwrap();
    assert!(check(&s, &json!({"job":{"a":1,"b":"x"}})).is_err());
}

#[test]
fn credentials_are_refused_wherever_they_appear() {
    for bad in [
        json!({"apiKey":{"type":"string"}}),
        json!({"auth":{"anyOf":[{"type":"object","properties":{"client_secret":{"type":"string"}}}]}}),
        json!({"pin":{"type":"string","format":"password"}}),
    ] {
        assert_eq!(strict(&mut object(bad)), Err("it takes a credential"));
    }
    // A flag named after a credential carries none.
    let s = tightened(object(
        json!({"byApiKey":{"type":"boolean"},"body":{"type":"object"}}),
    ));
    check(&s, &json!({"byApiKey":true})).unwrap();
    let err = check(&s, &json!({"body":{"list":[{"password":"hunter2"}]}})).unwrap_err();
    assert!(err.starts_with("arguments.body.list.password "), "{err}");
    assert!(!err.contains("hunter2"));
}

#[test]
fn unusable_roots_are_hidden_with_a_reason() {
    for (schema, why) in [
        (json!({"type":"string"}), "not an object"),
        (json!({"type":"object","anyOf":[{}]}), "union at the root"),
        (
            json!({"type":"object","required":["x"]}),
            "does not declare",
        ),
        (
            object(json!({"x":{"$ref":"https://example.com/s.json"}})),
            "external reference",
        ),
    ] {
        let mut schema = schema;
        assert!(strict(&mut schema).unwrap_err().contains(why));
    }
}
