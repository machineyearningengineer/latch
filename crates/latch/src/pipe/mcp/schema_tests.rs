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
        assert!(err.starts_with("arguments.sources[0]"), "{err}");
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

#[test]
fn a_hostile_schema_cannot_run_away() {
    let mut chain = json!({"End":{"type":"integer"}});
    for i in 0..30 {
        let next = if i == 29 {
            "End".into()
        } else {
            format!("N{}", i + 1)
        };
        let next = json!({"$ref":format!("#/$defs/{next}")});
        chain[format!("N{i}")] = json!({"allOf":[next, next]});
    }
    chain["Loop"] = json!({"anyOf":[{"$ref":"#/$defs/Loop"},{"$ref":"#/$defs/Loop"}]});
    let words: Vec<_> = (0..1200).map(|i| format!("w{i}")).collect();
    chain["Wide"] =
        json!({"anyOf":[{"$ref":"#/$defs/Wide"},{"$ref":"#/$defs/Wide"},{"enum":words}]});
    let s = tightened(json!({"type":"object","$defs":chain,"properties":{
        "loop":{"$ref":"#/$defs/Loop"},"chain":{"$ref":"#/$defs/N0"},"wide":{"$ref":"#/$defs/Wide"}}}));
    let started = std::time::Instant::now();
    for args in [json!({"loop":"s"}), json!({"chain":1}), json!({"wide":"z"})] {
        assert!(check(&s, &args).is_err());
    }
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
}

#[test]
fn definitions_that_share_an_object_stay_open() {
    let defs = json!({"A":{"type":"object","properties":{"a":{"type":"integer"}}},
                      "B":{"type":"object","properties":{"b":{"type":"integer"}}}});
    for item in [
        json!({"$ref":"#/$defs/A","properties":{"kind":{"type":"string"}}}),
        json!({"properties":{"kind":{"type":"string"}},"anyOf":[{"$ref":"#/$defs/A"},{"$ref":"#/$defs/B"}]}),
    ] {
        let s = tightened(json!({"type":"object","properties":{"item":item},"$defs":defs}));
        check(&s, &json!({"item":{"a":1,"kind":"x"}})).unwrap();
        assert!(check(&s, &json!({"item":{"a":"x","b":"x"}})).is_err());
    }
    let s = tightened(object(json!({
        "a":{"type":"object","properties":{"x":{"type":"integer"}}},
        "b":{"allOf":[{"$ref":"#/properties/a"},{"properties":{"q":{"type":"integer"}}}]}
    })));
    check(&s, &json!({"b":{"x":1,"q":2}})).unwrap();
    // Used on their own, the same definitions reject a typo.
    let s = tightened(json!({"type":"object","$defs":defs,"properties":{"item":
        {"oneOf":[{"$ref":"#/$defs/A"},{"$ref":"#/$defs/B"}]}}}));
    check(&s, &json!({"item":{"b":1}})).unwrap();
    assert!(check(&s, &json!({"item":{"c":1}})).is_err());
}

#[test]
fn numbers_and_tuples_follow_json_schema() {
    let s = tightened(object(json!({
        "size":{"enum":[1,2]},
        "pair":{"type":"array","prefixItems":[{"type":"string"},{"type":"object","properties":{"x":{"type":"integer"}}}]}
    })));
    check(&s, &json!({"size":1.0,"pair":["a",{"x":1},"more"]})).unwrap();
    assert!(check(&s, &json!({"pair":["a",{"y":1}]})).is_err());
    assert_eq!(
        check(&s, &json!({"size":3})).unwrap_err(),
        "arguments.size must be one of [1,2]"
    );
}

#[test]
fn a_union_error_names_the_shape_the_caller_meant() {
    let s = tightened(object(json!({"source":{"anyOf":[
        {"type":"string"},{"type":"object","properties":{"type":{"type":"string"}}}
    ]}})));
    assert_eq!(
        check(&s, &json!({"source":{"typ":"web"}})).unwrap_err(),
        "arguments.source.typ is not a declared field"
    );
}

#[test]
fn numbers_compare_by_value_at_any_depth_and_size() {
    let s = tightened(object(json!({
        "same":{"const":{"a":[1,{"b":2}]}},
        "pick":{"enum":[[1],"x"]},
        "big":{"type":"integer","exclusiveMinimum":9_007_199_254_740_992_u64}
    })));
    for good in [
        json!({"same":{"a":[1.0,{"b":2.0}]}}),
        json!({"pick":[1.0]}),
        json!({"big":9_007_199_254_740_993_u64}),
    ] {
        check(&s, &good).unwrap();
    }
    for bad in [
        json!({"same":{"a":[1.0,{"b":2.5}]}}),
        json!({"same":{"a":[1,{"b":2,"c":3}]}}),
        json!({"pick":[1,1]}),
        json!({"big":9_007_199_254_740_992_u64}),
    ] {
        assert!(check(&s, &bad).is_err(), "{bad}");
    }
}

#[test]
fn a_root_reference_is_inlined_and_an_empty_root_stays_free() {
    let s = tightened(json!({"$ref":"#/definitions/Args","definitions":{
        "Args":{"type":"object","properties":{"n":{"$ref":"#/definitions/N"}},"required":["n"]},
        "N":{"type":"integer"}
    }}));
    check(&s, &json!({"n":1})).unwrap();
    for bad in [json!({}), json!({"n":"1"}), json!({"n":1,"m":1})] {
        assert!(check(&s, &bad).is_err());
    }
    // A chain is followed, and what it leaves unused no longer counts towards the size.
    let many: serde_json::Map<_, _> = (0..300)
        .map(|i| (format!("field_{i}"), json!({"type":"string"})))
        .collect();
    let s = tightened(json!({"$ref":"#/$defs/A","$defs":{
        "A":{"$ref":"#/$defs/B"},
        "B":{"type":"object","properties":{"kid":{"$ref":"#/$defs/Kept"},"n":{"$ref":"#/$defs/Kept/properties/n"}}},
        "Kept":{"type":"object","properties":{"n":{"type":"integer"}}}
    }}));
    assert_eq!(s["$defs"].as_object().unwrap().len(), 1);
    check(&s, &json!({"kid":{"n":1},"n":2})).unwrap();
    assert!(check(&s, &json!({"n":"2"})).is_err());
    tightened(json!({"$ref":"#/$defs/Big","$defs":{"Big":{"type":"object","properties":many}}}));
    for looped in [
        json!({"$ref":"#"}),
        json!({"type":"object","$ref":"#/$defs/A","$defs":{"A":{"$ref":"#/$defs/A"}}}),
    ] {
        assert!(strict(&mut looped.clone()).is_err());
    }
    check(&tightened(json!({"type":"object"})), &json!({"any":1})).unwrap();
    assert!(check(&tightened(object(json!({}))), &json!({"any":1})).is_err());
    let err = check(
        &tightened(json!({"type":"object"})),
        &json!({"password":"x"}),
    )
    .unwrap_err();
    assert!(err.contains("credential"));
}
