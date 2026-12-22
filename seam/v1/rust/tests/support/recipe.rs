//! Fixtures for site recipes and the jar a recipe allows (SEAM C2). Every
//! site, name and value is synthetic.

use latch_seam::types::ErrorTag as E;
use latch_seam::validate::Target::{self, JarContents, SiteRecipe};
use serde_json::{Value, json};

use super::{Case, Input, MESSAGE_REFUSED};

/// The partitioned cookie's partition: under the site itself, set in a
/// frame with no cross-site ancestor.
fn partition() -> Value {
    json!({ "top_level_site": "https://example.com", "has_cross_site_ancestor": false })
}

fn with(mut v: Value, f: impl FnOnce(&mut Value)) -> Value {
    f(&mut v);
    v
}

/// A recipe naming one storage item of each kind: a host-only session
/// cookie, a domain cookie for the parent domain, a partitioned (CHIPS)
/// cookie, a localStorage key, an IndexedDB record and an OPFS file.
pub fn recipe() -> Value {
    json!({
        "type": "site_recipe",
        "site": "example.com",
        "version": 2,
        "origins": ["https://example.com", "https://app.example.com"],
        "cookies": [
            { "name": "sid", "domain": "app.example.com", "host_only": true, "path": "/" },
            { "name": "__Secure-auth", "domain": "example.com", "host_only": false, "path": "/" },
            { "name": "__Host-embed", "domain": "app.example.com", "host_only": true, "path": "/",
              "partition_key": partition() },
        ],
        "local_storage": [{ "origin": "https://app.example.com", "key": "auth.token" }],
        "indexed_db": [{ "origin": "https://app.example.com", "database": "session", "store": "keys",
            "key": "\"current\"" }],
        "opfs": [{ "origin": "https://app.example.com", "path": "/auth/state.bin" }],
        "logged_in": { "type": "fetch", "url": "https://app.example.com/api/me", "status": [200],
            "signed_out_path": "/login" },
    })
}

/// A jar holding every item the recipe names, with synthetic values.
fn jar() -> Value {
    json!({
        "type": "jar_contents",
        "site": "example.com",
        "recipe_version": 2,
        "cookies": [
            { "name": "sid", "domain": "app.example.com", "host_only": true, "path": "/",
              "value": "synthetic-session", "secure": true, "http_only": true, "same_site": "lax" },
            { "name": "__Secure-auth", "domain": "example.com", "host_only": false, "path": "/",
              "value": "synthetic-auth", "expires_at_ms": 1_800_086_400_000u64, "secure": true,
              "http_only": true, "same_site": "strict" },
            { "name": "__Host-embed", "domain": "app.example.com", "host_only": true, "path": "/",
              "partition_key": partition(), "value": "synthetic-embed", "secure": true,
              "http_only": false, "same_site": "none" },
        ],
        "local_storage": [{ "origin": "https://app.example.com", "key": "auth.token", "value": "synthetic-token" }],
        "indexed_db": [{ "origin": "https://app.example.com", "database": "session", "store": "keys",
            "key": "\"current\"", "value": "{\"kid\":\"synthetic\"}" }],
        "opfs": [{ "origin": "https://app.example.com", "path": "/auth/state.bin", "content": "c3ludGhldGlj" }],
    })
}

fn recipe_context() -> Value {
    json!({ "recipe_check": true })
}

fn jar_context() -> Value {
    json!({ "recipe": recipe() })
}

fn ok(
    name: &'static str,
    message: Target,
    description: &'static str,
    v: Value,
    context: Value,
) -> Case {
    Case {
        name,
        message,
        description,
        input: Input::json(&v),
        context: Some(context),
        reject: None,
    }
}

fn no(
    name: &'static str,
    message: Target,
    tag: E,
    description: &'static str,
    v: Value,
    context: Value,
) -> Case {
    Case {
        name,
        message,
        description,
        input: Input::json(&v),
        context: Some(context),
        reject: Some((tag, MESSAGE_REFUSED)),
    }
}

pub fn accept_cases() -> Vec<Case> {
    vec![
        ok(
            "recipe-full",
            SiteRecipe,
            "A recipe naming a host-only cookie, a parent-domain cookie, a partitioned cookie, a localStorage key, an IndexedDB record, an OPFS file and a logged-in check.",
            recipe(),
            recipe_context(),
        ),
        ok(
            "recipe-cookies-only",
            SiteRecipe,
            "A recipe whose login is one cookie, with no other storage and no signed-out path.",
            with(recipe(), |v| {
                v["origins"] = json!(["https://example.com"]);
                v["cookies"] = json!([{ "name": "sid", "domain": "example.com", "host_only": true, "path": "/" }]);
                v["local_storage"] = json!([]);
                v["indexed_db"] = json!([]);
                v["opfs"] = json!([]);
                v["logged_in"] =
                    json!({ "type": "fetch", "url": "https://example.com/", "status": [200, 204] });
            }),
            recipe_context(),
        ),
        ok(
            "jar-contents-full",
            JarContents,
            "A jar holding every item its recipe names.",
            jar(),
            jar_context(),
        ),
        ok(
            "jar-contents-subset",
            JarContents,
            "A jar may hold fewer items than its recipe names.",
            with(jar(), |v| {
                v["cookies"] = json!([v["cookies"][0].clone()]);
                v["indexed_db"] = json!([]);
                v["opfs"] = json!([]);
            }),
            jar_context(),
        ),
        ok(
            "jar-cookie-at-limit",
            JarContents,
            "A cookie whose name and value are exactly 4096 bytes, set without a SameSite attribute.",
            with(jar(), |v| {
                v["cookies"][0]["value"] = json!("x".repeat(4093));
                v["cookies"][0]["same_site"] = json!("unspecified");
            }),
            jar_context(),
        ),
    ]
}

pub fn reject_cases() -> Vec<Case> {
    let rc = recipe_context;
    let jc = jar_context;
    vec![
        no(
            "recipe-unknown-storage",
            SiteRecipe,
            E::SchemaInvalid,
            "Storage the schema does not know (sessionStorage) is refused.",
            with(recipe(), |v| {
                v["session_storage"] = json!([{ "origin": "https://app.example.com", "key": "t" }])
            }),
            rc(),
        ),
        no(
            "recipe-no-cookies",
            SiteRecipe,
            E::SchemaInvalid,
            "A recipe names at least one cookie.",
            with(recipe(), |v| v["cookies"] = json!([])),
            rc(),
        ),
        no(
            "recipe-cookie-leading-dot",
            SiteRecipe,
            E::SchemaInvalid,
            "A cookie domain is written without a leading dot.",
            with(recipe(), |v| {
                v["cookies"][1]["domain"] = json!(".example.com")
            }),
            rc(),
        ),
        no(
            "recipe-cookie-without-path",
            SiteRecipe,
            E::SchemaInvalid,
            "A cookie is named by name, domain and path.",
            with(recipe(), |v| {
                v["cookies"][0].as_object_mut().map(|o| o.remove("path"));
            }),
            rc(),
        ),
        no(
            "recipe-origin-not-canonical",
            SiteRecipe,
            E::SchemaInvalid,
            "An origin with its default port is not canonical.",
            with(recipe(), |v| {
                v["origins"][1] = json!("https://app.example.com:443")
            }),
            rc(),
        ),
        no(
            "recipe-partition-not-canonical",
            SiteRecipe,
            E::SchemaInvalid,
            "A partition's top-level site is a schemeful site, with no port.",
            with(recipe(), |v| {
                v["cookies"][2]["partition_key"]["top_level_site"] =
                    json!("https://example.com:443")
            }),
            rc(),
        ),
        no(
            "recipe-check-without-status",
            SiteRecipe,
            E::SchemaInvalid,
            "The logged-in check names at least one status.",
            with(recipe(), |v| v["logged_in"]["status"] = json!([])),
            rc(),
        ),
        no(
            "recipe-http-origin",
            SiteRecipe,
            E::MeaningNotInRecipe,
            "Every recipe origin is https.",
            with(recipe(), |v| v["origins"][0] = json!("http://example.com")),
            rc(),
        ),
        no(
            "recipe-cookie-other-domain",
            SiteRecipe,
            E::MeaningNotInRecipe,
            "A cookie for a domain none of the origins is under.",
            with(recipe(), |v| {
                v["cookies"][1]["domain"] = json!("tracker.test")
            }),
            rc(),
        ),
        no(
            "recipe-cookie-suffix-not-parent",
            SiteRecipe,
            E::MeaningNotInRecipe,
            "A domain that only ends with an origin's name is not its parent domain.",
            with(recipe(), |v| v["cookies"][1]["domain"] = json!("ample.com")),
            rc(),
        ),
        no(
            "recipe-host-only-parent",
            SiteRecipe,
            E::MeaningNotInRecipe,
            "A host-only cookie's domain is exactly an origin's host, not a parent domain of one.",
            with(recipe(), |v| {
                v["origins"] = json!(["https://app.example.com"]);
                v["cookies"] = json!([{ "name": "sid", "domain": "example.com", "host_only": true, "path": "/" }]);
            }),
            rc(),
        ),
        no(
            "recipe-partition-elsewhere",
            SiteRecipe,
            E::MeaningNotInRecipe,
            "A partitioned cookie is partitioned under the recipe's site, not elsewhere.",
            with(recipe(), |v| {
                v["cookies"][2]["partition_key"]["top_level_site"] = json!("https://other.test")
            }),
            rc(),
        ),
        no(
            "recipe-storage-other-origin",
            SiteRecipe,
            E::MeaningNotInRecipe,
            "localStorage at an origin the recipe does not list.",
            with(recipe(), |v| {
                v["local_storage"][0]["origin"] = json!("https://other.test")
            }),
            rc(),
        ),
        no(
            "recipe-indexeddb-other-origin",
            SiteRecipe,
            E::MeaningNotInRecipe,
            "An IndexedDB record at an origin the recipe does not list.",
            with(recipe(), |v| {
                v["indexed_db"][0]["origin"] = json!("https://other.test")
            }),
            rc(),
        ),
        no(
            "recipe-opfs-other-origin",
            SiteRecipe,
            E::MeaningNotInRecipe,
            "An OPFS file at an origin the recipe does not list.",
            with(recipe(), |v| {
                v["opfs"][0]["origin"] = json!("https://other.test")
            }),
            rc(),
        ),
        no(
            "recipe-check-elsewhere",
            SiteRecipe,
            E::MeaningNotInRecipe,
            "The logged-in check fetches a URL at an origin the recipe does not list.",
            with(recipe(), |v| {
                v["logged_in"]["url"] = json!("https://app.example.com.other.test/api/me")
            }),
            rc(),
        ),
        no(
            "recipe-partition-subdomain",
            SiteRecipe,
            E::MeaningNotInRecipe,
            "A partition's top-level site is the registrable site, never a host below it.",
            with(recipe(), |v| {
                v["cookies"][2]["partition_key"]["top_level_site"] =
                    json!("https://app.example.com")
            }),
            rc(),
        ),
        no(
            "recipe-partition-origin-string",
            SiteRecipe,
            E::SchemaInvalid,
            "A partition names its top-level site and cross-site ancestry, not just an origin.",
            with(recipe(), |v| {
                v["cookies"][2]["partition_key"] = json!("https://example.com")
            }),
            rc(),
        ),
        no(
            "recipe-origin-outside-site",
            SiteRecipe,
            E::MeaningNotInRecipe,
            "Every origin is at or below the recipe's site.",
            with(recipe(), |v| {
                v["origins"][1] = json!("https://app.example.net")
            }),
            rc(),
        ),
        no(
            "recipe-cookie-public-suffix",
            SiteRecipe,
            E::MeaningNotInRecipe,
            "A domain cookie above the recipe's site (a public suffix) is refused.",
            with(recipe(), |v| v["cookies"][1]["domain"] = json!("com")),
            rc(),
        ),
        no(
            "recipe-cookie-ip-parent",
            SiteRecipe,
            E::MeaningNotInRecipe,
            "A domain cookie under an IP address does not exist.",
            with(recipe(), |v| {
                v["site"] = json!("192.0.2.1");
                v["origins"] = json!(["https://192.0.2.1"]);
                v["cookies"] =
                    json!([{ "name": "sid", "domain": "2.1", "host_only": false, "path": "/" }]);
                v["local_storage"] = json!([]);
                v["indexed_db"] = json!([]);
                v["opfs"] = json!([]);
                v["logged_in"]["url"] = json!("https://192.0.2.1/api/me");
            }),
            rc(),
        ),
        no(
            "recipe-cookie-host-mismatch",
            SiteRecipe,
            E::MeaningNotInRecipe,
            "A host-only cookie for a host below the site that is not an origin's host.",
            with(recipe(), |v| {
                v["cookies"][0]["domain"] = json!("admin.example.com")
            }),
            rc(),
        ),
        no(
            "recipe-host-prefix-path",
            SiteRecipe,
            E::SchemaInvalid,
            "A __Host- cookie is at path /.",
            with(recipe(), |v| v["cookies"][2]["path"] = json!("/about")),
            rc(),
        ),
        no(
            "recipe-host-prefix-domain",
            SiteRecipe,
            E::SchemaInvalid,
            "A __Host- cookie (prefix in any case) is host-only.",
            with(recipe(), |v| {
                v["cookies"][1]["name"] = json!("__HOST-auth");
            }),
            rc(),
        ),
        no(
            "recipe-duplicate-cookie",
            SiteRecipe,
            E::SchemaInvalid,
            "A recipe names each cookie once.",
            with(recipe(), |v| {
                let c = v["cookies"][0].clone();
                if let Some(a) = v["cookies"].as_array_mut() {
                    a.push(c);
                }
            }),
            rc(),
        ),
        no(
            "recipe-duplicate-local-storage",
            SiteRecipe,
            E::SchemaInvalid,
            "A recipe names each localStorage key once.",
            with(recipe(), |v| {
                let k = v["local_storage"][0].clone();
                if let Some(a) = v["local_storage"].as_array_mut() {
                    a.push(k);
                }
            }),
            rc(),
        ),
        no(
            "recipe-indexeddb-key-not-json",
            SiteRecipe,
            E::SchemaInvalid,
            "An IndexedDB key is canonical JSON of a string, integer or array.",
            with(recipe(), |v| v["indexed_db"][0]["key"] = json!("current")),
            rc(),
        ),
        no(
            "recipe-indexeddb-key-object",
            SiteRecipe,
            E::SchemaInvalid,
            "An object is not an IndexedDB key.",
            with(recipe(), |v| v["indexed_db"][0]["key"] = json!("{}")),
            rc(),
        ),
        no(
            "recipe-indexeddb-key-spaced",
            SiteRecipe,
            E::SchemaInvalid,
            "An IndexedDB key is written without whitespace, so it has one spelling.",
            with(recipe(), |v| {
                v["indexed_db"][0]["key"] = json!("[\"a\", 1]")
            }),
            rc(),
        ),
        no(
            "recipe-opfs-dot-dot",
            SiteRecipe,
            E::SchemaInvalid,
            "An OPFS path has no .. segment.",
            with(recipe(), |v| {
                v["opfs"][0]["path"] = json!("/auth/../state.bin")
            }),
            rc(),
        ),
        no(
            "recipe-opfs-backslash",
            SiteRecipe,
            E::SchemaInvalid,
            "An OPFS file name holds no backslash.",
            with(recipe(), |v| {
                v["opfs"][0]["path"] = json!("/auth\\state.bin")
            }),
            rc(),
        ),
        no(
            "recipe-signed-out-query",
            SiteRecipe,
            E::SchemaInvalid,
            "The signed-out path is a path: no query or fragment.",
            with(recipe(), |v| {
                v["logged_in"]["signed_out_path"] = json!("/login?next=1")
            }),
            rc(),
        ),
        no(
            "recipe-signed-out-dot",
            SiteRecipe,
            E::SchemaInvalid,
            "The signed-out path has no . segment.",
            with(recipe(), |v| {
                v["logged_in"]["signed_out_path"] = json!("/./login")
            }),
            rc(),
        ),
        no(
            "jar-cookie-domain-differs",
            JarContents,
            E::MeaningNotInRecipe,
            "A named cookie for another domain is another cookie.",
            with(jar(), |v| {
                v["cookies"][1]["domain"] = json!("app.example.com")
            }),
            jc(),
        ),
        no(
            "jar-cookie-host-only-differs",
            JarContents,
            E::MeaningNotInRecipe,
            "A named cookie with another host-only flag is another cookie.",
            with(jar(), |v| v["cookies"][0]["host_only"] = json!(false)),
            jc(),
        ),
        no(
            "jar-cookie-cross-site-ancestor",
            JarContents,
            E::MeaningNotInRecipe,
            "The recipe's partitioned cookie set under a cross-site ancestor is another cookie.",
            with(jar(), |v| {
                v["cookies"][2]["partition_key"]["has_cross_site_ancestor"] = json!(true)
            }),
            jc(),
        ),
        no(
            "jar-local-storage-other-origin",
            JarContents,
            E::MeaningNotInRecipe,
            "A named localStorage key at another origin.",
            with(jar(), |v| {
                v["local_storage"][0]["origin"] = json!("https://example.com")
            }),
            jc(),
        ),
        no(
            "jar-indexeddb-other-database",
            JarContents,
            E::MeaningNotInRecipe,
            "A named IndexedDB record in another database.",
            with(jar(), |v| v["indexed_db"][0]["database"] = json!("cache")),
            jc(),
        ),
        no(
            "jar-indexeddb-other-key",
            JarContents,
            E::MeaningNotInRecipe,
            "Another record in the named store.",
            with(jar(), |v| v["indexed_db"][0]["key"] = json!("\"previous\"")),
            jc(),
        ),
        no(
            "jar-indexeddb-other-origin",
            JarContents,
            E::MeaningNotInRecipe,
            "A named IndexedDB record at another origin.",
            with(jar(), |v| {
                v["indexed_db"][0]["origin"] = json!("https://example.com")
            }),
            jc(),
        ),
        no(
            "jar-opfs-other-origin",
            JarContents,
            E::MeaningNotInRecipe,
            "A named OPFS file at another origin.",
            with(jar(), |v| {
                v["opfs"][0]["origin"] = json!("https://example.com")
            }),
            jc(),
        ),
        no(
            "jar-indexeddb-value-not-json",
            JarContents,
            E::SchemaInvalid,
            "An IndexedDB value is JSON text.",
            with(jar(), |v| v["indexed_db"][0]["value"] = json!("not JSON")),
            jc(),
        ),
        no(
            "jar-duplicate-cookie",
            JarContents,
            E::SchemaInvalid,
            "A jar holds each cookie once, so two values for one cookie never both arrive.",
            with(jar(), |v| {
                let mut c = v["cookies"][0].clone();
                c["value"] = json!("synthetic-other");
                if let Some(a) = v["cookies"].as_array_mut() {
                    a.push(c);
                }
            }),
            jc(),
        ),
        no(
            "jar-duplicate-local-storage",
            JarContents,
            E::SchemaInvalid,
            "A jar holds each localStorage key once.",
            with(jar(), |v| {
                let mut i = v["local_storage"][0].clone();
                i["value"] = json!("synthetic-other");
                if let Some(a) = v["local_storage"].as_array_mut() {
                    a.push(i);
                }
            }),
            jc(),
        ),
        no(
            "jar-duplicate-indexeddb",
            JarContents,
            E::SchemaInvalid,
            "A jar holds each IndexedDB record once.",
            with(jar(), |v| {
                let mut i = v["indexed_db"][0].clone();
                i["value"] = json!("{\"kid\":\"other\"}");
                if let Some(a) = v["indexed_db"].as_array_mut() {
                    a.push(i);
                }
            }),
            jc(),
        ),
        no(
            "jar-duplicate-opfs",
            JarContents,
            E::SchemaInvalid,
            "A jar holds each OPFS file once.",
            with(jar(), |v| {
                let mut f = v["opfs"][0].clone();
                f["content"] = json!("b3RoZXI");
                if let Some(a) = v["opfs"].as_array_mut() {
                    a.push(f);
                }
            }),
            jc(),
        ),
        no(
            "jar-partitioned-not-secure",
            JarContents,
            E::SchemaInvalid,
            "A partitioned cookie is secure.",
            with(jar(), |v| {
                v["cookies"][2]["secure"] = json!(false);
                v["cookies"][2]["name"] = json!("embed");
            }),
            jc(),
        ),
        no(
            "jar-samesite-none-not-secure",
            JarContents,
            E::SchemaInvalid,
            "A SameSite=None cookie is secure.",
            with(jar(), |v| {
                v["cookies"][0]["same_site"] = json!("none");
                v["cookies"][0]["secure"] = json!(false);
            }),
            jc(),
        ),
        no(
            "jar-secure-prefix-not-secure",
            JarContents,
            E::SchemaInvalid,
            "A __Secure- cookie is secure.",
            with(jar(), |v| v["cookies"][1]["secure"] = json!(false)),
            jc(),
        ),
        no(
            "jar-cookie-too-large",
            JarContents,
            E::SchemaInvalid,
            "A cookie's name and value together fit in 4096 bytes.",
            with(jar(), |v| {
                v["cookies"][0]["value"] = json!("x".repeat(4094))
            }),
            jc(),
        ),
        no(
            "jar-contents-empty",
            JarContents,
            E::SchemaInvalid,
            "A jar holds at least one item: signing out is a logout frame, never an empty jar.",
            with(jar(), |v| {
                v["cookies"] = json!([]);
                v["local_storage"] = json!([]);
                v["indexed_db"] = json!([]);
                v["opfs"] = json!([]);
            }),
            jc(),
        ),
        no(
            "jar-unknown-storage",
            JarContents,
            E::SchemaInvalid,
            "A jar holding storage the schema does not know.",
            with(jar(), |v| v["session_storage"] = json!([])),
            jc(),
        ),
        no(
            "jar-cookie-not-in-recipe",
            JarContents,
            E::MeaningNotInRecipe,
            "A cookie the recipe does not name.",
            with(jar(), |v| v["cookies"][0]["name"] = json!("tracking")),
            jc(),
        ),
        no(
            "jar-cookie-other-path",
            JarContents,
            E::MeaningNotInRecipe,
            "A named cookie at another path is another cookie.",
            with(jar(), |v| v["cookies"][0]["path"] = json!("/admin")),
            jc(),
        ),
        no(
            "jar-cookie-unpartitioned",
            JarContents,
            E::MeaningNotInRecipe,
            "The recipe's partitioned cookie without its partition key is another cookie.",
            with(jar(), |v| {
                v["cookies"][2]
                    .as_object_mut()
                    .map(|o| o.remove("partition_key"));
            }),
            jc(),
        ),
        no(
            "jar-local-storage-not-in-recipe",
            JarContents,
            E::MeaningNotInRecipe,
            "A localStorage key the recipe does not name.",
            with(jar(), |v| {
                v["local_storage"][0]["key"] = json!("refresh.token")
            }),
            jc(),
        ),
        no(
            "jar-indexeddb-not-in-recipe",
            JarContents,
            E::MeaningNotInRecipe,
            "An IndexedDB record in a store the recipe does not name.",
            with(jar(), |v| v["indexed_db"][0]["store"] = json!("refresh")),
            jc(),
        ),
        no(
            "jar-opfs-not-in-recipe",
            JarContents,
            E::MeaningNotInRecipe,
            "An OPFS file the recipe does not name.",
            with(jar(), |v| v["opfs"][0]["path"] = json!("/other.bin")),
            jc(),
        ),
        no(
            "jar-other-version",
            JarContents,
            E::MeaningNotInRecipe,
            "A jar exported under another recipe version.",
            with(jar(), |v| v["recipe_version"] = json!(1)),
            jc(),
        ),
        no(
            "jar-other-site",
            JarContents,
            E::MeaningNotInRecipe,
            "A jar for another site.",
            with(jar(), |v| v["site"] = json!("example.org")),
            jc(),
        ),
    ]
}
