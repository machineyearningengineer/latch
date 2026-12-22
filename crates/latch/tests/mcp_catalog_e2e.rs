//! Exercise the advertised surface over real stdio and count upstream requests.
#![allow(clippy::unwrap_used)]
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Lines, Read, Write},
    path::Path,
    process::{Child, ChildStdout, Command, Stdio},
};

#[test]
fn every_listed_tool_is_callable_and_strict() {
    for (flags, expected) in [
        (
            vec!["--servers", "alpha"],
            vec!["get_item_alpha", "add_item_alpha", "delete_item_alpha"],
        ),
        (
            vec!["--compact", "?toolsets=alpha"],
            vec![
                "search_tools",
                "read_tool",
                "write_tool",
                "run_destructive_tool",
            ],
        ),
        (
            vec!["--compact", "?read_only=true&toolsets=alpha"],
            vec!["search_tools", "read_tool"],
        ),
        (
            vec!["--read-only", "--toolsets", "alpha"],
            vec!["get_item_alpha"],
        ),
        (vec!["--servers", "beta", "?toolsets=alpha"], vec![]),
        (
            vec!["--servers", "dense"],
            vec!["search_tools", "read_tool"],
        ),
        (
            vec!["--compact", "--toolsets", "large", "?read_only=false"],
            vec!["search_tools", "read_tool"],
        ),
        (
            vec!["--servers", "large"],
            vec!["search_tools", "read_tool"],
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let trace = dir.join("calls");
        let script = dir.join("mock.py");
        fs::write(&script,r#"import sys,json
route,trace=sys.argv[1:]
def tool(name,read=False,delete=False):
    return dict(name=name,description='a'*300,inputSchema=dict(type='object',properties=dict(id=dict(type='integer',minimum=1),optional=dict(type=["integer","null"]),payload={},items=dict(type="array",items={})),required=['id']),annotations=dict(readOnlyHint=read,destructiveHint=delete,openWorldHint=False))
for line in sys.stdin:
    m=json.loads(line)
    if 'id' not in m: continue
    with open(trace,'a') as f: print(route,m['method'],file=f)
    if m['method']=='initialize':
        r=dict(protocolVersion='2025-11-25',capabilities=dict(tools={}),serverInfo=dict(name='mock',version='1'))
    elif m['method']=='tools/list':
        bad=tool('login',True)
        bad['inputSchema']['properties']['apiKey']={'type':'string'}
        union=tool('union',True)
        union['inputSchema']['anyOf']=[{}]
        tools=[tool('get_item',True),tool('add_item'),tool('delete_item',False,True),bad,union]
        if route=='large': tools=[tool('get_'+str(i),True) for i in range(60)]
        if route=='dense':
            tools=[tool('get_item',True)]
            tools[0]['inputSchema']['properties']['id']['description']='12a'*3000
        r=dict(tools=tools)
    else:
        assert m['params']['arguments']['id'] in (1,2)
        r=dict(content=[dict(type='text',text='ok' if m['params']['arguments']['id']==1 else 'z'*40000,_meta={'internal':1},extra=None)])
    print(json.dumps(dict(jsonrpc='2.0',id=m['id'],result=r)),flush=True)
"#).unwrap();
        fs::write(
            dir.join("config.toml"),
            ["alpha", "beta", "large", "dense"]
                .map(|r| {
                    format!(
                        r#"
[routes.{r}]
kind="stdio"
command="python3"
args=["{}","{r}","{}"]
allow_destructive=true
lifecycle="keep-alive"
"#,
                        script.display(),
                        trace.display()
                    )
                })
                .join(""),
        )
        .unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_latch"))
            .args(["mcp", "serve"])
            .args(&flags)
            .current_dir(dir)
            .env("LATCH_HOME", dir)
            .env("LATCH_MASTER_KEY_FILE", dir.join("key"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut out = BufReader::new(child.stdout.take().unwrap()).lines();
        let mut rpc = |method: &str, params: Value| -> Value {
            writeln!(
                child.stdin.as_mut().unwrap(),
                "{}",
                json!({"jsonrpc":"2.0","id":1,"method":method,"params":params})
            )
            .unwrap();
            serde_json::from_str(&out.next().unwrap().unwrap()).unwrap()
        };
        if flags.contains(&"--compact") {
            let bad = rpc(
                "tools/call",
                json!({"name":"search_tools","arguments":{"unknown":1}}),
            );
            assert_eq!(bad["error"]["code"], -32602);
            assert!(!trace.exists());
        }
        let init = rpc("initialize", json!({}));
        let list = rpc("tools/list", json!({}));
        assert!(list.to_string().len() < 6000);
        let tools = list["result"]["tools"].as_array().unwrap();
        assert_eq!(
            tools
                .iter()
                .map(|t| t["name"].as_str().unwrap())
                .collect::<Vec<_>>(),
            expected,
            "{flags:?}"
        );
        assert_eq!(
            init["result"]["instructions"]
                .as_str()
                .unwrap()
                .contains("search_tools"),
            expected.contains(&"search_tools")
        );
        let mut call = |name: &str, arguments: Value| {
            rpc("tools/call", json!({"name":name,"arguments":arguments}))
        };
        let log = || fs::read_to_string(&trace).unwrap_or_default();
        assert!(!log().contains("beta"));
        for t in tools {
            let name = t["name"].as_str().unwrap();
            assert_eq!(t["inputSchema"]["additionalProperties"], false);
            assert_eq!(t["inputSchema"]["type"], "object");
            for union in ["oneOf", "anyOf"] {
                assert!(t["inputSchema"].get(union).is_none());
            }
            assert_eq!(
                t["annotations"]["readOnlyHint"],
                matches!(name, "search_tools" | "read_tool" | "get_item_alpha")
            );
            assert_eq!(
                t["annotations"]["destructiveHint"],
                matches!(name, "run_destructive_tool" | "delete_item_alpha")
            );
            assert_eq!(t["annotations"]["openWorldHint"], false);
            for k in ["readOnlyHint", "destructiveHint", "openWorldHint"] {
                assert!(t["annotations"][k].is_boolean());
            }
            assert!(t["description"].as_str().unwrap().chars().count() < 250);
            let id = json!({"id":1});
            let mut args = match name {
                "get_item_alpha" | "add_item_alpha" | "delete_item_alpha" => id,
                "search_tools" => json!({}),
                "read_tool" => {
                    json!({"tool":if flags.contains(&"large"){"large__get_0"}else if flags.contains(&"dense"){"dense__get_item"}else{"alpha__get_item"},"arguments":id})
                }
                "write_tool" => json!({"tool":"alpha__add_item","arguments":id}),
                "run_destructive_tool" => json!({"tool":"alpha__delete_item","arguments":id}),
                _ => panic!("missing coverage for {name}"),
            };
            let result = call(name, args.clone());
            assert!(result["result"].is_object(), "{result}");
            if name == "search_tools" {
                assert!(!result.to_string().contains("login"));
                assert!(!result.to_string().contains("union"));
                if flags.contains(&"large") {
                    if flags.contains(&"--compact") {
                        let legacy = call("search", json!({}));
                        let rows: Vec<latch::pipe::mcp::NamespacedTool> = serde_json::from_str(
                            legacy["result"]["content"][0]["text"].as_str().unwrap(),
                        )
                        .unwrap();
                        assert!(!rows.is_empty());
                        assert_eq!(legacy["result"]["nextOffset"], rows.len());
                    }
                    let rows: Vec<Value> = serde_json::from_str(
                        result["result"]["content"][0]["text"].as_str().unwrap(),
                    )
                    .unwrap();
                    let next = rows.last().unwrap()["nextOffset"].as_u64().unwrap();
                    assert!(next > 0);
                    let page = call(name, json!({"offset":next}));
                    let more: Vec<Value> = serde_json::from_str(
                        page["result"]["content"][0]["text"].as_str().unwrap(),
                    )
                    .unwrap();
                    let row = &more[0];
                    assert_ne!(row["name"], rows[0]["name"]);
                    assert!(
                        call(
                            row["caller"].as_str().unwrap(),
                            json!({"tool":row["name"],"arguments":{"id":1}})
                        )["result"]
                            .is_object()
                    );
                }
            } else {
                assert_eq!(
                    result["result"]["content"],
                    json!([{"type":"text","text":"ok"}])
                );
            }
            let before = log();
            if args.get("arguments").is_some() {
                let mut bad = args.clone();
                bad["arguments"]["unknown"] = json!(1);
                assert_eq!(call(name, bad)["error"]["code"], -32602);
            }
            args["unknown"] = json!(1);
            assert_eq!(call(name, args)["error"]["code"], -32602);
            assert_eq!(before, log());
        }
        let before = log();
        assert_eq!(
            call(
                "read_tool",
                json!({"tool":"alpha__delete_item","arguments":{"id":1}})
            )["error"]["code"],
            -32602
        );
        if !expected.contains(&"write_tool") {
            assert_eq!(
                call(
                    "call",
                    json!({"tool":"alpha__add_item","arguments":{"id":1}})
                )["error"]["code"],
                -32602
            );
        }
        assert_eq!(before, log());
        if expected.contains(&"get_item_alpha") {
            for nested in [
                json!({"id":0}),
                json!({"id":1,"optional":"bad"}),
                json!({"id":1,"payload":{"apiKey":"dummy"}}),
                json!({"id":1,"items":[{"apiKey":"dummy"}]}),
            ] {
                assert_eq!(call("get_item_alpha", nested)["error"]["code"], -32602);
            }
            assert_eq!(before, log());
            // The call already ran, so the caller keeps what fits and learns it was cut.
            let cut = call("get_item_alpha", json!({"id":2}));
            assert!(cut.to_string().len() <= 32768);
            let blocks = cut["result"]["content"].as_array().unwrap();
            assert!(blocks[0]["text"].as_str().unwrap().len() > 30000);
            assert!(
                blocks[1]["text"]
                    .as_str()
                    .unwrap()
                    .contains("The call finished")
            );
        }
        drop(child.stdin.take());
        let mut notes = String::new();
        child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut notes)
            .unwrap();
        assert!(child.wait().unwrap().success());
        if flags.contains(&"alpha") && !flags.contains(&"--read-only") {
            assert!(notes.contains("alpha__login is hidden: it takes a credential"));
            assert!(notes.contains("alpha__union is hidden: its input has a union at the root"));
        }
    }
}

/// Shapes taken from servers in daily use. Each was hidden or closed to `{}` before.
#[test]
fn common_upstream_schemas_stay_usable() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let tools = json!([
        {"name":"web_search","description":"Search the web.","inputSchema":{"type":"object","properties":{
            "query":{"type":"string"},
            "sources":{"type":"array","items":{"anyOf":[{"type":"string"},{"type":"object","properties":{"type":{"type":"string"}}}]}}},
            "required":["query"]}},
        {"name":"create_monitor","description":format!("Create a monitor. {} Mentions webhooks last.", "detail ".repeat(60)),
            "inputSchema":{"type":"object","properties":{"body":{"type":"object"}}}},
        {"name":"save_page","inputSchema":{"type":"object","properties":{"page":{"$ref":"#/$defs/Page"}},
            "$defs":{"Page":{"type":"object","properties":{"title":{"type":"string"}}}}}}
    ]);
    let mut serve = Serve::start(dir, &tools, "keep-alive");
    let trace = dir.join("calls");
    assert_eq!(serve.search("").len(), 3);
    assert_eq!(
        serve.search("search the web")[0]["name"],
        "real__web_search"
    );
    assert!(serve.search("search the web")[0]["inputSchema"].is_object());
    assert_eq!(serve.search("zebra")[0]["routes"], json!(["real"]));
    assert_eq!(serve.search("webhooks")[0]["name"], "real__create_monitor");
    let short = serve.search("page monitor")[0]["description"].to_string();
    assert!(short.ends_with("detail…\""), "{short}");
    let full = serve.search("real__create_monitor");
    assert_eq!(full.len(), 1);
    assert!(
        full[0]["description"]
            .as_str()
            .unwrap()
            .contains("webhooks last")
    );

    let good = [
        (
            "real__web_search",
            json!({"query":"a","sources":["web",{"type":"news"}]}),
        ),
        (
            "real__create_monitor",
            json!({"body":{"any":{"depth":[1]}}}),
        ),
        ("real__save_page", json!({"page":{"title":"t"}})),
    ];
    for (tool, arguments) in &good {
        let done = serve.call("write_tool", json!({"tool":tool,"arguments":arguments}));
        let echoed: Value =
            serde_json::from_str(done["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(echoed, *arguments);
    }
    for (tool, arguments, field) in [
        (
            "real__web_search",
            json!({"query":"a","sources":[{"typ":"news"}]}),
            "sources[0]",
        ),
        ("real__web_search", json!({"sources":[]}), "needs query"),
        (
            "real__create_monitor",
            json!({"body":{"headers":{"Authorization":"x"}}}),
            "credential",
        ),
        (
            "real__save_page",
            json!({"page":{"titel":"t"}}),
            "arguments.page.titel",
        ),
    ] {
        let refused = serve.call("write_tool", json!({"tool":tool,"arguments":arguments}));
        assert_eq!(refused["error"]["code"], -32602);
        let why = refused["error"]["message"].as_str().unwrap();
        assert!(why.contains(field), "{why}");
    }
    let misplaced = serve.call("write_tool", json!({"tool":"real__web_search","query":"a"}));
    assert!(misplaced.to_string().contains("inside"), "{misplaced}");
    let direct = serve.call("real__web_search", json!({"query":"a"}));
    assert!(
        direct.to_string().contains("through write_tool"),
        "{direct}"
    );
    // Scripts get the same checks.
    let script =
        |args: &str| json!({"script":format!("return latch.call('real__web_search', {args})")});
    let refused = serve.call("eval", script("{query='a', extra=1}"));
    assert!(refused.to_string().contains("arguments.extra"), "{refused}");
    let calls = || fs::read_to_string(&trace).unwrap().lines().count();
    assert_eq!(calls(), good.len());
    assert!(serve.call("eval", script("{query='a'}"))["result"].is_object());
    assert_eq!(calls(), good.len() + 1);
    serve.stop();
}

/// A model cannot ask for `tools/list`, so searching again has to be enough.
#[test]
fn searching_again_recovers_from_a_changed_tool() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let tool = |field: &str| json!([{"name":"get_page","inputSchema":{"type":"object","properties":{field:{"type":"string"}}}}]);
    let mut serve = Serve::start(dir, &tool("id"), "on-demand");
    assert!(serve.search("page")[0]["inputSchema"]["properties"]["id"].is_object());
    let old = json!({"tool":"real__get_page","arguments":{"id":"1"}});
    let new = json!({"tool":"real__get_page","arguments":{"url":"1"}});
    assert!(serve.call("write_tool", old.clone())["result"].is_object());

    fs::write(dir.join("tools.json"), tool("url").to_string()).unwrap();
    forget_listings(dir);
    let refused = serve.call("write_tool", old.clone());
    assert!(
        refused.to_string().contains("Search for its exact name"),
        "{refused}"
    );
    assert!(serve.search("page")[0]["inputSchema"]["properties"]["url"].is_object());
    assert_eq!(serve.call("write_tool", old)["error"]["code"], -32602);
    assert!(serve.call("write_tool", new)["result"].is_object());
    assert_eq!(
        fs::read_to_string(dir.join("calls"))
            .unwrap()
            .lines()
            .count(),
        2
    );
    serve.stop();
}

/// What counts is the definition the client received, not the last one Latch fetched.
#[test]
fn a_change_the_client_never_received_stops_calls_and_scripts() {
    let tool = |fields: Value| json!([{"name":"get_page","inputSchema":{"type":"object","properties":fields}}]);
    let text = json!({"type":"string"});
    std::thread::scope(|scope| {
        for (daemon, compact) in [(false, true), (false, false), (true, true), (true, false)] {
            let (tool, text) = (&tool, &text);
            scope.spawn(move || {
                // A short path, for the daemon's socket.
                let tmp = tempfile::Builder::new().tempdir_in("/tmp").unwrap();
                let dir = tmp.path();
                Serve::configure(dir, &tool(json!({"id":text})), "on-demand");
                if daemon {
                    assert!(Serve::latch(dir, &["up"]).output().unwrap().status.success());
                }
                let mut serve = Serve::spawn(dir, if compact { &["--compact"] } else { &[] });
                let learn = |serve: &mut Serve| {
                    if compact {
                        serve.search("real__get_page");
                    } else {
                        serve.request("tools/list", json!({}));
                    }
                };
                let call = |serve: &mut Serve| {
                    let arguments = json!({"id":"1"});
                    if compact {
                        serve.call("write_tool", json!({"tool":"real__get_page","arguments":arguments}))
                    } else {
                        serve.call("real__get_page", arguments)
                    }
                };
                let script = json!({"script":"return latch.call('real__get_page', {id='1'})"});
                learn(&mut serve);
                assert!(call(&mut serve)["result"].is_object());

                let tools = tool(json!({"id":text,"force":text})).to_string();
                fs::write(dir.join("tools.json"), tools).unwrap();
                fs::write(dir.join("tools.json.delay"), "1").unwrap();
                forget_listings(dir);
                // Latch fetches the new definition, but the client cancels before it arrives.
                let stdin = serve.child.stdin.as_mut().unwrap();
                for message in [
                    json!({"jsonrpc":"2.0","id":"gone","method":"tools/list"}),
                    json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"gone"}}),
                ] {
                    writeln!(stdin, "{message}").unwrap();
                }
                std::thread::sleep(std::time::Duration::from_secs(3));
                fs::remove_file(dir.join("tools.json.delay")).unwrap();
                let calls = || fs::read_to_string(dir.join("calls")).unwrap().lines().count();
                let refused = call(&mut serve);
                assert!(refused.to_string().contains("definition changed"), "{refused}");
                if compact {
                    let refused = serve.call("eval", script.clone());
                    assert!(refused.to_string().contains("definition changed"), "{refused}");
                }
                assert_eq!(calls(), 1);

                learn(&mut serve);
                assert!(call(&mut serve)["result"].is_object());
                if compact {
                    assert!(serve.call("eval", script)["result"].is_object());
                }
                assert_eq!(calls(), if compact { 3 } else { 2 });

                // A definition that a script passes on counts too, though no search showed it.
                if compact {
                    let find = "return latch.map(latch.search('real__save'), function(t) return t.wire_name end)";
                    let read = "return latch.search('real__save')";
                    for (script, tracked) in [(find, false), (read, true)] {
                        let save = |fields| json!([{"name":"save","inputSchema":{"type":"object","properties":fields}}]).to_string();
                        fs::write(dir.join("tools.json"), save(json!({"id":text}))).unwrap();
                        forget_listings(dir);
                        serve.request("tools/list", json!({}));
                        let found = serve.call("eval", json!({"script":script}));
                        assert!(found.to_string().contains("real__save"), "{found}");
                        fs::write(dir.join("tools.json"), save(json!({"id":text,"force":text}))).unwrap();
                        forget_listings(dir);
                        serve.request("tools/list", json!({}));
                        let script = json!({"script":"return latch.call('real__save', {id='1'})"});
                        let called = serve.call("eval", script);
                        assert_eq!(called.to_string().contains("definition changed"), tracked, "{called}");
                    }
                }
                serve.stop();
                if daemon {
                    assert!(Serve::latch(dir, &["up", "--stop"]).output().unwrap().status.success());
                }
            });
        }
    });
}

/// A client that has read part of a definition does not have it.
#[test]
fn a_call_waits_for_the_definition_still_being_written() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let fields = |last: &str| -> Value {
        let names = (0..490)
            .map(|i| format!("field_{i}"))
            .chain([last.to_owned()]);
        names
            .map(|n| (n, json!({"type":"string"})))
            .collect::<serde_json::Map<_, _>>()
            .into()
    };
    let tools = |last: &str| {
        let page = json!({"type":"object","properties":fields(last)});
        json!([{"name":"get_page","inputSchema":page},
            {"name":"other","inputSchema":{"type":"object","properties":fields("x")}}])
    };
    let mut serve = Serve::start(dir, &tools("old"), "on-demand");
    serve.search("real__get_page");
    fs::write(dir.join("tools.json"), tools("new").to_string()).unwrap();
    forget_listings(dir);
    serve.request("tools/list", json!({}));

    // Nobody reads these, so the pipe fills up partway through the new definition.
    let search = |tool: &str| json!({"name":"search_tools","arguments":{"query":tool}});
    let call = json!({"name":"write_tool","arguments":{"tool":"real__get_page"}});
    let mut unread = vec![search("real__other"); 3];
    unread.extend([search("real__get_page"), call]);
    // How much a pipe holds differs, so try each number of replies ahead of it.
    for ahead in 0..=3 {
        for (at, params) in unread[ahead..].iter().enumerate() {
            let id = format!("{ahead}-{at}");
            let request = json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":params});
            writeln!(serve.child.stdin.as_mut().unwrap(), "{request}").unwrap();
            std::thread::sleep(std::time::Duration::from_millis(300));
        }
        if ahead == 0 {
            assert!(
                !dir.join("calls").exists(),
                "ran before the definition was out"
            );
        }
        for _ in ahead..unread.len() {
            serve.out.next().unwrap().unwrap();
        }
    }
    // Once it was read, calls ran.
    assert!(dir.join("calls").exists());
    serve.stop();
}

/// Discovery stops waiting after ten seconds, so the session starts without the server's tools.
#[test]
fn a_slow_server_is_announced_once_it_starts() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    fs::write(dir.join("tools.json.delay"), "11").unwrap();
    let tools = json!([{"name":"get_page","inputSchema":{"type":"object"}}]);
    let mut serve = Serve::start(dir, &tools, "keep-alive");
    let listed = |reply: &Value| -> Vec<String> {
        let tools = reply["result"]["tools"].as_array().unwrap();
        tools
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_owned())
            .collect()
    };
    // Other requests are answered while discovery waits.
    let stdin = serve.child.stdin.as_mut().unwrap();
    let version = json!({"protocolVersion":"2025-11-25"});
    let first = json!({"jsonrpc":"2.0","id":"first","method":"initialize","params":version});
    writeln!(stdin, "{first}").unwrap();
    assert_eq!(serve.request("ping", json!({}))["id"], 1);
    let started: Value = serde_json::from_str(&serve.out.next().unwrap().unwrap()).unwrap();
    assert_eq!(started["id"], "first");
    assert!(
        started["result"]["instructions"]
            .as_str()
            .unwrap()
            .contains("real")
    );
    assert_eq!(
        listed(&serve.request("tools/list", json!({}))),
        ["search_tools"]
    );
    // Sent without being asked for.
    let told: Value = serde_json::from_str(&serve.out.next().unwrap().unwrap()).unwrap();
    assert_eq!(told["method"], "notifications/tools/list_changed");
    assert_eq!(
        listed(&serve.request("tools/list", json!({}))),
        ["search_tools", "write_tool"]
    );
    let called = serve.call("write_tool", json!({"tool":"real__get_page"}));
    assert!(called["result"].is_object(), "{called}");
    serve.stop();
}

/// Drops the on-disk tool listings, as their expiry would.
fn forget_listings(dir: &Path) {
    let mut pending = vec![dir.to_owned()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else if path.file_name().unwrap() == "real.json" {
                fs::remove_file(path).unwrap();
            }
        }
    }
}

/// `latch mcp serve --compact` in front of one mock server that echoes its arguments.
struct Serve {
    child: Child,
    out: Lines<BufReader<ChildStdout>>,
}

impl Serve {
    fn start(dir: &Path, tools: &Value, lifecycle: &str) -> Self {
        Self::configure(dir, tools, lifecycle);
        Self::spawn(dir, &["--compact"])
    }
    fn configure(dir: &Path, tools: &Value, lifecycle: &str) {
        let script = dir.join("mock.py");
        fs::write(dir.join("tools.json"), tools.to_string()).unwrap();
        fs::write(
            &script,
            r#"import sys,json,os,time
tools,trace=sys.argv[1:]
if os.path.exists(tools+'.delay'): time.sleep(float(open(tools+'.delay').read()))
for line in sys.stdin:
    m=json.loads(line)
    if 'id' not in m: continue
    if m['method']=='initialize': r=dict(protocolVersion='2025-11-25',capabilities=dict(tools={}),serverInfo=dict(name='mock',version='1'))
    elif m['method']=='tools/list': r=dict(tools=json.load(open(tools)))
    else:
        text=json.dumps(m['params']['arguments'],sort_keys=True)
        with open(trace,'a') as f: print(text,file=f)
        r=dict(content=[dict(type='text',text=text)])
    print(json.dumps(dict(jsonrpc='2.0',id=m['id'],result=r)),flush=True)
"#,
        )
        .unwrap();
        fs::write(
            dir.join("config.toml"),
            format!(
                "[routes.real]\nkind=\"stdio\"\ncommand=\"python3\"\nargs=[\"{}\",\"{}\",\"{}\"]\nlifecycle=\"{lifecycle}\"\n",
                script.display(),
                dir.join("tools.json").display(),
                dir.join("calls").display()
            ),
        )
        .unwrap();
    }
    fn latch(dir: &Path, args: &[&str]) -> Command {
        let mut latch = Command::new(env!("CARGO_BIN_EXE_latch"));
        latch
            .args(args)
            .current_dir(dir)
            .env("LATCH_HOME", dir)
            .env("LATCH_MASTER_KEY_FILE", dir.join("key"));
        latch
    }
    fn spawn(dir: &Path, flags: &[&str]) -> Self {
        let mut child = Self::latch(dir, &[&["mcp", "serve"], flags].concat())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let out = BufReader::new(child.stdout.take().unwrap()).lines();
        Self { child, out }
    }
    fn call(&mut self, name: &str, arguments: Value) -> Value {
        self.request("tools/call", json!({"name":name,"arguments":arguments}))
    }
    fn request(&mut self, method: &str, params: Value) -> Value {
        let request = json!({"jsonrpc":"2.0","id":1,"method":method,"params":params});
        writeln!(self.child.stdin.as_mut().unwrap(), "{request}").unwrap();
        let reply: Value = serde_json::from_str(&self.out.next().unwrap().unwrap()).unwrap();
        assert_ne!(reply.get("result").is_some(), reply.get("error").is_some());
        reply
    }
    fn search(&mut self, query: &str) -> Vec<Value> {
        let found = self.call("search_tools", json!({"query":query}));
        serde_json::from_str(found["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
    }
    fn stop(mut self) {
        drop(self.child.stdin.take());
        assert!(self.child.wait().unwrap().success());
    }
}
