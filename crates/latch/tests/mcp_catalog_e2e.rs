//! Exercise the advertised surface over real stdio and count upstream requests.
#![allow(clippy::unwrap_used)]
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    process::{Command, Stdio},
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
        if route=='large': tools=[tool('get_'+str(i),True) for i in range(30)]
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
    let (trace, script) = (dir.join("calls"), dir.join("mock.py"));
    fs::write(dir.join("tools.json"), tools.to_string()).unwrap();
    fs::write(
        &script,
        r#"import sys,json
tools,trace=sys.argv[1:]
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
            "[routes.real]\nkind=\"stdio\"\ncommand=\"python3\"\nargs=[\"{}\",\"{}\",\"{}\"]\nlifecycle=\"keep-alive\"\n",
            script.display(),
            dir.join("tools.json").display(),
            trace.display()
        ),
    )
    .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_latch"))
        .args(["mcp", "serve", "--compact"])
        .current_dir(dir)
        .env("LATCH_HOME", dir)
        .env("LATCH_MASTER_KEY_FILE", dir.join("key"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap()).lines();
    let mut call = |name: &str, arguments: Value| -> Value {
        writeln!(
            child.stdin.as_mut().unwrap(),
            "{}",
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":arguments}})
        )
        .unwrap();
        serde_json::from_str(&out.next().unwrap().unwrap()).unwrap()
    };
    let mut search = |query: &str| -> Vec<Value> {
        let found = call("search_tools", json!({"query":query}));
        serde_json::from_str(found["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
    };
    assert_eq!(search("").len(), 3);
    assert_eq!(search("search the web")[0]["name"], "real__web_search");
    assert_eq!(search("webhooks")[0]["name"], "real__create_monitor");
    let short = search("monitor page")[0]["description"].to_string();
    assert!(short.ends_with("detail…\""), "{short}");
    let full = search("real__create_monitor");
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
        let done = call("write_tool", json!({"tool":tool,"arguments":arguments}));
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
        let refused = call("write_tool", json!({"tool":tool,"arguments":arguments}));
        assert_eq!(refused["error"]["code"], -32602);
        let why = refused["error"]["message"].as_str().unwrap();
        assert!(why.contains(field), "{why}");
    }
    assert_eq!(
        fs::read_to_string(&trace).unwrap().lines().count(),
        good.len()
    );
    drop(child.stdin.take());
    assert!(child.wait().unwrap().success());
}
