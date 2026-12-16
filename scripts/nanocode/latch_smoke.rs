// Compiled inside the pinned upstream nanocode-mcp-tools package.
// Supply only the CLI's collection adapter. Parsing, launch, protocol negotiation,
// tool discovery and execution all use Nanocode's code.
extern crate self as nanocode;

pub mod tools {
    pub use nanocode_mcp_tools as mcp;
}

mod host {
    use nanocode_mcp_tools::{McpBuilder, McpServer};

    pub struct ModelClients(pub McpBuilder);

    impl ModelClients {
        pub fn mcp_server(self, name: String, server: McpServer) -> Self {
            Self(self.0.server(name, server))
        }
    }
}

#[path = "../../../../bin/nanocode/src/mcp_config.rs"]
mod mcp_config;

fn main() {
    let home = std::path::PathBuf::from(std::env::var_os("LATCH_HOME").unwrap());
    let clients = host::ModelClients(tools::mcp::Mcp::builder());
    let provider = mcp_config::apply(clients, &home)
        .unwrap()
        .0
        .build()
        .unwrap();
    nanocode_executor::Runtime::new().unwrap().block_on(async {
        let tools = provider.prepared_snapshot(std::time::Duration::from_secs(10)).await.unwrap();
        let mut names: Vec<_> = tools.iter().map(|t| t.remote_name()).collect();
        names.sort_unstable();
        assert_eq!(names, ["call", "eval", "search"]);
        let eval = tools.iter().find(|t| t.remote_name() == "eval").unwrap();
        let script = "local tools = latch.search('ping','alpha') return latch.parallel({{tool=tools[1].wire_name}})[1].content[1].text";
        let response = eval.call(serde_json::from_value(serde_json::json!({"script": script})).unwrap()).await.unwrap();
        assert!(!response.is_error(), "{response:?}");
        assert_eq!(response.structured_content, Some(serde_json::json!("pong")));
        println!("Nanocode discovered call, eval and search. Scoped parallel ping returned pong.");
    });
}
