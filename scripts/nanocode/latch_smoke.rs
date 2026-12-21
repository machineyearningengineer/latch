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
        assert_eq!(names, ["read_tool", "search_tools"]);
        let read = tools.iter().find(|t| t.remote_name() == "read_tool").unwrap();
        let response = read.call(serde_json::from_value(serde_json::json!({"tool":"alpha__ping"})).unwrap()).await.unwrap();
        assert!(!response.is_error(), "{response:?}");
        assert!(format!("{response:?}").contains("pong"));
        println!("Nanocode discovered search_tools and read_tool. Scoped ping returned pong.");
    });
}
