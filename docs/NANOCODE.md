# Use Latch from Nanocode

Latch gives agents permission to act and spend, without giving them your credentials.

## Connect a compact MCP server

On the machine that will launch Latch, configure the routes you need using the [agent setup guide](AGENT-SETUP.md). Check their names with `latch mcp list`. For example, if you have routes named `github` and `linear`, run

```sh
latch mcp nanocode --servers github,linear
```

Merge the printed `mcpServers.latch` entry into [Nanocode's MCP configuration](https://github.com/nanocodexyz/nanocode/blob/master/bin/nanocode/src/mcp_config.rs) at `<Nanocode home>/mcp.json`. Keep any existing server entries. The command prints JSON and leaves your files untouched. The launching process needs `latch` on its PATH. Use `--profile <name>` to select a configured profile. Check the working directory too, since Latch applies repository restrictions there.

Use `search_tools` to find a tool by keyword or route, best match first. The top five matches include their input schema unless it is too large for the page. Search an exact name for one tool's schema and full description. Pass the result's `name` as `tool` and its inputs as `arguments` to the returned `caller`. For example, `read_tool` accepts `{"tool":"alpha__ping"}`. Only applicable callers appear. `write_tool` includes tools with unknown effects. `run_destructive_tool` handles destructive hints and names such as `delete_item` or `remove_user` when that hint is missing. Follow `nextOffset` with `offset` for another page. If the tools change in between, Latch asks you to start that search again.

If an upstream changes a tool after you received its definition, Latch refuses calls to it, including from `eval` scripts. Search its exact name to get the new definition. The default `on-demand` lifecycle caches listings on disk for up to 24 hours, so Latch can notice such a change late. A server that takes over ten seconds to start is left out at first and appears in a later search. One that fails is tried again every 30 seconds, and search results name it. If it had listed tools earlier in the session, they stay listed.

To narrow a stdio session, append `--read-only --toolsets github` or a single argument `?read_only=true&toolsets=github` to the generated command. Toolsets are comma-separated route names intersected with existing restrictions. Read-only discovery requires an upstream read hint. Only use trusted upstream servers as hints are self-reported. Credentials stay in Latch. Discovery can start enabled servers.

Without `--compact`, Latch lists up to 24 tools directly with the route last (`ping_alpha`, with `alpha__ping` still accepted) and switches to compact discovery at 5,500 catalog bytes or 25 tools. Results are cut at 32 KiB of text, with a note naming what was left out. Images, audio and binary files pass whole. A cut call has already run, so narrow the request instead of repeating a write.

Latch hides a tool that has a credential field or whose input is a union at the root. It prints the name and reason to stderr, along with any route that did not list its tools. Nested unions, local `$ref`s and free-form objects work as the upstream defines them. If a tool declares its input fields, Latch refuses any others, even where the upstream would accept them. Rejected arguments name the field to fix. The credential check goes by field name, so treat it as a guard against mistakes.

After an update, the daemon and `mcp serve` [switch by themselves](INSTALL.md#updating-a-running-daemon). An older daemon does not pass on read-only and destructive hints, and `mcp serve` says so on stderr.

For stateful stdio servers, `lifecycle = "keep-alive"` keeps the process running between calls. Use `lifecycle = "idle"` for stateless servers that can restart after five idle minutes. The default `on-demand` launches a separate process per call and caches tool listings.

## Return only what the agent needs

Older compact clients can still call `search`, `call` and, outside read-only sessions, `eval`. These names are omitted from discovery. Pass this Luau script to `eval` to find tool names on one route without returning the entire schema catalog.

```lua
local tools = latch.search("list", "github")
return latch.map(tools, function(tool)
    return tool.wire_name
end)
```

For independent reads, substitute real names and arguments from search for these example health checks.

```lua
local results = latch.parallel({
    {tool = "alpha__ping"},
    {tool = "beta__ping"}
}, {concurrency = 2})
return latch.map(results, function(result)
    return result.content[1].text
end)
```

Both helpers preserve input positions. A callback returning `nil` produces `json.null` at that index. Concurrency defaults to 4 and ranges from 1 to 8. Each batch accepts up to 32 entries. Nested batches are disabled. One script can make 32 host calls total, including searches. The combined host results and final JSON output each have a 1 MiB limit. Each tool call still goes through Latch authorization. A batch stops on the first error it observes and withdraws pending approval prompts. Dispatched calls may still have taken effect. Check their outcomes before retrying writes.

## Preview a call before starting a worker

Use the [Wasm SDK](../npm/kernel/README.md) in a JS isolate to filter candidate MCP calls and flag requests that may need approval. Load one policy per worker and reuse it across requests. A signed snapshot can pin the policy to a trusted issuer. The preview runs locally without opening a tool session. Send any selected call through Latch for lease verification, current policy checks, budget reservation and approval.

## Give remote work its own budget

For a worker that needs inference, issue a separate [short-lived Hub grant](HUB.md#ephemeral-vms) per worker. Use a public holder key generated by the worker and deliver the grant separately through stdin or a private file. Keep grant contents, holder seeds and upstream keys out of MCP configuration, prompts, environment variables and command arguments.

On a worker with private files mounted at the paths below, run a client configured to use Latch's injected OpenAI base URL and local capability.

```sh
latch run --grant-file /run/secrets/grant.json --holder-key-file /run/secrets/vm.key -- ./worker
```

On the Hub host, `latch hub spend --tree` shows the delegated budget and spend. See [accounting and recovery](HUB.md#spend-and-recovery). Only requests routed through Latch participate. Connecting MCP alone leaves inference, sandbox rental and wallet payments outside Latch.

## Reproduce the integration test

Run [`scripts/nanocode/check.sh`](../scripts/nanocode/check.sh) with Rust 1.97 or newer, Git and Python 3. It builds a pinned Nanocode v1.0.0 client in a temporary checkout, reads the generated configuration with the upstream parser, discovers the read-only tools and runs a scoped ping through a local test server. No model account or paid inference is required.
