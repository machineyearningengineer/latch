# Contributing

Keep pull requests small, focused, and easy to verify.

## What to Open

- **Open a PR directly:** bug fixes, provider presets (`crates/latch/presets/*.toml`), docs, tests, and performance improvements.
- **Open an issue first:** new CLI commands, schema or policy changes, or new protocol extensions.

## PR Rules

1. **One change per PR.** Split unrelated work into separate pull requests.
2. **Verify against the real binary.** Test behavior end-to-end with the compiled `latch` executable, not only unit tests. Give it a folder and a key of its own with `LATCH_HOME` and `LATCH_MASTER_KEY_FILE`, and set `LATCH_NO_OPEN=1` so that `latch login`, `latch add <service>` and `latch add --web` print their link and open no browser. Cargo sets `LATCH_NO_OPEN` for tests and `cargo run`.
3. **AI-assisted PRs are welcome** when you understand the diff, strip dead code, and verify locally.
4. **Pass the workspace gate before review:**

```sh
cargo xtask gate
```

## License

`crates/latch-kernel` is licensed under **Apache-2.0** ([LICENSE-APACHE](./LICENSE-APACHE)). `crates/latch` (`latch-cli` and `latch hub`) is licensed under **AGPL-3.0-only** ([LICENSE-AGPL-3.0](./LICENSE-AGPL-3.0)). Contributions to each crate are submitted under that crate's license. See [TRADEMARKS.md](./TRADEMARKS.md) for brand usage.
