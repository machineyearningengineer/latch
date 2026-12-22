//! Quint Connect drivers for the models under `spec/`. Each model has one
//! test file under `tests/` that replays the model's traces against latch.
//! The tests need `quint` on `PATH` (`scripts/formal-tools.sh`), so they are
//! `#[ignore]`d in `cargo test` and run by each model's workflow with
//! `cargo test -p latch-connect --test <model> -- --ignored`.
