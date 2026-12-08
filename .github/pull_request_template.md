## Summary

<!-- What changed and why in 1–3 concise bullets. -->

## Automated Gate

- [ ] `cargo xtask gate` passes locally

## Judgment Checklist (checks no tool can decide)

- [ ] **Threat boundary:** Does this change where raw secrets live, cross a process/network boundary, or relax a fail-closed default?
- [ ] **OAuth custody (`N = 1`):** If touching OAuth tokens, can two machines ever refresh the same rotating token concurrently?
- [ ] **Wire & storage compat:** Are existing `LeaseChain`, `state.db`, `LATCH-HUB-DR-V1`, `LATCH-LOCAL-V1`, and `PortableGrant` v1 payloads still readable?
- [ ] **License boundary:** Any new `crates/latch-kernel` code stays Apache-2.0 and pure (no I/O/async).
- [ ] **UX / Dark Cockpit (`DESIGN.md`):** If touching CLI output or `web_intake.html`, palette stays monochrome + Amber/Coral only, no middots or decorative clutter.
