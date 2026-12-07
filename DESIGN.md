# Design Language

Core `latch` is a terminal CLI and daemon in the lineage of `uv`, `tailscale`, `gh`, `jj`, and `stripe`. It never renders a full-screen TUI or hardcoded dotfiles theme. Planned optional native surfaces (Touch ID step-up sheet and menu-bar status icon) and the one-shot `latch add --web` intake card share the same tokens and grammar.

## 1. Dark-Cockpit Rules

- **Silence equals healthy:** 90% monochrome and dim gray at rest. Never show amber on `0 pending gates` or pulsing green `ACTIVE` dots.
- **Two reserved signal colors:**
  - Amber `#FBBF24`: only for `GATE` and pending human approval.
  - Coral `#F87171`: only for `DENY`, destructive actions, or `Cut all`.
- **Zero middots (`·`):** separate metadata with Swiss 2-column alignment, line breaks, or whitespace.
- **Zero tactical eyebrows or status badges:** never print `01 // ...`, `SYSTEM STATUS`, `TOUCH ID`, `ACTIVE`, or `VERIFIED`.
- **Zero internal leakage in prompts:** human approval prompts never show lease IDs, key counts, or raw HTTP paths (`POST /v1/messages`). Raw payloads and `request_digest` stay behind `[d]`, `-v`, or `--json`.
- **Zero card-in-card borders or divider rules:** build hierarchy with grid alignment, contrast, weight, and whitespace.
- **Clean stdout and pipes:** honor `NO_COLOR` and non-TTY pipes automatically. `latch run` leaves child stdout untouched; daemon chrome prints only to TTY `stderr`.

## 2. Visual Form and Typography

- **Framing:** borderless `28px` super-ellipse dark hardware module (`#131317` over transparent alpha) anchored by four inset `┌ ┐ └ ┘` registration ticks.
- **Typography:** `Space Grotesk` headings paired with `Paper Mono` terminal and spec text.
- **Actions:** solid capsule (`999px`) buttons on native surfaces with at most one or two actions per context (never mix `Allow` and `Cut all` on the same surface).
- **Motifs:** 5x7 dot-matrix verdict readout (`ALLOW`, `GATE`, `DENY`, `HIDE`), 3D stipple orb for live state, and 4x4 chromatic Bayer dither tucked inside the right edge on attention states.

## 3. Official State-Driven Logo: Split-Shell Cam (`assets/logo.svg`)

Live state is shown directly by the Split-Shell Cam. Two opposing door shells are bridged, angled, or severed by a central cam rotating around SVG center `(32, 32)` (never mix CSS `transform-box: fill-box` with SVG `rotate`):

| State | Cam Angle and Geometry (`viewBox="0 0 64 64"`, `16x16` aligned) | Shells Opacity | Signal Color |
|---|---|---|---|
| **Engaged** (healthy / idle) | `0°` bridge: `<rect x="15" y="27" width="34" height="10" rx="5"/>` | `1.0` | Monochrome (`#FAFAFA` / `currentColor`) |
| **Waiting** (pending `gate`) | `-45°` cam: `<rect x="17" y="27.5" width="30" height="9" rx="4.5" transform="rotate(-45 32 32)"/>` | `1.0` | Amber (`#FBBF24`) |
| **Cut** (revoked / `Cut all`) | `90°` divider: `<rect x="28" y="16" width="8" height="32" rx="4"/>` | `0.4` | Coral (`#F87171`) |

Verified door shell paths (`viewBox="0 0 64 64"`):

- **Left shell:** `M22 8H25V17H22C19.239 17 17 19.239 17 22V42C17 44.761 19.239 47 22 47H25V56H22C14.268 56 8 49.732 8 42V22C8 14.268 14.268 8 22 8Z`
- **Right shell:** `M42 8H39V17H42C44.761 17 47 19.239 47 22V42C47 44.761 44.761 47 42 47H39V56H42C49.732 56 56 49.732 56 42V22C56 14.268 49.732 8 42 8Z`

## 4. Unified 4-Slot `ActionCard`

Every gate prompt (`latch gate`, `latch approve`, `latch hub gate`, and future native step-up sheets) renders from one `ActionCard` bound to the canonical `request_digest`:

| Slot | Role | Example |
|---|---|---|
| **Headline** | Plain-English verb and object | `Send email?` / `Delete DNS record?` |
| **Target** | Destination or resource (`To`, `Domain`, `Repo`, `Model`) | `alice@example.com` |
| **Affects** | Blast radius, irreversibility, or spend | `Cannot be unsent` |
| **By** | Caller and route | `codex via mail` |

Pressing `[d]` (or passing `-v` / `--json`) reveals the raw method, path, arguments, and `request_digest`.

## 5. CLI Gate Formatting

Never print vertical bars (`┃`), box borders, or Unicode block-shade characters (`░▒▓█` stay strictly on graphical SVG or native surfaces). On an interactive color TTY, `latch gate` prints:

```text
┌
  Send email?

  To         alice@example.com
  Affects    Cannot be unsent
  By         codex via mail

   y  Send once    n  Deny    d  Raw JSON
└
```

- Open left-aligned `┌` and `└` corner ticks (amber `#FBBF24`, or coral `#F87171` when `destructive = true`).
- Left-aligned Swiss 2-column `Label   Value` rhythm, solid inverted primary keycap, quiet `n  Deny` and `d  Raw JSON`, safe at any terminal width.
- Degrades to clean plain text under `NO_COLOR` or non-TTY pipes.
