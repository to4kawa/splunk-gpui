# splunk-gpui

A GPUI (Rust) front-end for a [Splunk MCP](https://www.splunk.com/) server.
Type SPL (or a natural-language instruction), and browse the results in a
virtualized list that stays smooth with tens of thousands of rows.

![demo](assets/break.png)

## Features

- **SPL bar** — run SPL against a Splunk MCP endpoint over streamable HTTP
  (JSON-RPC `tools/call`). Events are fetched submit-first
  (`splunk_submit_query` + paging, 2,000/page, up to 50,000 rows); field
  summary and timeline run in parallel.
- **Timeline** — `| timechart` of the base search, span follows the time
  window preset (1h / 6h / 24h / 7d). Click a bucket to add a filter chip.
- **Fields drawer** — grouped field facets with counts; click `+`/`−` to
  add/remove filter chips (no server round-trip for chip filtering).
- **Local Grep** — switch the SPL bar to GREP mode (click its left label)
  to search already-fetched rows locally, with case-sensitivity, invert,
  and regex options.
- **List / Table views** — List shows the raw event with extracted-field
  chips; Table derives its columns from the fetched fields (top 6 by
  frequency). Click a column header to hide it; "列をリセット" restores all.
- **Detail panel** — click a row to see its fields as a collapsible JSON
  tree (falls back to raw text).
- **Natural language → SPL** *(optional)* — with an OpenAI-compatible API
  key configured, describe what you want in the bottom field; the app
  generates SPL, validates it statically, runs it, and retries with
  feedback on errors or zero results (max 3 attempts). No key configured?
  SPL search, Grep, and chip filtering still work.
- **Boss switch** — F9 or the 休憩 button shows a calm break screen
  (image + ambient piano loop, both embedded in the binary).
- **IME-capable text inputs** with horizontal scroll-to-cursor.

At startup the app only shows local mock rows — it never touches the
server until you press Run.

## Requirements

- A **Splunk MCP server** exposing `splunk_run_query`,
  `splunk_submit_query`, `splunk_get_query_results`, and
  `splunk_cancel_query` tools over streamable HTTP. This app talks to it
  directly; there is no relay server.
- Rust (see "Toolchain" below).

## Build & run

```powershell
cargo run
cargo test
```

## Configuration

All settings are entered in the in-app Settings drawer (session-scoped),
or seeded from environment variables at startup:

| Setting | Env var | Default |
|---|---|---|
| MCP endpoint URL | `SPLUNK_GPUI_MCP_URL` | — (required) |
| MCP Bearer token | `SPLUNK_GPUI_MCP_TOKEN` | — |
| Initial SPL | `SPLUNK_GPUI_INITIAL_SPL` | `index=* \| head 10000` |
| LLM API key (NL→SPL) | `SPLUNK_GPUI_API_KEY` | — |
| LLM API base URL | `SPLUNK_GPUI_API_BASE` | `https://api.openai.com/v1` |
| LLM model | `SPLUNK_GPUI_MODEL` | `gpt-5-mini` |

Settings UI values override the environment variables. A bare MCP token
is sent as `Bearer <token>`; a value already starting with `Bearer ` is
used as-is. Credentials never leave the app process and are never logged.

## License

The code is released under the MIT License (see `LICENSE`). The break-screen
image and music under `assets/` (`break.png`, `break.m4a`) are dedicated to
the public domain under CC0 1.0 (see `assets/CC0-1.0.txt`).

## Toolchain

`gpui` / `gpui_platform` are pinned to 0.3.0. gpui-macros 0.3 needs
rustc 1.98+, so `rust-toolchain.toml` pins 1.100.1 for this project only;
remove the pin once your stable is new enough.

## Tests

```powershell
cargo test
```

GPUI view-state transitions are covered with `TestAppContext`
(`#[gpui::test]`); adapters, MCP response parsing, paging decisions,
column derivation, and the NL→SPL retry loop are unit-tested with
fixture JSON. No synthetic OS mouse/keyboard events are used.
