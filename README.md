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

## Security & privacy

**What leaves the app, and where**

- **MCP queries**: when you run a search, the SPL and time window are sent
  to the MCP endpoint URL you configured, with your Bearer token in the
  `Authorization` header. The app does not block plain `http://` URLs —
  a token sent over `http://` is visible to anyone on the network path,
  so use an HTTPS endpoint.
- **NL → SPL generation** (only when you submit the natural-language field
  *and* an API key is configured): your instruction text, the current SPL,
  and a schema summary built from the most recently fetched results —
  field names with their top values, up to ~30 fields / 2,400 characters —
  are sent to the LLM API base URL you configured (default
  `https://api.openai.com/v1`). Field values are log content (IP addresses,
  paths, user-agent strings, …) and may be sensitive. Schema summaries are
  built only from live fetched data; mock rows are never sent. If your logs
  are sensitive, use a private or self-hosted LLM endpoint, or simply don't
  use the NL field — SPL search and local Grep work without any LLM.
  Note that schema values come from the logs themselves and can contain
  attacker-controlled strings (paths, user-agents); they are included in
  the prompt verbatim.

**Credentials**

API keys and tokens entered in the Settings drawer are kept in memory for
the current session only. They are never written to disk, never logged,
and never included in error messages. Environment-variable credentials
(`SPLUNK_GPUI_MCP_TOKEN`, `SPLUNK_GPUI_API_KEY`) are likewise read into
memory only. There is no OS credential-store integration.

**Recommendations**

- Use HTTPS for both the MCP endpoint and the LLM API base URL.
- Give the MCP token the minimum permissions it needs — ideally a
  read-only Splunk role that can run searches but cannot modify indexes,
  saved searches, or KV stores. Generated SPL is checked statically
  before execution (it rejects `@earliest`/`@latest` syntax and all-time
  aggregations without `| head`), but that check is not a security
  boundary; server-side permissions are.
- The SPL that actually ran is shown in the SPL bar, so you can inspect
  exactly what was executed.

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
