# splunk-gpui

A GPUI (Rust) front-end for a [Splunk MCP](https://www.splunk.com/) server.
Type SPL (or a natural-language instruction), and browse the results in a
virtualized list that stays smooth with tens of thousands of rows.

![splunk-gpui main screen (mock data)](assets/screenshot.png)

## Features

- **SPL bar** — run SPL against a Splunk MCP endpoint over streamable HTTP
  (JSON-RPC `tools/call`). Events are fetched submit-first
  (`splunk_submit_query` + paging, 2,000/page, up to 50,000 rows); field
  summary and timeline run in parallel.
- **Timeline** — `| timechart` of the base search, span follows the time
  window preset (1h / 6h / 24h / 7d). Click a bucket to select that time
  window (it is highlighted).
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
- **Break mode (boss switch)** — F9 or the 休憩 button shows a calm break
  screen (image + ambient piano loop, both embedded in the binary).
  While resting: `M` toggles sound, `+`/`−` adjust volume, `1`/`2`/`3`/`0`
  set a 5/10/25-minute (or no) timer with countdown, `B` toggles a
  breathing guide (4s in / 6s out), and `Shift+F9` enters silently.
  After 20 minutes of work a gentle banner suggests the 20-20-20 eye
  rest (20 seconds looking into the distance).
- **IME-capable text inputs** with horizontal scroll-to-cursor.

At startup the app only shows local mock rows — it never touches the
server until you press Run.

## Requirements

- A **Splunk MCP server** exposing `splunk_run_query`,
  `splunk_submit_query`, `splunk_get_query_results`, and
  `splunk_cancel_query` tools over streamable HTTP. This app talks to it
  directly; there is no relay server.
- Rust (see "Toolchain" below).

### Linux build prerequisites

The following packages are required on Ubuntu/Debian:

```bash
sudo apt-get update && sudo apt-get install -y build-essential pkg-config libasound2-dev libxkbcommon-dev libxkbcommon-x11-dev libwayland-dev libfontconfig-dev libfreetype-dev libx11-xcb-dev libxcb1-dev libvulkan-dev
```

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
| Cloudflare Access client ID (when the MCP endpoint is behind Cloudflare Access) | `SPLUNK_GPUI_CF_ACCESS_CLIENT_ID` | — |
| Cloudflare Access client secret (when the MCP endpoint is behind Cloudflare Access) | `SPLUNK_GPUI_CF_ACCESS_CLIENT_SECRET` | — |
| Extra MCP request headers | `SPLUNK_GPUI_MCP_EXTRA_HEADERS` | — |
| Initial SPL | `SPLUNK_GPUI_INITIAL_SPL` | `index=* \| head 10000` |
| LLM API key (NL→SPL) | `SPLUNK_GPUI_API_KEY` | — |
| LLM API base URL | `SPLUNK_GPUI_API_BASE` | `https://api.openai.com/v1` |
| LLM model | `SPLUNK_GPUI_MODEL` | `gpt-5-mini` |
| Time zone offset (hours from UTC) | `SPLUNK_GPUI_TZ_OFFSET_HOURS` | `9` |

Settings UI values override the environment variables. A bare MCP token
is sent as `Bearer <token>`; a value already starting with `Bearer ` is
used as-is. Only when **both** a Cloudflare Access client ID and secret
are configured are they sent as `CF-Access-Client-Id` /
`CF-Access-Client-Secret` headers on every MCP request (initialize,
`tools/call`, and cancel), in addition to `Authorization: Bearer …`.
If exactly one of the ID/secret is set, **neither** header is sent and
the settings drawer / status line shows the warning
`CF-Access-Client-Id と Secret は両方設定してください` (set both).
Credentials never leave the app process and are never logged.
Non-credential settings (MCP URL, API base URL, model, time zone) are
saved to a local `settings.json` (under your OS app-data directory;
override the path with `SPLUNK_GPUI_SETTINGS_FILE`) and restored at
startup. Bearer tokens, API keys, and Cloudflare Access credentials
are never saved to disk.

### Extra MCP request headers

Generic headers can be sent on every MCP request, either from the
Settings drawer's **追加ヘッダー** section (name + masked value rows,
`+ ヘッダー追加` / `×` to add/remove) or via
`SPLUNK_GPUI_MCP_EXTRA_HEADERS`. Env format: if the trimmed value
starts with `{`, it is a JSON object of string values
(`{"X-Foo":"bar"}`); otherwise it is newline-separated `Name: value`
lines (split at the first `:`, name/value trimmed, blank lines and
`#` comment lines ignored):

```text
X-Foo: bar
X-Trace: https://example.invalid/a:b
```

Header names must be RFC 7230 tokens and cannot be reserved names
(`Authorization`, `Content-Type`, `Accept`, `Mcp-Session-Id`,
`User-Agent`, `Host`, `Content-Length`, `Transfer-Encoding`,
`Connection`, `CF-Access-Client-Id`, `CF-Access-Client-Secret` — the
last two keep their dedicated fields and pair rule). Values must be
non-empty and contain no CR/LF/NUL or other control characters
except tab; duplicate names (case-insensitive) are rejected. Invalid
env headers are dropped (the Settings drawer shows the parse error);
invalid drawer rows keep the drawer open with a Japanese error and
apply nothing. Drawer headers merge per name (case-insensitive) on
top of the env headers. Header **values are secrets**: they are
never logged, never written to `settings.json`, and are redacted
from error messages.

### Named connection profiles

The Settings drawer's **接続プロファイル** section can save the
current URL / API base / model / time zone (+ extra header **names**)
under a name (trimmed, non-empty, max 64 chars; saving with an
existing name overwrites it). Clicking a saved profile loads it into
the inputs, marks it active, and clears secret inputs; `削除`
removes it. Profiles live in the same `settings.json` alongside the
legacy top-level `mcp_url` / `api_base` / `model` /
`tz_offset_hours` keys (kept exactly as before, so older builds
still read the file), plus `active_profile` and a `profiles` array.
Loading an old file without profiles works as before; malformed
profile entries are skipped. `settings.json` only ever contains
non-secret data — never tokens, API keys, Cloudflare Access
credentials, or extra header values.

### Optional OS credential store (opt-in)

Per profile, the **OSの資格情報ストアに保存 (Windows資格情報
マネージャー / Secret Service)** toggle (off by default) makes
**プロファイル保存** also write that profile's secrets (MCP token,
Cloudflare Access ID/secret, API key, extra header values) to the
OS credential store via the `keyring` crate — Windows Credential
Manager, macOS Keychain, or the Linux Secret Service. Switching to
such a profile restores its secrets from the store. With the toggle
off, behavior is unchanged: secrets stay in memory only and are
never written to disk or any store. If the store cannot be reached,
the non-secret profile still saves and the drawer shows
`資格情報ストアにアクセスできません: …`.

MCP connection/auth failures are shown as short friendly messages
instead of dumping the response body. HTTP redirects are not followed
for MCP requests, so a `302` stays observable: a redirect (typically a
Cloudflare Access login redirect whose `Location` contains
`cloudflareaccess` or `cdn-cgi/access`) or a `200` HTML login page
shows `Cloudflare Access の認証が必要です（CF-Access-Client-Id / Secret を確認してください）`.
A `401`/`403` shows
`Splunk MCP の認証に失敗しました（トークンを確認してください）` — or
`Cloudflare Access denied: …` when the response carries cf-access
headers or other Cloudflare signals. Transport failures (DNS, connect,
TLS, timeout) show a connection-failure message with a short reason.
Anything else shows `MCP HTTP <status>` plus at most a short,
single-line, sanitized snippet; HTML bodies are never included, and
error messages never include configured credentials.

## Security & privacy

**What leaves the app, and where**

- **MCP queries**: when you run a search, the SPL and time window are sent
  to the MCP endpoint URL you configured, with your Bearer token in the
  `Authorization` header and, when **both** are configured, your
  Cloudflare Access client ID/secret in the `CF-Access-Client-Id` /
  `CF-Access-Client-Secret` headers (with exactly one set, neither
  header is sent). The app does not block plain `http://` URLs —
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
and never included in error messages. The Cloudflare Access client ID
and secret are treated the same way: both are credentials, kept only in
memory (the secret field is masked like the token field), never logged,
never included in error messages, and never persisted.
Environment-variable credentials
(`SPLUNK_GPUI_MCP_TOKEN`, `SPLUNK_GPUI_CF_ACCESS_CLIENT_ID`,
`SPLUNK_GPUI_CF_ACCESS_CLIENT_SECRET`, `SPLUNK_GPUI_API_KEY`) are likewise
read into memory only. The only OS credential-store integration is
the opt-in per-profile toggle described under Configuration (off by
default; without it, secrets are never written anywhere). The
only thing written to disk is the non-credential `settings.json`
described under Configuration; credentials are never persisted.

**Recommendations**

- Use HTTPS for both the MCP endpoint and the LLM API base URL. Only
  configure Cloudflare Access credentials (both the ID and the secret,
  or neither) when the MCP endpoint actually
  requires them, and rotate the Cloudflare Access secret if it may have
  been exposed (e.g. pasted into a shell history or screenshot).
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

---

## 日本語

Splunk MCP サーバー向けの GPUI (Rust) フロントエンドです。SPL（または
自然言語の指示）を入力すると、数万件でも滑らかにスクロールできる
仮想化リストで結果を閲覧できます。

### 機能

- **SPLバー** — streamable HTTP（JSON-RPC `tools/call`）で Splunk MCP
  エンドポイントに SPL を実行します。イベントは submit-first で取得し
  （`splunk_submit_query` + ページング、2,000件/ページ、最大50,000件）、
  フィールド概要とタイムラインは並列に実行します。
- **タイムライン** — ベース検索への `| timechart` で、span は時間窓
  プリセット（1h / 6h / 24h / 7d）に追従します。バケットをクリックすると
  その時間窓を選択します（選択中は強調表示）。
- **フィールドドロワー** — 件数付きのフィールド概要をグループ表示。
  `+`/`−` クリックでフィルタチップの追加/除外ができ（サーバ往復なし）、
  チップ絞り込みはローカル索引で行います。
- **ローカルGrep** — SPLバーの左ラベルをクリックして GREP モードに
  切替えると、取得済みの行をローカル検索します。大文字小文字の区別、
  反転（≠）、正規表現（.*）オプションに対応します。
- **List / Table 表示** — List は生イベント（`_raw`）と抽出フィールドの
  チップ行を表示。Table は取得フィールドから列を自動生成します
  （頻度上位6件）。列見出しをクリックするとその列を隠し、「列をリセット」
  で全て戻せます。
- **詳細パネル** — 行をクリックするとフィールドを折りたたみ可能な
  JSONツリーで表示します（パースできない場合は生テキストにフォールバック）。
- **自然言語 → SPL**（任意）— OpenAI互換のAPIキーを設定すると、下部
  フィールドに希望を書くだけで SPL を生成し、静的検証してから実行します。
  エラー時や0件時はフィードバック付きで最大3回リトライします。
  キーが無くても SPL 検索・Grep・チップ絞り込みはそのまま使えます。
- **休憩モード（ボススイッチ）** — F9キーまたは「休憩」ボタンで、静かな
  絵と生成ピアノのループ音楽（どちらもexeに埋め込み済み）を全画面表示します。
  休憩中は `M` で音声切替、`+`/`−` で音量調整、`1`/`2`/`3`/`0` で
  5分/10分/25分（またはタイマーなし）を設定でき、カウントダウン表示と
  呼吸ガイド（吸う4秒/吐く6秒、`B`で切替）があります。`Shift+F9` で
  無音で入ります。作業20分経過すると、20-20-20（20秒間遠くを見る）
  目の休憩をそっと促すバナーが出ます。
- **IME対応テキスト入力** — 変換中Enterで送信せず、横スクロールで
  カーソルに追従します。

起動時はローカルモック行のみを表示し、Run を押すまでサーバには
一切アクセスしません。

### 要件

- **Splunk MCP サーバー** — streamable HTTP で `splunk_run_query`、
  `splunk_submit_query`、`splunk_get_query_results`、
  `splunk_cancel_query` ツールを公開するもの。本アプリは直接接続し、
  中継サーバーは置きません。
- Rust（下記「ツールチェーン」参照）。

#### Linux のビルド前提条件

以下のパッケージは Ubuntu/Debian 向けです。

```bash
sudo apt-get update && sudo apt-get install -y build-essential pkg-config libasound2-dev libxkbcommon-dev libxkbcommon-x11-dev libwayland-dev libfontconfig-dev libfreetype-dev libx11-xcb-dev libxcb1-dev libvulkan-dev
```

### ビルドと実行

```powershell
cargo run
cargo test
```

### 設定

設定はアプリ内の設定ドロワー（セッション限り）から入力するか、起動時の
環境変数で初期値を指定できます。

| 設定 | 環境変数 | 既定値 |
|---|---|---|
| MCPエンドポイントURL | `SPLUNK_GPUI_MCP_URL` | —（必須） |
| MCP Bearer トークン | `SPLUNK_GPUI_MCP_TOKEN` | — |
| Cloudflare Access クライアントID（MCPエンドポイントがCloudflare Access配下の場合） | `SPLUNK_GPUI_CF_ACCESS_CLIENT_ID` | — |
| Cloudflare Access クライアントシークレット（同上） | `SPLUNK_GPUI_CF_ACCESS_CLIENT_SECRET` | — |
| 追加MCPリクエストヘッダー | `SPLUNK_GPUI_MCP_EXTRA_HEADERS` | — |
| 初期SPL | `SPLUNK_GPUI_INITIAL_SPL` | `index=* \| head 10000` |
| LLM APIキー（NL→SPL） | `SPLUNK_GPUI_API_KEY` | — |
| LLM APIベースURL | `SPLUNK_GPUI_API_BASE` | `https://api.openai.com/v1` |
| LLMモデル | `SPLUNK_GPUI_MODEL` | `gpt-5-mini` |
| タイムゾーン時差（UTCからの時間） | `SPLUNK_GPUI_TZ_OFFSET_HOURS` | `9` |

設定画面の値が環境変数より優先されます。ベアトークンは
`Bearer <token>` として送信され、`Bearer ` で始まる値はそのまま使われます。
Cloudflare AccessのクライアントIDとシークレットの**両方**を設定した場合は、
`Authorization: Bearer …` に加えて `CF-Access-Client-Id` /
`CF-Access-Client-Secret` ヘッダがすべてのMCPリクエスト
（initialize、`tools/call`、キャンセル）に付いて送信されます。
IDとシークレットのどちらか一方だけを設定した場合、ヘッダは**どちらも**
送信されず、設定ドロワーとステータスに
`CF-Access-Client-Id と Secret は両方設定してください` と警告が表示されます。
資格情報がアプリの外に出ることはなく、ログにも記録されません。
資格情報以外の設定（MCP URL、APIベースURL、モデル、タイムゾーン）は
ローカルの `settings.json`（OSのアプリデータ配下。パスは
`SPLUNK_GPUI_SETTINGS_FILE` で上書き可）に保存され、起動時に復元されます。
Bearerトークン・APIキー・Cloudflare Access資格情報がディスクに保存されることはありません。

追加ヘッダーは設定ドロワーの「追加ヘッダー」節（名前＋マスクされた値の行）か、環境変数
`SPLUNK_GPUI_MCP_EXTRA_HEADERS` で指定できます。環境変数の形式は、トリムした値が `{` で始まる場合は
JSONオブジェクト（`{"X-Foo":"bar"}`）、そうでなければ `名前: 値` の改行区切り（最初の `:` で分割、空白行と
`#` コメント行は無視）です。ヘッダー名はRFC 7230トークンで、予約名（Authorization等）は使えません。
値は秘密情報として扱われ、ログ・`settings.json`・エラーメッセージには含まれません。

設定ドロワーの「接続プロファイル」節では、現在のURL・APIベース・モデル・タイムゾーンと追加ヘッダー名だけを
名前付きプロファイルとして保存できます（名前はトリム後1〜64文字、同名保存は上書き）。プロファイル名を
クリックすると入力欄に読み込まれアクティブになり、「削除」で削除されます。プロファイルは従来の
トップレベルキーと並んで同じ `settings.json` に保存され、旧形式のファイルもそのまま読めます。
資格情報（トークン・APIキー・CF情報・ヘッダー値）が `settings.json` に書かれることはありません。

プロファイルごとに「OSの資格情報ストアに保存」トグルをONにした場合のみ、「プロファイル保存」でその
プロファイルの資格情報が `keyring` クレート経由でOSの資格情報ストア（Windows資格情報マネージャー /
macOSキーチェーン / Linux Secret Service）へ保存され、切替時に復元されます。OFF（既定）では従来どおり
資格情報はメモリ内にのみ保持されます。ストアにアクセスできない場合はプロファイルの非秘密部分だけが
保存され、「資格情報ストアにアクセスできません: …」と表示されます。

MCPの接続・認証エラーは、応答本文（HTMLページなど）をそのまま表示せず、
短い分かりやすいメッセージで示されます。MCPリクエストではHTTPリダイレクトを
辿らないため、`302` がそのまま観測できます。リダイレクト（典型例は
`Location` に `cloudflareaccess` または `cdn-cgi/access` を含む
Cloudflare Accessへのログインリダイレクト）や、200で返るHTMLの
ログインページでは
`Cloudflare Access の認証が必要です（CF-Access-Client-Id / Secret を確認してください）`
と表示されます。`401`/`403` では
`Splunk MCP の認証に失敗しました（トークンを確認してください）` と表示され、
応答に cf-access ヘッダなどのCloudflareの手掛かりがある場合は
`Cloudflare Access denied: …` と表示されます。DNS・接続・TLS・
タイムアウトなどの通信エラーでは、短い理由を添えた接続失敗メッセージが
表示されます。その他の場合は `MCP HTTP <status>` に、最大でも
短く1行に整形された断片（サニタイズ済み）が付くだけで、HTML本文が
含まれることは決してありません。エラーメッセージに設定済みの
資格情報が含まれることもありません。

### セキュリティとプライバシー

**アプリ外へ送られるものと送信先**

- **MCPクエリ**：検索を実行すると、SPLと時間窓が設定したMCPエンド
  ポイントURLへ、Bearerトークンを `Authorization` ヘッダに付けて
  送信されます。Cloudflare AccessのクライアントIDとシークレットの
  **両方**を設定した場合は `CF-Access-Client-Id` /
  `CF-Access-Client-Secret` ヘッダに付きます（どちらか一方だけの
  設定では、どちらのヘッダも送信されません）。本アプリは平文の
  `http://` を拒否しません。`http://`
  で送られたトークンは経路上の誰にでも見えるため、HTTPSエンドポイント
  を使ってください。
- **NL → SPL 生成**（自然言語フィールドを送信し、かつAPIキーが設定
  されている場合のみ）：指示文、現在のSPL、そして直近に取得した結果
  から作るスキーマ概要（フィールド名とその上位値、最大約30フィールド /
  2,400文字）が、設定したLLM APIベースURL（既定
  `https://api.openai.com/v1`）へ送信されます。フィールド値はログの
  内容（IPアドレス、パス、ユーザーエージェント文字列など）であり、
  機微な情報を含みえます。スキーマ概要は実データ取得後にのみ生成され、
  モック行が送られることはありません。ログが機微な場合はプライベート
  またはセルフホストのLLMエンドポイントを使うか、NLフィールドを
  使わないでください（SPL検索とローカルGrepはLLM無しで動作します）。
  なおスキーマ値はログ自体から来るため、攻撃者が制御する文字列
  （パス、ユーザーエージェント）がそのままプロンプトに含まれます。

**資格情報**

設定ドロワーに入力されたAPIキーとトークンは、現在のセッションの
メモリ内にのみ保持されます。ディスクへの書き込みは一切行わず、
ログにもエラー文にも含まれません。Cloudflare Accessのクライアント
IDとシークレットも同様の資格情報として扱われ（シークレット欄は
トークン欄と同様にマスク表示）、メモリ内にのみ保持され、ログ・
エラー文に含まれず、ディスクに保存されることもありません。
環境変数の資格情報
（`SPLUNK_GPUI_MCP_TOKEN`、`SPLUNK_GPUI_CF_ACCESS_CLIENT_ID`、
`SPLUNK_GPUI_CF_ACCESS_CLIENT_SECRET`、`SPLUNK_GPUI_API_KEY`）も同様にメモリに
読み込むだけです。OSの資格情報ストア連携は「設定」節で述べたプロファイルごとの任意トグル（既定OFF）のみで、
OFFの場合は資格情報がどこにも書き込まれません。ディスクに
書き込まれるのは「設定」節で述べた資格情報以外の `settings.json` のみで、
資格情報が保存されることはありません。

**推奨事項**

- MCPエンドポイントとLLM APIベースURLの両方にHTTPSを使ってください。
- MCPトークンには必要最小限の権限を与えてください。理想的には、
  インデックスや保存済み検索、KVストアを変更できない読み取り専用の
  Splunk ロールです。生成SPLは実行前に静的に検証されます
  （`@earliest`/`@latest` 記法と、`| head` の無い全期間集計を拒否）が、
  これはセキュリティ境界ではありません。境界はサーバ側の権限です。
- 実際に実行されたSPLはSPLバーに表示されるので、何が実行されたかを
  その場で確認できます。

### ライセンス

コードはMITライセンス（`LICENSE` 参照）です。`assets/` 配下の休憩画面の
絵と音楽（`break.png`、`break.m4a`）は CC0 1.0 でパブリックドメインに
供しています（`assets/CC0-1.0.txt` 参照）。

### ツールチェーン

`gpui` / `gpui_platform` は 0.3.0 に固定しています。gpui-macros 0.3 には
rustc 1.98+ が必要なため、`rust-toolchain.toml` で 1.100.1 に固定して
います（このプロジェクトのみ）。stable が十分新しくなったら固定を
外せます。

### テスト

```powershell
cargo test
```

GPUIのビュー状態遷移は `TestAppContext`（`#[gpui::test]`）で、
アダプタ・MCP応答解析・ページング判定・列生成・NL→SPLリトライループは
フィクスチャJSONによるユニットテストで検証します。合成マウス/キー
イベントによる外部操作テストは行いません。
