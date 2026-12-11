<div align="center">

# InputTrail

**Track where a submitted value surfaces across the application, and find stored XSS and CSV injection sinks on other pages.**

[![build](https://github.com/BegdeBekir/InputTrail/actions/workflows/build.yml/badge.svg)](https://github.com/BegdeBekir/InputTrail/actions/workflows/build.yml)
[![release](https://img.shields.io/github/v/release/BegdeBekir/InputTrail?label=release&color=orange)](https://github.com/BegdeBekir/InputTrail/releases/latest)
![Burp Suite](https://img.shields.io/badge/Burp%20Suite-Montoya%20API-FF6633)
![Java](https://img.shields.io/badge/Java-17%2B-007396)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

[Features](#features) · [How it works](#how-it-works) · [Installation](#installation) · [Usage](#usage) · [Reported issues](#reported-issues) · [Build](#building-from-source)

</div>

---

InputTrail follows a submitted value **after** the request that wrote it. It writes a unique marker into an
input you choose, then searches every later in-scope response (any endpoint, any tool) for that marker. Wherever the
marker surfaces in a response whose own request did not carry it, InputTrail records a **sink**: the value was stored
and is rendered elsewhere. That could be another page, an admin view, a JSON API or a CSV export. Each sink is
classified by **output context** and by **who sees it**. An optional inert character probe then shows whether a
**stored (second-order) XSS** or **CSV / formula injection** path exists. A check that only looks at the immediate
response misses these.

## Features

- **Source → sink map**: every tracked input with every page where it resurfaces, as a results table and a trail tree.
- **Output context at each sink**: HTML body, HTML attribute (double, single or unquoted, with the attribute name), JavaScript code / string / template literal, HTML comment, `<style>`, JSON value, CSV / spreadsheet cell (with the column name) and HTTP response header.
- **Who sees it**: the same session, another session (e.g. an administrator) or no credentials, with admin pages flagged.
- **Exploitability, proven with an inert probe** (opt-in): a second marker separated by single characters (`= < > " ' ` \ / ( ) { } $ ; -`), with no script, tag name or event handler. It shows which breakout characters survive at the sink and whether a value can start a spreadsheet cell with `=`.
- **Precise verdicts**: **STORED XSS**, **POSSIBLE STORED XSS** (e.g. inside `href`), **CSV INJECTION**; escaped or neutralised sinks are listed but never reported, and responses whose own request carries the marker (plain reflections) are ignored.
- **Finds sinks without extra clicks**: passive matching on Proxy / Repeater traffic, an automatic re-fetch of the Referer page, and an explicit **site-map re-check** that skips logout / delete-like URLs.
- Burp scanner issues for findings, with the marked request, the probe and the sink as evidence. HTML / Markdown report export. Tracked inputs and results are saved in the project.

## Compared with similar extensions

Reflected Parameters and Reflector list the parameters whose values are **reflected in the immediate response** to the same request. InputTrail does not do that. It follows a value **after** it is stored:

- It finds where an input **resurfaces in other responses**: other pages, admin views seen by another session, JSON APIs, CSV exports and response headers. It ignores plain reflections.
- It classifies the **output context at each sink**, including CSV / spreadsheet cells and headers. It shows **who sees** the sink.
- It proves exploitability with an **inert probe**, without sending script, so it can report **stored XSS** and **CSV / formula injection** that an immediate-reflection check cannot see.

## How it works

1. **Seed**: choose **InputTrail: track this input** on a request. InputTrail replays it once with a unique marker (`itr…`) in the chosen parameter, and once more with the probe if that is enabled.
2. **Discover**: every later in-scope response is searched for live markers. A marker in a response whose own request did not carry it is a sink.
3. **Classify**: the context at the marker and the characters that survived decide the verdict.

| Verdict | Meaning |
|---|---|
| **STORED XSS** | The value is rendered on another page in an HTML / JS context and the characters needed to break out survive. |
| **POSSIBLE STORED XSS** | Rendered in a dangerous attribute (`href`, `src`, `on*`…) or an unquoted attribute without a full breakout. |
| **CSV INJECTION** | A value beginning with `=` starts a cell of a CSV / spreadsheet export unneutralised. |
| **SINK (characters untested)** | The value surfaces here; enable the probe to test it. |
| **SINK (encoded / neutralised)** | The value surfaces but is escaped / the formula trigger is neutralised. |
| **SINK (no breakout context)** | JSON, plain text or header sinks, listed for manual review. |

## Installation

### Prebuilt JAR (recommended)

1. Download **`InputTrail.jar`** from the [latest release](https://github.com/BegdeBekir/InputTrail/releases/latest).
2. In Burp Suite open **Extensions → Installed → Add**.
3. Set **Extension type** to **Java**, select the downloaded JAR and click **Next**.
4. The extension loads without errors and a **InputTrail** tab appears in Burp's main window.

### Requirements

- Burp Suite **Professional** or **Community Edition**, a recent release with the Montoya API (2025.x or newer recommended).
- No extra libraries — the JAR is self-contained. Burp's bundled Java runtime is used.

## Usage

1. Right-click a request that submits a value (a comment, profile, ticket, upload metadata…) → **InputTrail: track this input** → one parameter or **track all parameters**. CSRF tokens and passwords are skipped by default.
2. To get a verdict rather than only a location, first tick **Send an inert character probe** in the InputTrail tab.
3. Browse the application through Burp, including as another user or an administrator, and open its exports. Or click **Re-check the site map now**, or right-click pages → **InputTrail: re-check this page for markers**.
4. Read the **Sinks** tab: red rows are findings, yellow rows are untested sinks. The **Trail** tab shows each input with all its sinks, and the evidence tabs show the marked request, the probe and the sink response.

## Settings

- **Send an inert character probe** (off by default): one extra request per tracked input carrying `=` and single characters around a second marker; needed for STORED XSS / CSV INJECTION verdicts.
- **Automatically track in-scope Proxy form submissions** (off by default): each in-scope POST/PUT/PATCH endpoint is replayed once with markers, up to the **auto-track limit**.
- **Re-fetch the Referer page after tracking**, **Only scan in-scope responses**, **Report findings as Burp issues**.
- **Never mark parameters matching**: regular expression of parameter names (CSRF tokens, passwords, OTPs…).
- **Delay between requests (ms)** and **site-map re-check limit (pages)**.

Scanner issues need Burp Suite Professional; everything else works in Community.

Settings are stored with Burp's extension preferences and survive restarts.

## Reported issues

Stored/second-order reflection (possible stored XSS) (High / Medium): a tracked input is rendered on another page in an HTML or JavaScript context where its breakout characters survive.
CSV/formula injection sink (Medium): a tracked input starts a cell of a CSV / spreadsheet export and a leading `=` is not neutralised.

Every issue includes a full description, remediation advice and highlighted request/response evidence.

## Burp Professional vs Community

| Capability | Professional | Community |
|---|:---:|:---:|
| InputTrail tab and context-menu actions | ✅ | ✅ |
| Issues in the Dashboard / Target tab | ✅ | — |

Every results table has **Export report…** (an HTML or Markdown report with the request/response evidence of each finding) and *Export CSV*. Results are also saved in the Burp project file and restored when Burp or the extension restarts (Community edition only has temporary projects, so export a report to keep them).

## Security and performance

- **Burp networking only**: every request goes through Burp (upstream proxies, session handling rules and scope apply).
- **No work on Burp's UI or HTTP threads**: network activity runs in background workers that stop when the extension is unloaded.
- **Large projects**: evidence is kept in Burp temporary files, site-map walks are limited to the target scope.
- **Hostile targets**: values from HTTP traffic are never rendered as HTML in the extension's UI, issues or reports.
- **Offline**: no online service is needed; everything ships in the JAR.

## Building from source

Requires a JDK **17 or newer** (`javac`, `jar` on `PATH`). Nothing else: the build script downloads the Montoya API from Maven Central,
compiles, runs the self-tests and writes `build/InputTrail.jar`.

```bash
git clone https://github.com/BegdeBekir/InputTrail.git
cd InputTrail
./build.sh          # Linux, macOS, Git Bash
```

```powershell
.\build.ps1         # Windows PowerShell
```

### Maven / IntelliJ IDEA

The repository is a standard Maven project (`pom.xml`), so it opens directly in **IntelliJ IDEA**, Eclipse or VS Code:
*File → Open →* select the cloned folder. The Montoya API is a `provided` dependency — compiled against, never bundled.

```bash
mvn package         # compiles, runs the self-tests, writes target/InputTrail.jar
mvn package -DskipTests
```

The Java package is `io.github.begdebekir.burp.inputtrail` (reverse-DNS of the author's GitHub Pages domain), so it never clashes with
other extensions loaded in the same Burp instance.

The detection logic lives in plain Java classes that are covered by `src/test/java/.../SelfTest.java`; the same tests run in
[GitHub Actions](https://github.com/BegdeBekir/InputTrail/actions) on every push.

### Project layout

```
src/main/java/io/github/begdebekir/burp/inputtrail/    extension + detection logic
src/main/java/io/github/begdebekir/burp/common/   shared helpers (results table, issues, HTTP, similarity, JSON)
src/test/java/                               dependency-free self-tests
pom.xml                                      Maven build (IDE import, `mvn package`)
build.sh / build.ps1                         one-command build without Maven
```

## Part of the Burp extension arsenal

| Extension | What it does |
|---|---|
| [WriteProof](https://github.com/BegdeBekir/WriteProof) | Verify broken access control on writes (POST/PUT/PATCH/DELETE) by reading the resource back |
| [SessionLifecycle](https://github.com/BegdeBekir/SessionLifecycle) | Verify sessions/tokens die on logout, password change, expiry, fixation and refresh reuse |
| [ScopeMatrix](https://github.com/BegdeBekir/ScopeMatrix) | Test if an API enforces OAuth token scope, audience, client and expiry (token × endpoint) |
| [ForbiddenMapper](https://github.com/BegdeBekir/ForbiddenMapper) | Map the content behind a 401/403 and find children where access control is not enforced |
| **InputTrail** (this one) | Map where an input resurfaces across the app: stored XSS and CSV injection sinks |
| [TemplateTrap](https://github.com/BegdeBekir/TemplateTrap) | SSTI detection and template-engine fingerprinting |
| [SSRF-Pivot](https://github.com/BegdeBekir/SSRF-Pivot) | Map what a confirmed SSRF can reach and test whether its URL filter is consistent |
| [PropertyScope](https://github.com/BegdeBekir/PropertyScope) | Find over-exposed and mass-assignable JSON object properties (OWASP API3:2023) |
| [ResetPoison](https://github.com/BegdeBekir/ResetPoison) | Prove password-reset link poisoning with Burp Collaborator, one host input at a time |
| [CacheKey-Mapper](https://github.com/BegdeBekir/CacheKey-Mapper) | Map what a web cache keys on: params, query, path case, slash, Host port, headers, TTL |
| [RaceForge](https://github.com/BegdeBekir/RaceForge) | Find race candidates, confirm races by state read-back, test attempt-limit bypass races |
| [GraphQL-AccessMatrix](https://github.com/BegdeBekir/GraphQL-AccessMatrix) | Role-based access-control matrix for GraphQL operations, fields and Relay objects |
| [ChunkHunter](https://github.com/BegdeBekir/ChunkHunter) | Find and read the SPA JavaScript chunks your browser never loaded (webpack, Vite, Next.js) |
| [TakeoverWatch](https://github.com/BegdeBekir/TakeoverWatch) | Subdomain takeover detection (CNAME + fingerprints) |
| [UploadExposure](https://github.com/BegdeBekir/UploadExposure) | Audit stored uploads: access control, predictable names, headers, EXIF, signed URLs |

## Legal disclaimer

This tool is intended **only for authorised security testing** — penetration tests, bug bounty programmes within their scope, CTFs and
your own applications. Sending attack traffic to systems you do not have explicit permission to test is illegal in most countries.
The author accepts no liability for misuse or damage caused by this software.

## License

[MIT](LICENSE) © Bekir Begde
