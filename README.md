<div align="center">

# ReflectScope

**Context-aware reflection mapper — finds where your input lands and which characters survive.**

[![build](https://github.com/BegdeBekir/ReflectScope/actions/workflows/build.yml/badge.svg)](https://github.com/BegdeBekir/ReflectScope/actions/workflows/build.yml)
[![release](https://img.shields.io/github/v/release/BegdeBekir/ReflectScope?label=release&color=orange)](https://github.com/BegdeBekir/ReflectScope/releases/latest)
![Burp Suite](https://img.shields.io/badge/Burp%20Suite-Montoya%20API-FF6633)
![Java](https://img.shields.io/badge/Java-17%2B-007396)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

[Features](#features) · [How it works](#how-it-works) · [Installation](#installation) · [Usage](#usage) · [Reported issues](#reported-issues) · [Build](#building-from-source)

</div>

---

ReflectScope injects a unique canary plus a probe of special characters into every parameter and tells you,
for each reflection, the **exact context** (HTML text, double/single/unquoted attribute, JavaScript string, template literal,
comment, `<style>`, JSON) and **which characters survive unencoded** — so you know immediately whether XSS is possible and which payload shape to use.

## Features

- **Context detection**: `HTML`, `ATTR_DQ`, `ATTR_SQ`, `ATTR_UNQUOTED`, `SCRIPT`, `SCRIPT_DQ`, `SCRIPT_SQ`, `TEMPLATE_LITERAL`, `COMMENT`, `STYLE`, `NON_HTML`.
- **Character survival** for `< > " ' \` `` ` `` `$ { } ( ) ;` and more, per reflection.
- **Exploitability assessment**: e.g. *attribute (") – quote survives → breakout possible*, *JS string – `'` encoded → no breakout*.
- **Passive recorder**: reflections of existing parameter values in in-scope Proxy traffic are listed automatically.
- **Active check per insertion point** and **context menu** that probes all parameters of a request at once.
- Each reflection is highlighted in the response viewer.
- **Stored (second-order) reflections** (new in 1.4): every canary ReflectScope sends is remembered. When one shows up in a response of a *different* endpoint — a comment shown on a wall, a profile name in an admin list — it is listed in the *Stored reflections* tab with where it was injected, where it appeared and the output context. Exploitable contexts are reported as **Stored cross-site scripting**. Works on Proxy traffic, any tool's in-scope responses and the passive scanner.
- **CRLF / response-header injection** (new in 1.2): when a value lands in a response header, ReflectScope tries `\r\n`, `\n`, `%0d%0a` and the Unicode `\u560d\u560a` trick and reports a new response header as **HTTP response header injection (High)**.
- **Reports & saved results** (new in 1.2.1): *Export report…* writes an HTML or Markdown report with the request/response evidence of every finding, and the results tables are saved in the Burp project file, so they are still there after a restart.

## Compared with similar extensions

Reflected Parameters lists values that appear in responses. ReflectScope goes one step further for each reflection:

- **The exact output context** (HTML, quoted / unquoted attribute, JS string, template literal, comment, CSS, URL …).
- **Which special characters survive** in that context and whether a breakout is possible — the answer to "is this exploitable?".
- **Stored (second-order) reflections**: canaries that reappear on other pages are traced back to where they were injected.
- **CRLF / response-header injection** when a value lands in a header.

## How it works

A random canary is wrapped around the probe characters (`canary<>"'`… `canary`). The response is searched for the
canary, separate reflection blocks are detected, and for each one a small HTML/JS state machine decides the context
(inside a tag? which attribute quote? inside `<script>` and which string delimiter?). The characters between the canaries show
what the application encodes.

## Installation

### Prebuilt JAR (recommended)

1. Download **`ReflectScope.jar`** from the [latest release](https://github.com/BegdeBekir/ReflectScope/releases/latest).
2. In Burp Suite open **Extensions → Installed → Add**.
3. Set **Extension type** to **Java**, select the downloaded JAR and click **Next**.
4. The extension loads without errors and a **ReflectScope** tab appears in Burp's main window.

### Requirements

- Burp Suite **Professional** or **Community Edition**, a recent release with the Montoya API (2025.x or newer recommended).
- No extra libraries — the JAR is self-contained. Burp's bundled Java runtime is used.

## Usage

- Right-click any request → **ReflectScope: probe reflections** — all parameters are probed and results appear in the tab.
- Enable **Record reflections from in-scope Proxy traffic** for a passive overview while browsing.
- After probing, keep browsing the pages where the data is displayed: second-order reflections appear in **Stored reflections** by themselves.
- Active scans include the ReflectScope check automatically.

## Settings

| Setting | Description |
|---|---|
| Record reflections from in-scope Proxy traffic | Passive recorder on/off |

Settings are stored with Burp's extension preferences and survive restarts.

## Reported issues

| Issue | Severity |
|---|---|
| Input reflected in response (ReflectScope) — with context and surviving characters | Info → Medium depending on exploitability |
| HTTP response header injection (CRLF) — ReflectScope | High |
| Stored cross-site scripting (ReflectScope) | High (Firm) |
| Stored input reflected in another response | Information |

Every issue includes a full description, remediation advice and highlighted request/response evidence.

## Burp Professional vs Community

| Capability | Professional | Community |
|---|:---:|:---:|
| ReflectScope tab and context-menu actions | ✅ | ✅ |
| Automatic analysis of Proxy traffic (records reflections and stored canaries) | ✅ | ✅ |
| Passive scan check (stored reflections) | ✅ | — |
| Active scan check (context-aware probes per insertion point) | ✅ | — |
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
compiles, runs the self-tests and writes `build/ReflectScope.jar`.

```bash
git clone https://github.com/BegdeBekir/ReflectScope.git
cd ReflectScope
./build.sh          # Linux, macOS, Git Bash
```

```powershell
.\build.ps1         # Windows PowerShell
```

### Maven / IntelliJ IDEA

The repository is a standard Maven project (`pom.xml`), so it opens directly in **IntelliJ IDEA**, Eclipse or VS Code:
*File → Open →* select the cloned folder. The Montoya API is a `provided` dependency — compiled against, never bundled.

```bash
mvn package         # compiles, runs the self-tests, writes target/ReflectScope.jar
mvn package -DskipTests
```

The Java package is `io.github.begdebekir.burp.reflectscope` (reverse-DNS of the author's GitHub Pages domain), so it never clashes with
other extensions loaded in the same Burp instance.

The detection logic lives in plain Java classes that are covered by `src/test/java/.../SelfTest.java`; the same tests run in
[GitHub Actions](https://github.com/BegdeBekir/ReflectScope/actions) on every push.

### Project layout

```
src/main/java/io/github/begdebekir/burp/reflectscope/    extension + detection logic
src/main/java/io/github/begdebekir/burp/common/   shared helpers (results table, issues, HTTP, similarity, JSON)
src/test/java/                               dependency-free self-tests
pom.xml                                      Maven build (IDE import, `mvn package`)
build.sh / build.ps1                         one-command build without Maven
```

## Part of the Burp extension arsenal

| Extension | What it does |
|---|---|
| [AuthGuard](https://github.com/BegdeBekir/AuthGuard) | Autorize-style IDOR / broken access control detection |
| [JWT-Forge](https://github.com/BegdeBekir/JWT-Forge) | JWT editor, cracker and automatic JWT attack scanner |
| [OAuth-Auditor](https://github.com/BegdeBekir/OAuth-Auditor) | OAuth 2.0 / OIDC misconfiguration and redirect_uri bypass tester |
| [ForbiddenBreaker](https://github.com/BegdeBekir/ForbiddenBreaker) | 401 / 403 access-restriction bypass tester |
| **ReflectScope** (this one) | Context-aware reflected input & XSS surface mapper |
| [TemplateTrap](https://github.com/BegdeBekir/TemplateTrap) | SSTI detection and template-engine fingerprinting |
| [SSRF-Hunter](https://github.com/BegdeBekir/SSRF-Hunter) | Out-of-band SSRF & open-redirect detection with Collaborator |
| [ParamPhantom](https://github.com/BegdeBekir/ParamPhantom) | Hidden parameter discovery & mass assignment |
| [HeaderHavoc](https://github.com/BegdeBekir/HeaderHavoc) | CORS misconfiguration & Host header injection scanner |
| [CachePoison-Probe](https://github.com/BegdeBekir/CachePoison-Probe) | Web cache poisoning & web cache deception |
| [RaceForge](https://github.com/BegdeBekir/RaceForge) | Race condition / TOCTOU tester (single-packet attack) |
| [GraphQL-Auditor](https://github.com/BegdeBekir/GraphQL-Auditor) | GraphQL security testing & schema explorer |
| [SecretSweep](https://github.com/BegdeBekir/SecretSweep) | Secrets, API keys & endpoint discovery in responses |
| [TakeoverWatch](https://github.com/BegdeBekir/TakeoverWatch) | Subdomain takeover detection (CNAME + fingerprints) |
| [UploadBreaker](https://github.com/BegdeBekir/UploadBreaker) | File upload restriction bypass & RCE confirmation |

## Legal disclaimer

This tool is intended **only for authorised security testing** — penetration tests, bug bounty programmes within their scope, CTFs and
your own applications. Sending attack traffic to systems you do not have explicit permission to test is illegal in most countries.
The author accepts no liability for misuse or damage caused by this software.

## License

[MIT](LICENSE) © Bekir Begde
