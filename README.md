<div align="center">

<img src="icon/wordmark.svg" alt="Open Suite" height="56">

<p>A free and open-source alternative to Burp Suite, built on the trusted OWASP ZAP engine.</p>

<p>
<a href="https://github.com/JoyGhoshs/open-suite/releases/latest/download/opensuite-x86_64.appimage"><img src="https://img.shields.io/badge/Download-AppImage%20for%20Linux-EC673A?style=for-the-badge&labelColor=414143&logo=linux&logoColor=white" alt="Download the latest AppImage for Linux"></a>
&nbsp;
<a href="https://github.com/JoyGhoshs/open-suite/releases/latest/download/opensuite-macos-arm64.dmg"><img src="https://img.shields.io/badge/Download-Mac%20(Apple%20Silicon)-EC673A?style=for-the-badge&labelColor=414143&logo=apple&logoColor=white" alt="Download the latest disk image for Apple Silicon Macs"></a>
&nbsp;
<a href="https://github.com/JoyGhoshs/open-suite/releases/latest/download/opensuite-windows-x64.zip"><img src="https://img.shields.io/badge/Download-Windows-EC673A?style=for-the-badge&labelColor=414143&logo=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2CPHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCIgZmlsbD0id2hpdGUiPjxwYXRoIGQ9Ik0xIDFoMTAuNXYxMC41SDF6TTEyLjUgMUgyM3YxMC41SDEyLjV6TTEgMTIuNWgxMC41VjIzSDF6TTEyLjUgMTIuNUgyM1YyM0gxMi41eiIvPjwvc3ZnPg%3D%3D" alt="Download the latest zip for 64-bit Windows"></a>
&nbsp;
<a href="https://github.com/JoyGhoshs/open-suite/releases/latest"><img src="https://img.shields.io/badge/All%20releases-414143?style=for-the-badge&logo=github&logoColor=white" alt="All releases"></a>
&nbsp;
<a href="https://github.com/JoyGhoshs/open-suite/stargazers"><img src="https://img.shields.io/github/stars/JoyGhoshs/open-suite?style=for-the-badge&logo=github&logoColor=white&label=Star&labelColor=414143&color=EC673A" alt="Star on GitHub"></a>
&nbsp;
<a href="LICENSE"><img src="https://img.shields.io/badge/Licence-AGPL--3.0-414143?style=for-the-badge" alt="Licence: GNU AGPL v3.0"></a>
</p>

</div>

Download and run it:

```sh
f=opensuite-x86_64.appimage \
  && wget https://github.com/JoyGhoshs/open-suite/releases/latest/download/$f \
  && chmod +x $f \
  && ./$f
```

<div align="center">

<a href="docs/images/dashboard.png"><img src="docs/images/dashboard.png" width="100%" alt="Open Suite dashboard with a crawl and audit finished, its card showing issues by severity, and the live table of the most serious vulnerabilities found"></a>

<p><sub>The Dashboard after a scan: the crawl's locations and requests, the audit's findings by severity, and the most serious vulnerabilities as they were confirmed.</sub></p>

</div>

---

## OpenSuite Fork

This is a fork of Open Suite, kept in step with upstream and extended with a second,
independent scan engine, a real way to reduce false positives, and a built-in login
recorder the scan wizard can replay. Everything upstream does, this fork still does;
what follows is what it adds.

- **A second, native active-scan engine alongside ZAP and nuclei.** Every scan can run
  all three engines together, each contributing its own findings, rather than ZAP
  alone. `Settings > Scanner` shows which engines are installed, and a scan that
  cannot reach nuclei says so in the task log instead of silently skipping it.
- **False positives, reduced by control probes, not guesses.** The native engine's
  SQL-error, blind-SQLi and reflected-XSS checks each run a second, deliberately
  harmless probe alongside the real one; a finding is only reported when the
  suspicious behaviour appears with the real payload and not with the control. An
  open-redirect check only tries parameter names a real redirect carrier would use
  (gf-patterns-derived), instead of firing on every parameter that happens to echo a
  URL.
- **Every finding says which engine found it.** A coloured, lettered badge (Z for
  ZAP, N for nuclei, O for Open Suite's own engine) sits beside each row in the
  Issues table, with a tooltip naming the engine, so a finding can be weighed against
  how that engine tends to perform rather than taken on faith.
- **Scan tiers that also scale nuclei and the native engine.** Lightweight through
  Deep already controlled ZAP's attack strength; they now also set nuclei's
  `-severity` filter and how many payload styles the native engine's multi-style
  checks try, so every engine gets harder to satisfy at the same tier, together.
- **The OpenSuite session recorder.** Record a login once by browsing it in Open
  Suite's own browser - every request it takes, including a multi-step or
  multi-factor flow, is captured as a replayable macro. The New Scan wizard's
  Application login step can use a recorded login directly, alongside the existing
  browser-session and username/password options; **Test login** replays it and plays
  the flow back in the browser itself, page by page, so you watch it work rather than
  take a status message's word for it. While recording, a password submission
  followed by a new session cookie is recognised automatically, with a prompt asking
  whether to save and close the recording, so stopping it is no longer something to
  remember to do by hand.
- **Continuous task logging.** A long crawl or audit used to go quiet for stretches
  with no sign anything was still happening; every engine now logs its progress
  continuously, host by host and request by request, the way ZAP's own audit log
  always did.
- **A native Windows dev build with no Git Bash or WSL.** `build.bat` compiles a dev
  jar in plain `cmd.exe`, alongside the existing `build.sh`.
- **A one-click release workflow.** `.github/workflows/release.yml` drafts a
  release, builds and end-to-end tests the Windows, Linux and macOS packages in
  parallel, and only publishes it once every platform's build has passed its own
  test - run entirely from the Actions tab, with nothing to run locally.

## Free and open source

Open Suite is free and open source software, released under the GNU AGPL v3.0 with
no licence gate on anything. We stand with the organisations that make free and
open source software possible - if Open Suite is useful to you, consider supporting them.

<p align="center">
<a href="https://www.fsf.org/"><img src="docs/images/orgs/fsf.png" height="32" alt="Free Software Foundation"></a>
&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;
<a href="https://opensource.org/"><img src="docs/images/orgs/osi.svg" height="44" alt="Open Source Initiative"></a>
&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;
<a href="https://sfconservancy.org/"><img src="docs/images/orgs/sfc.svg" height="40" alt="Software Freedom Conservancy"></a>
&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;
<a href="https://fsfe.org/"><img src="docs/images/orgs/fsfe.svg" height="44" alt="Free Software Foundation Europe"></a>
&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;
<a href="https://www.eff.org/"><img src="docs/images/orgs/eff.svg" height="32" alt="Electronic Frontier Foundation"></a>
</p>

---

## Why we built it

The most capable intercepting proxies, such as Burp Suite, are commercial and
closed, with their most useful features behind a paid licence. OWASP ZAP is a
powerful open engine, but its interface is unfamiliar to the many testers who work
proxy-first. Open Suite brings the two together: a familiar Burp-style workflow on
top of the trusted OWASP ZAP detection engine, open and familiar to anyone who has
worked with an intercepting proxy before.

It is a complete testing workspace that anyone can run, inspect and extend, with no
licence gate on its core capabilities, built to be improved by the people who use
it rather than steered by a single vendor's roadmap.

## What it is

A proxy-first workspace for web application testing. Capture, inspect, replay and
tamper with the traffic between a browser and a web application. Map an
application's attack surface, and drive repeatable manual and automated testing
from one window: interception, HTTP history, a target site map and scope, a request
toolset, an out-of-band collaborator, and a complete log of everything that runs.

It is built for penetration testers, bug bounty hunters, AppSec engineers and
students who want a professional intercepting-proxy workflow without a commercial
licence.

## See it in action

<table>
<tr>
<td width="50%" valign="top">
<a href="docs/images/target.png"><img src="docs/images/target.png" alt="Target tab: site map tree, request list, and the issues found with a full advisory for a reflected cross-site scripting finding"></a>
<br><sub><b>Target</b><br>Site map with a padlock per host (open for http, closed for https), out-of-scope hosts greyed, and every issue found with the advisory, request and response beside it.</sub>
</td>
<td width="50%" valign="top">
<a href="docs/images/logger.png"><img src="docs/images/logger.png" alt="Logger tab with a filterable table of every request made by the crawl, with request and response viewers below"></a>
<br><sub><b>Logger</b><br>A complete, filterable record of every request Open Suite and the scan engine make, newest first and tagged by the tool that sent it.</sub>
</td>
</tr>
</table>

More screenshots are on the
[project site](https://scottsturrock.github.io/open-suite/#screenshots).

## Help build Open Suite

Open Suite is a community project and contributions are welcome. If you can fix a
bug, patch a rough edge, sharpen the UI, add a feature or improve the docs, your
contribution is wanted. You do not need permission to improve it.

- Every change is reviewed, merged and **credited** to its author.
- One-line fixes are as welcome as whole new features.
- Bug reports and concrete ideas help too.
- Found a security problem in Open Suite itself? [SECURITY.md](SECURITY.md)
  explains how to report it privately.

If Open Suite is useful to you, star the repository (button at the top) and
share it. See [CONTRIBUTING.md](CONTRIBUTING.md) to get started, then open an issue or
a pull request.

## Roadmap

Open Suite is built in the open, and so is its to-do list. Every feature that is
laid out in the interface but not finished behind it yet is in
**[ROADMAP.md](ROADMAP.md)**, each with a stable reference code such as
`OT-EXT-SCANCHECK`. The list is short: the tools themselves are built, and what
remains is mostly in Extensions. The **Discover > Roadmap** tab shows the same
list inside the app.

Pick an item, quote its code in your pull request, and it is merged with full
credit. To discuss a feature or ask for it to be prioritised, open an issue.

## Agent

Open **Agent** for a testing agent that plans a task, uses Open Suite's own tools,
and asks before it acts. Tasks are on the left; the selected task's conversation is
on the right, with the agent's plan, each tool call (expand **Details** for the
arguments and result), and any approval request shown inline. Write a task at the
bottom and press **Send** or Ctrl+Enter. Start a prompt with `/goal`, or tick
**Goal mode**, and the agent keeps working until the goal is met or it is blocked
(up to 60 tool calls instead of 24). Up to three tasks can run at once. Tasks stay in
memory for the current app session.

**Attach** adds history entries or findings to a task as context, and **Send to
agent** in any tool's context menu opens a new task with that request and response
attached. Choose **Settings** for the model and for the **Permissions** page.

What the agent can do:

- Read: finding counts, findings and detail, hosts, HTTP history (filtered, paged,
  searchable), the site map, scan tasks, the project scope, alerts, and attached
  messages. Compare two responses, and encode, decode or hash text locally.
- Active testing: `send_request` sends one HTTP request and `start_scan` starts an
  Open Suite crawl or audit. Both are refused for any URL outside the project scope,
  and refused for every URL while the scope is empty. Requests it sends are recorded
  in history with the source `agent` and use the session handling rules.
- Change the project: `create_finding` records a finding with evidence from a
  captured exchange, `update_finding` marks false positives and sets comments,
  `add_note` annotates history, `send_to_repeater` opens an entry in Repeater.
- Local files: reports and snapshots in the `agent-workspace` directory. Existing
  files are never overwritten.

**Autonomy** sets how calls are approved. **Auto** runs read tools on its own and
asks before anything that writes, changes the project or contacts a target. **HITL**
asks before every call. **Autonomous** asks for nothing; the scope still applies.
On the **Permissions** page each tool can be set to **Off** (the model is not told
it exists), **Ask** or **Allow**. An approval card also offers **Allow tool for this
session**. **Stop** cancels the task but cannot undo completed calls or recall sent
data.

The model endpoint can be OpenAI Chat Completions or Anthropic Messages compatible.
Remote endpoints require HTTPS; loopback HTTP is supported. Use a model that supports
function calling, or choose **Send counts** for a text-only triage suggestion that
sends only the four severity counts. **Save settings** keeps the endpoint, model,
autonomy and permissions, but not the key.

A task asks before it first sends anything to an endpoint. Tool results go to the
model, so they can include finding details, captured requests and responses, and
target responses. Do not use an endpoint you do not trust with that data, and do not
paste secrets into a task. Tool results are treated as untrusted data and cannot
widen the scope or change the rules the agent works under.

## Template Catalog

Open **Template Catalog** and choose a local folder containing Nuclei-style
YAML templates. Search by ID, name, or tag, and sort by severity or another column.
**Refresh** reuses cached metadata for unchanged templates. Unsupported or invalid
files are skipped with an indexing warning. This tab does not download or execute
any templates, contact targets, or require the Nuclei binary.

## MCP server and client

Open the **MCP** tab and choose **Start MCP server**. Open Suite starts an MCP
Streamable HTTP server bound only to `127.0.0.1`; it is stopped by default. Set a
port, or leave 0 for a free one. Any MCP client can connect and use the same tools
as the Agent tab, including the ones that send requests, start scans and record
findings. The built-in client can connect to the server to check it end to end.

Choose **Copy client config** for VS Code (`mcp.json`), a Claude Code command, or
generic JSON. Each contains the endpoint and a temporary bearer token. The token
exists only in Open Suite's memory and rotates when the server restarts, but
pasting the copied configuration into a file writes the token to disk. Do not
commit it, and copy it again after a restart. Stop the server when it is not in use.

The **Permissions** page sets each tool to **Off**, **Ask** or **Allow**, and it
applies to calls already connected. **HITL** is the default and asks before each
call. **Auto** runs `get_triage_summary` without a prompt but asks before returning
project or workspace details, writing, changing the project or contacting a target.
**Autonomous** asks for nothing. Tools that are Off are not listed to the client.
Requests outside the project scope are always refused, whatever the permissions say.
The **Activity** page lists every call. Bad arguments come back as a tool error with
the reason, so a client can correct itself. Use only trusted clients: they can read
sensitive project data and, when allowed, send traffic to in-scope targets.

For disconnected clients, **Project > Export triage summary…** still saves a
counts-only JSON snapshot. The separate stdio mode can expose that snapshot:

```text
java -jar opensuite.jar --triage-mcp triage-summary.json
```

## Scanning and detection

Point Open Suite at a target and it crawls the application, maps what it finds, and
audits it for real vulnerabilities: injection, cross-site scripting, broken access
control, information disclosure, misconfiguration and more. Findings land in a
clear issue view with the request, response and the matched evidence highlighted,
ready to triage or hand straight to a developer. The detection is built on the
proven OWASP ZAP engine, so what Open Suite reports holds up.

Choose how hard a scan digs with a scan configuration: Lightweight, Fast,
Balanced or Deep. Every tier tests the same ground, so they differ only in how
far the crawl reaches and how hard the audit probes, never in what gets checked.
For full control there is a Custom configuration with its own settings screen,
exposing crawl depth, attack strength, the input points tested and more.

Most of an application sits behind its login, so a scan can stay logged in. Use
the session your browser already has, or give the scan a login of its own. To
know when the session has ended, add a session check: pick a request, highlight
text in its real response that is only there while logged in, and verify it. The
scan then treats the session as valid for as long as that text comes back, pauses
the moment it does not, logs in again and carries on. Logout links are left
alone, and every one of these safeguards can be switched off.

A scan is never a black box. The live crawl view shows the page the scan's
browser has open and a running history of its requests. The audit items table
lists every address being audited with how many of the scan's rules have been
run on it, its findings and its requests, and a paused scan sends nothing at all.

Give a scan several sites and it stays one task. Every site is crawled from the
start and listed in the task's summary with its own status, locations, requests and
findings, and the sites are audited side by side. One box narrows every tab to a
single site, a right-click skips a site, an address entered twice is scanned once,
and the report lists the findings site by site.

## Highlights

- **Proxy-first by design** - intercept, replay and edit live traffic, with the whole toolset one click away.
- **Detection that stands up** - crawl and audit with the proven OWASP ZAP engine, so the findings hold up.
- **Everything in one window** - repeater, intruder, sequencer, decoder, comparer, collaborator and a full logger.
- **One self-contained file** - every release is one download per system (a Linux AppImage, a Mac disk image, a Windows zip) with its own runtime, the scan engine and the testing browser built in; download it and run it.
- **Open and hackable** - AGPL v3.0: read it, change it, extend it, with no gate on its core capabilities.
- **Guided from the start** - open or create a project at launch, then drive crawl-and-audit scans through a step-by-step wizard.
- **Scans that stay logged in** - scan with your browser's session or a login of the scan's own, and mark text in a real response as the proof of being logged in; when it stops coming back the scan pauses, logs in again and resumes.
- **A scan you can watch** - see the page the crawl has open, the requests it is sending, and for each address under audit how many rules have been run on it.
- **Scan configurations that fit the job** - pick a tier from Lightweight to Deep, build a Custom scan with full control over crawl depth, attack strength and the inputs tested, and save it to the configuration library for next time.
- **Projects that open in seconds** - a saved project with tens of thousands of requests loads in a few seconds without freezing the window.
- **Projects that stay small** - the crawl, your own traffic and every finding are kept in full; the audit's thousands of probe requests are kept as headers only, so a scan-heavy project is a fraction of the size. Save a copy with in-scope items only to shrink it further, and see where the bytes go under Project > Project size.
- **Scope that keeps the noise out** - add a host or a path to scope from the site map, and the proxy offers to stop recording everything else; the site map and history filters hide out-of-scope, not-found and static content the way you would expect, and a scan crawls and attacks only what the scope covers.
- **Newest first, everywhere** - every history in the suite, from the proxy and the Logger to Intruder results and Collaborator interactions, lists the latest entry at the top, so what just happened is always in view.
- **One Settings dialog** - every tool's settings in one place, reachable from the gear in the top bar or from the tool itself.
- **Built to be improved** - shaped by the people who use it, with every contribution credited and a public [roadmap](ROADMAP.md).

## The toolset

| Tool | What it does |
|------|--------------|
| **Dashboard** | Live tasks, issues and event log; start a scan from the guided wizard, choosing a configuration from Lightweight to Deep or a Custom one |
| **Target** | Site map tree with a padlock per host, a full filter, and the suite-wide scope (URL prefixes, or regex rules) that governs every tool and binds the scan engine |
| **Proxy** | Intercept, filtered HTTP history, WebSocket capture, HTTP and WebSocket match and replace, per-host certificate authority |
| **Scanner** | Crawl and audit a target, or audit a single request from any history. Scans stay logged in with your browser's session or a login of their own, sent on the scanner's requests only, and watch the session with checks you verify against the application. A live view shows the crawl as it runs, and the audit items table shows the rules run on each address. Configure the engine's active and passive rules (enable, disable, threshold) |
| **Logger** | A complete record of every request Open Suite and the engine make |
| **Intruder** | Four attack types with payload sets and processing |
| **Repeater** | Edit and reissue a request, one numbered tab at a time |
| **Collaborator** | Out-of-band interaction capture for blind vulnerabilities |
| **Organizer** | Stash and annotate interesting requests for later |
| **Sequencer** | Token randomness analysis with entropy tests |
| **Decoder / Comparer** | Chained encode/decode/hash transforms, and item diffs |
| **Extensions** | Load a Java extension from a jar, or a Python or Ruby one with your own copy of Jython or JRuby, and run it as a tool, browse and install the engine's add-ons, read the module API, and keep a library of scripts and custom scan checks; running scripts is on the roadmap |
| **Discover** | A getting-started guide and the live roadmap |

Right-click any request or response to send it between tools. Settings for every
tool live in one Settings dialog (the gear in the top bar), including session
handling rules, the testing browser and the scan configuration library.

Open or create a project when Open Suite starts, kick off a crawl-and-audit scan
through a step-by-step wizard, and let in-scope proxy traffic be passively
audited as you browse.

## Get started

Download the one file and run it. There is nothing to install: the AppImage
carries its own Java runtime, the scan engine and the testing browser inside it.

**[Download the latest AppImage](https://github.com/JoyGhoshs/open-suite/releases/latest/download/opensuite-x86_64.appimage)** - this link always points at the newest release.

Linux does not let a freshly downloaded file run until you allow it, so the
first time you need to mark it runnable. The quickest way, no terminal needed:

1. Right-click the downloaded **opensuite-x86_64.appimage** and choose **Properties**.
2. On the **Permissions** tab, tick **Allow executing file as a program**.
3. Close, then **double-click** the file to launch Open Suite.

Prefer the terminal? One command does the same:

```sh
f=opensuite-x86_64.appimage \
  && wget https://github.com/JoyGhoshs/open-suite/releases/latest/download/$f \
  && chmod +x $f \
  && ./$f
```

The download is complete: the Java runtime, the scan engine and the testing
browser are inside the file and set themselves up on first use. Every Linux release is
this one AppImage, so nothing ships with parts missing and nothing is fetched
later.

### macOS (Apple Silicon)

**[Download the latest Mac disk image](https://github.com/JoyGhoshs/open-suite/releases/latest/download/opensuite-macos-arm64.dmg)**
(macOS 12 or later, Apple Silicon). Open it and drag **Open Suite** to
Applications. Like the AppImage it carries its own Java runtime, the scan
engine and the browser.

The app is signed but not notarised by Apple, so macOS refuses the first start
once. Open **System Settings > Privacy & Security**, click **Open Anyway** beside
the note about Open Suite, and confirm; it starts normally from then on.

On a Mac, Cmd does what Ctrl does in every shortcut, and the menus sit in the
window under the system title bar (Settings > User interface > Display can merge
them into Open Suite's own title bar instead).

The Mac version is new. If something does not work on your Mac, please
[open an issue](https://github.com/JoyGhoshs/open-suite/issues) and say which
Mac and macOS version you have.

### Windows (64-bit)

**[Download the latest Windows zip](https://github.com/JoyGhoshs/open-suite/releases/latest/download/opensuite-windows-x64.zip)**
(Windows 10 or 11, 64-bit). Unpack it anywhere and run **OpenSuite.exe** in the
**OpenSuite** folder. Nothing is installed: like the AppImage it carries its own
Java runtime, the scan engine and the browser, and it runs from wherever the
folder is.

The program is not signed, so Windows SmartScreen asks once before the first
start. Click **More info**, then **Run anyway**; it starts normally from then on.

The Windows version is new. If something does not work on your machine, please
[open an issue](https://github.com/JoyGhoshs/open-suite/issues) and say which
Windows version you have.

The fastest way to test a target is the built-in browser: on the **Proxy** tab
click **open browser**. It launches a bundled Chromium in an isolated profile,
already routed through the proxy and already trusting Open Suite's certificate
authority, so there is nothing to configure and no certificate to install.

## Build from source

```
./build.sh      # compile src/ into a lean dev jar (uses an engine already on disk)
./test.sh       # run the test suite
./run.sh        # launch the dev build
```

On Windows, `build.bat` does the same in plain `cmd.exe`, with no Git Bash or WSL
needed (just a JDK on `PATH`, or `jdk/` fetched by `fetch-jdk.sh` in Git Bash first).

`./install-desktop.sh` adds a menu entry for your development build, so it sits
in your applications list beside the AppImage. No root needed; pass `--system`
to install it for all users instead.

Releasing is a maintainer job, described in
[MAINTAINING.md](MAINTAINING.md): `./release.sh` builds the self-contained
release jar, `./package-appimage.sh` packs the AppImage that is published, and
`./package-macos.sh` builds the Mac disk image (on an Apple Silicon Mac, or by
hand with the macOS app workflow), and `./package-windows.sh` builds the Windows
zip (in Git Bash on Windows, or by hand with the Windows app workflow). The
**Release** GitHub Actions workflow runs all three builds and their end-to-end
tests in parallel and publishes one release with every asset attached, once every
build has passed its own test.

The only compiled-in dependencies are BouncyCastle (the proxy CA) and a Brotli
decoder. The scan engine, testing browser and a portable JDK are fetched on
demand by `./fetch-zap.sh`, `./fetch-browser.sh` and `./fetch-jdk.sh`; bundled
versions are pinned in `tools/versions`. The portable JDK (Eclipse Temurin, built
on an old glibc) is what lets the AppImage run across distributions rather than
only on the build host. See `DEPENDENCIES.md`.

## FAQ

**Is there a free, open-source alternative to Burp Suite?**
Yes. Open Suite gives you the intercepting-proxy workflow Burp users know, with Proxy,
Repeater, Intruder, Collaborator, Sequencer, Decoder and Comparer, under the AGPL-3.0
with no paid tier and no feature gate.

**What is the difference between Open Suite and OWASP ZAP?**
Open Suite uses the OWASP ZAP engine for crawling and scanning, and puts a familiar,
Burp-style interface and workflow on top of it. If you trust ZAP's detection but want
a proxy-first workspace, Open Suite is that front end.

**Does it have Repeater, Intruder and a Collaborator?**
Yes, along with HTTP history, a target site map and scope, a sequencer, a decoder, a
comparer and a full traffic logger, all in one window.

**Which platforms does it run on?**
Linux (one AppImage), Apple Silicon Macs (a disk image) and 64-bit Windows (a zip).
Each download needs nothing installed: the Java runtime, the scan engine and the
testing browser are inside it.

**How much memory does it use?**
The figure at the bottom right of the window is the total for everything Open Suite
runs: the application, the scan engine, the browsers it starts and any scan data held
in memory, shown against the memory of the computer. Hover over it for each part.

**How big do project files get?**
A project keeps every page the crawl fetched, everything you did by hand and every
finding with its full request and response. An audit sends thousands of probe
requests per endpoint, and those are kept as headers only, so a scan-heavy project is
roughly a tenth of the size it would otherwise be. The Logger still lists every probe
while the session is open. Settings > Project can keep the probe bodies too, cap
large response bodies, and stop the proxy recording out-of-scope traffic. Project >
Project size shows where the bytes go, and Project > Save copy writes a smaller copy
with in-scope items only or fewer tools.

**Is it really free?**
Yes. Open Suite is released under the GNU AGPL v3.0. Every capability is open, with
nothing reserved for a paid edition.

## Licence

Open Suite is released under the **GNU Affero General Public License v3.0**. You are
free to use, study, modify and share it; if you distribute a modified version or
run one as a network service, you release your changes under the same licence, so
improvements stay open for everyone. The full text is in [LICENSE](LICENSE).

---

<sub>Open Suite is independent open-source software. It bundles third-party
open-source components under their respective licences; see
[CREDITS.md](CREDITS.md).</sub>
