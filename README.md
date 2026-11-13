# FELIX-764 Recon Dashboard

FELIX-764 is a self-hosted external-recon dashboard. The scan core is Go,
the control-plane is a small Python standard-library server, and the browser UI
is plain JavaScript/CSS. The former Internal Recon module and its related UI,
API data, findings, and notification types are removed.

Use this software only on assets you own or are explicitly authorized to test.

## What changed

- accepts exact domains and wildcard forms such as `asana.biz`, `*.asana.biz`,
  `*asana.biz`, `.asana.biz`, URLs, mixed case, and trailing dots;
- edits existing scope domains without automatically starting stopped scopes;
- shows DNS, HTTP, DNS Brute-Force, and Network Assets in Scan Status;
- gives every scope independent `small`, `medium`, and `large` wordlist choices;
- rotates selected wordlists by cycle and displays both cycle number and active list;
- supports Tier 1/Tier 2/... company relationships for network attribution;
- adds bounded ASN/CIDR discovery and retains only IPs already observed for the
  selected company family;
- embeds ports in HTTP URLs, for example `https://host.example:8443`;
- adds loaded-row-only Accept all / Dismiss all actions and removes dismissed
  recommendation records from the database, retaining only compact IDs;
- adds custom login, hidden setup route, active-device approval, logout, account,
  Telegram, and GitHub settings;
- makes interrupted cycles resumable and permits resetting only the interrupted
  cycle while preserving completed data;
- formats JavaScript change notifications as compact Telegram HTML/code blocks;
- replaces browser `alert`, `prompt`, and `confirm` dialogs with dashboard-native UI.

## Required layout

Set a data root. The examples below use `~/recon`:

```bash
export RECON_BASE="$HOME/recon"
mkdir -p "$RECON_BASE/wordlists"
```

Save the three wordlists at exactly these paths:

```text
~/recon/wordlists/small.txt
~/recon/wordlists/medium.txt
~/recon/wordlists/large.txt
```

If `RECON_BASE` is different, use `$RECON_BASE/wordlists/<name>.txt`. One DNS
label goes on each line. A scope with Small + Medium selected uses Small on
cycle 1, Medium on cycle 2, Small on cycle 3, and so on. Small + Large alternates
those two. Selecting all three produces Small → Medium → Large → Small.

## ASN and CIDR tools

Install the official ProjectDiscovery tools:

```bash
go install github.com/projectdiscovery/asnmap/cmd/asnmap@latest
go install github.com/projectdiscovery/mapcidr/cmd/mapcidr@latest
```

FELIX-764 invokes ASNMap with JSON output and a two-thread limit. It uses MapCIDR
to normalize/aggregate CIDR input and deliberately does not expand large ranges.
ASN/CIDR candidates are compared with already-observed IPs from the main company
and every related tier; unrelated IPs are discarded so the database does not grow
with an entire provider range.

The existing external-recon tools are still required: `subfinder`, `assetfinder`,
`amass`, `findomain`, `dnsx`, `dnsgen`, `massdns`, `httpx`, `katana`, and optional
provider CLIs already used by your deployment. Keep a resolver list at
`$RECON_BASE/resolvers.txt`; the engine refreshes it when stale.

## Build and first setup

```bash
go build -trimpath -ldflags="-s -w" -o recon_engine recon_engine.go
install -m 0755 recon_engine "$RECON_BASE/recon_engine"
python3 panel.py --host 0.0.0.0 --port 8787
```

For the first account, open this route directly (it is not linked from Login):

```text
http://SERVER_IP:8787/farhad/signup
```

It requests username, password, Telegram bot token, and Telegram chat ID, then
configures Notifications automatically. After setup, the route is disabled.
Use HTTPS through a reverse proxy when the panel is reachable over a network.

The first signed-in browser is approved automatically. Later browser profiles
are recorded as pending devices and must be approved from Settings. Settings also
contains username/password change, Telegram configuration, GitHub configuration,
session revocation, and Logout is always available at the bottom of the sidebar.

## Company tiers and network discovery

Create the main company as Tier 1, then choose it as the parent of Tier 2. More
tiers work the same way. Example:

```text
Linktree (Tier 1)
└── PlannThat (Tier 2)
    └── Another related program (Tier 3)
```

When an ASN or CIDR is added, the discovery worker checks observed IPs across this
family. Deleting the Tier 1 company recursively removes descendants plus their
`result`, `known`, `archive`, `work`, and company-state records. A running engine
must be stopped first.

## Stop, resume, and reset

Cycle identity is persisted in `cycle_state.json`. Stop preserves the interrupted
cycle ID and work directory. Resume re-enters that same cycle and reuses its partial
workspace; an external command that was interrupted can run again, so partially
written output is never treated as complete. Reset deletes only the interrupted
cycle's DNS/HTTP archive and work directory, then begins the next run cleanly;
completed historical cycles and cumulative inventory remain intact.

## CPU and memory safeguards

The panel does not perform recon itself. The expensive work is done by concurrent
external tools such as MassDNS, HTTPX, DNSGen, and Katana. Review found no Python
busy-loop that justified rewriting the control-plane. Instead, this release:

- limits Go to two logical CPUs and a 768 MiB memory target by default;
- bounds engine slots, HTTPX threads/rate, MassDNS rate, panel request workers,
  network discovery, response bodies, history retention, and recommendation scans;
- lowers engine process priority on POSIX systems;
- preserves interrupted work instead of throwing it away on Stop;
- adds exponential error backoff up to 64 minutes;
- keeps list endpoints server-paginated and makes Copy all fetch bounded pages.

Tune with `RECON_SLOTS`, `RECON_MAX_PROCS`, `RECON_MEMORY_MB`, `HTTPX_THREADS`,
`HTTPX_RATE`, `MASSDNS_RATE`, `PANEL_WORKERS`, and `ARCHIVE_KEEP`. Start with
`RECON_SLOTS=1` on a small VPS.

## Private GitHub repository

1. Create an empty **private** repository in GitHub.
2. Create a fine-grained personal access token limited to that repository with
   `Contents: Read and write` permission.
3. In FELIX-764 Settings, save the HTTPS repository URL and token.
4. Enter a commit message and press **Commit & push**.

The token is stored in the protected panel-auth file and passed to Git through a
temporary HTTP header, not placed in the remote URL or command line. Rotate it if
it is ever exposed. The panel initializes Git when needed, commits the project,
and pushes the current branch. It cannot create the private repository itself;
create that empty repository in GitHub first.

## Verification

The automated tests use synthetic `.test` hosts and make no recon requests:

```bash
GO111MODULE=off go test recon_engine.go recon_engine_test.go
python3 -m unittest -v test_panel.py
python3 demo_fixture.py /tmp/felix-demo
RECON_BASE=/tmp/felix-demo python3 panel.py --host 127.0.0.1 --port 8787
```

`demo_fixture.py`, tests, and preview assets are development files and are not
required on the production server.
