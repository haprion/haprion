# Haprion

Run small HAProxy clusters from one place - load balancing, failover, a WAF and certificates -
without having to master HAProxy.

## Project status

Haprion is a personal hobby project. I had outgrown Nginx Proxy Manager and wanted something in
the same spirit that also understood high availability: two or more nodes sharing a virtual
address, certificates issued and distributed from one place, load balancing to the servers behind,
and a WAF in front of them - while staying reasonably easy to use for someone who does not work
with networks, proxies or load balancers on a daily basis. In practice that means a home lab, and
possibly a smaller company.

Haprion carries my own network's traffic around the clock: two clusters of two nodes each, thousands
of hours by now, without any major problems. Every release passes more than 12,000 automated tests,
and is installed and upgraded on clean Ubuntu and Debian systems before it is published.

The parts that age fastest are looked after automatically. Every night the project looks for new
versions of the WAF engine and its rule set, and for known vulnerabilities in the libraries it uses.
Smaller updates are tested and published without waiting for me, and reach you with `apt upgrade`.
Major ones wait for my decision.

It is still a hobby project, not a commercial product: there is no SLA, no support agreement and no
guaranteed response time. There will be bugs, and I fix the ones I find or hear about as time allows.
The [release notes](https://github.com/haprion/haprion/releases) say what each release changed.

**Built with AI.** The code is written by [Claude](https://claude.ai) and
[Codex](https://openai.com/codex/). The design, the product decisions and the direction are mine -
I describe what I want, review the results and decide what stays. I have written perhaps ten lines
of shell myself; the rest was done by AI.

## How an installation looks

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/installation-dark.svg">
  <img src="docs/images/installation-light.svg" width="900" alt="Clients reach the virtual address, which keepalived keeps on node-a of the HAProxy cluster; node-a forwards to your servers, and node-b stands by to take the address over. The manager, outside the traffic path, runs the web interface and engine with PostgreSQL. It asks the nodes to fetch over SSH, and the nodes fetch releases and certificates from it; other hosts fetch their certificates from it too.">
</picture>

The **manager** is a machine of its own. It holds the configuration, the published versions, the
keys and the certificates, and runs the web interface.

One manager looks after several clusters, each with its own nodes and virtual addresses: one for
the internal network, one in the DMZ, one for IoT devices - one for each network segment that needs
a proxy. You run them all from the same interface, and a certificate is issued once and goes to
every cluster that uses it. Nothing limits how many clusters there are; the manager is built for
up to about ten clusters and twenty nodes ([how many](docs/user-manual.md#how-many-nodes-and-clusters)).

The **nodes** carry the traffic: the one holding the virtual address answers, and when it
fails keepalived moves the address to another. Clients never pass through the manager, so without
it the nodes go on serving - what stops is changing anything.

The manager never pushes to a node. It asks the node to fetch, and the node checks a release before
it switches to it. Other hosts that need a certificate - a mail server, a NAS, a hypervisor - can
be registered to fetch theirs from the manager the same way.

## What you need

| Machine | How many | Operating system | Size to start from |
|---|---|---|---|
| Manager | one | Ubuntu 26.04 or Debian 13, amd64 | 2 vCPU, 4 GB memory |
| HAProxy node | one to eight per cluster, two for failover | Ubuntu 26.04 or Debian 13, amd64 | 1 vCPU, 1 GB memory; 2 GB with the WAF |

- Virtual machines are fine, and are what Haprion is tested on.
- The nodes of a cluster share one network segment: keepalived moves the virtual address between
  them with VRRP. The manager reaches each node over SSH.
- A node's disk grows with its traffic log; [Installing](docs/install.md#requirements) shows how much
  to plan for. How much traffic one vCPU handles, with and without the WAF, is under *Size* in
  [the manual's part on the nodes](docs/user-manual.md#part-2--the-nodes).

## Screenshots

The pictures are made with invented clusters, names and addresses.

**The dashboard.** Every cluster and node at a glance: which node holds the virtual address, how
much traffic passes, and what needs attention.

<img src="docs/images/screenshot-dashboard-dark.png" width="900" alt="The dashboard: two clusters with two nodes each, the node holding the virtual address marked as owner, traffic figures per cluster, and what needs attention.">

**Two views.** The interface has two looks, and everything can be done in both. The *classic* view is the one you
start in: a dashboard and a page for each subject, with tables. The *panel* draws every proxy as a cable, from the
name visitors ask for, through its protection, to the servers behind it. An empty slot is protection that is not
used. Here are the same thirteen proxies, first in the panel and then in the classic list:

<img src="docs/images/screenshot-panel-dark.png" width="900" alt="The panel: two clusters drawn as racks, a row for each proxy with its address, TLS, access, WAF, dynamic blocking and limits, its backend, and a lamp for each server; one proxy has a server that is down.">

<img src="docs/images/screenshot-proxies-dark.png" width="900" alt="The classic list of the same proxies: a table for each cluster with protocol, hostnames and ports, virtual address and source, servers that are up, and who created it.">

| Use the panel to | Use the classic view to |
|---|---|
| see how every proxy is protected, and which ones lack something | read exact values in columns: ports, source addresses, how many servers are up |
| see what the next publish changes, or what ran up to three versions ago | see every cluster's nodes, versions, processor and memory at a glance, on the dashboard |
| change a proxy, publish it and deploy it without leaving the page | count and sort proxies by protocol, or by whether they were made here or by hand |
| find what is open to everyone or has no WAF, in every cluster at once | work in a narrow window or on a small screen |

One button at the top right changes view, as often as you like, and you stay on the same page or proxy. In the
panel, *Next* shows a saved change before it is published, framed in yellow:

<img src="docs/images/screenshot-panel-next-dark.png" width="900" alt="One proxy opened in the panel: its front, access, WAF, dynamic blocking and limits as boxes along a cable to three servers; the limit is framed in yellow, because it is saved as 400 requests per 10 seconds but still runs as 200.">

**A proxy is a form.** Hostnames, certificate, servers and health check. Haprion writes the HAProxy
configuration from it.

<img src="docs/images/screenshot-proxy-dark.png" width="900" alt="Editing a proxy: name, hostnames, protocol, virtual address and certificate; three servers with round-robin balancing; an HTTP health check, and what each node reports for each server.">

**Certificates.** Issued or imported once, used by every cluster that needs them, with the expiry
dates in view.

<img src="docs/images/screenshot-certificates-dark.png" width="900" alt="The certificate list: one renewed by certbot and three imported, where each is used, when each expires, and one expired certificate marked.">

**The traffic log.** Every request from every node, searchable, with the rule that stopped it.

<img src="docs/images/screenshot-traffic-log-dark.png" width="900" alt="The traffic log: requests with time, node, client, host and path, status, and the server that answered; a few stopped by the WAF, by dynamic blocking and by an access rule.">

**Every publish is a version.** What changed in the proxy and in the configuration it produced,
and a way back.

<img src="docs/images/screenshot-version-dark.png" width="900" alt="One version's changes: the proxy's health check interval shortened, and the HAProxy server line it changed.">

## Getting started

**Start with the [quickstart](docs/quickstart.md)**: from empty machines to a site served by your
HAProxy nodes. In short:

1. Add the project's apt repository on the manager and on each node.
2. Install the manager with its package and one command, `sudo haprion-setup`.
3. Install each node with its package, then run `sudo haprion-node-key`. It prints a *block*, a line you paste into
   the manager.
4. Open the web interface. Its dashboard walks you through your first cluster: its name and address, the
   nodes, and the first deploy.

[Installing](docs/install.md) covers the installation in full: requirements, sizes, answers, keys and what
the machines must reach. The [user manual](docs/user-manual.md) covers everything else.

## What it does

**Proxies and clusters**

- HTTP, HTTPS and TCP services, edited as drafts and published as versions; a deploy rolls out exactly
  the version you saw, one node at a time
- DNS load balancing through dnsdist, and syslog over UDP
- a cluster's network and virtual addresses, carried by keepalived
- draining a server, maintenance, and replacing a certificate without reloading HAProxy
- a server name the manager cannot resolve is pointed out when you type it and when you publish, before
  a node finds out
- adding or removing a node in one step: the new membership is published and, if the cluster was up to
  date, deployed too
- counters shared between a cluster's nodes, so a failover or a deploy does not start them again
- a new proxy started from a stored one, and a test that tells which route, pool and server path a request
  path takes

**Access and protection**

- who may reach an object - by address, range, named network or country - and who may not
- rules on path, method and headers, a per-source rate limit per object, and a brake per cluster
  on any single source address
- blocklists someone else keeps, such as a threat feed, fetched on a schedule and swapped in place on the
  nodes without a deploy; private networks are never refused, and a failed fetch keeps the last good list
- Strict SNI per virtual address: a TLS client that names no host a certificate there covers is refused
- a WAF engine (Coraza with the OWASP Core Rule Set), in log or block mode per object, with
  exceptions made from the findings, and the rule set's own ready-made ones for Nextcloud, WordPress
  and phpMyAdmin
- virtual patching beside it: published rules against known CVEs, from CrowdSec's Hub, fetched on a
  schedule, tried on the manager and swapped in on the nodes without a deploy
- an advanced configuration layer per object, behind a feature switch, for what the forms do not
  cover

**Certificates**

- issuance from one form through ACME (Let's Encrypt), with HTTP-01 or DNS-01; DNS provider credentials
  are encrypted by the web interface and can be opened only by a root helper
- HTTP-01 through the clusters: each cluster sends Let's Encrypt's challenge path to the manager, and the form
  checks that the path reaches it before a certificate is requested
- enrollment and renewal from a Microsoft CA over NDES/SCEP
- import of a certificate issued elsewhere, a key and signing request made on the manager, and
  export of a certificate marked exportable
- distribution to the nodes and to other hosts that fetch them, with when each host last fetched, and
  deleting several at once – a certificate still in use is refused
- renewal on a schedule, twice a day, for both Let's Encrypt and NDES certificates

**Operations**

- status, metrics and a basic traffic-log viewer (seven days), collected in the background rather than
  asked for while you look at a page; deploys are marked on the traffic graphs, and a request's row shows
  where its time went
- the health check shows the certificate each TLS backend server presents, and why verification failed
- the traffic log sent to up to four external syslog receivers, and HAProxy's Prometheus exporter
- scheduled node-state backups, and restoring a node from its archive onto an empty VM or over
  itself, with a preview before anything is written
- the interface's own certificate, local accounts, feature switches, and sign-in through an
  OpenID Connect provider with a local break-glass account kept
- every change to a cluster is a job, and how every job ended is recorded – even when the process
  running it died
- an HTTPS API for other systems to read status, objects, certificates, the traffic log and jobs, to
  block addresses at the moment a ban tool bans them, and to make changes, with tokens you make,
  limit and revoke in the interface ([The API](docs/user-manual.md#the-api))
- Debian packages from a signed apt repository; `apt upgrade` is the update. Every package is built
  twice, on separate machines, and published only when both builds are identical

Everyone signed in can read; an admin can change things. You can also stop all changes for the whole
installation with `management_writes = false` in `ui.toml`: the interface becomes read-only and no job runs
– useful while you look into a problem.
What the product deliberately leaves to others is listed under
[What it does not do](docs/user-manual.md#what-it-does-not-do).

## How it differs from what you might expect

Coming from another load-balancer interface, a few choices here are deliberate and may surprise:

- **The manager is a machine of its own.** It is not one of the HAProxy nodes: a separate host
  holds the configuration, the releases, the keys and the web interface, and manages one or more
  clusters of one to eight nodes - so it is one more machine to run. It is not in the traffic
  path: without it the nodes go on serving and keepalived still moves the virtual address, and
  what stops is changing anything ([what keeps working](docs/DISASTER-RECOVERY.md)).
- **With node backups on, the nodes need no backup of their own.** The manager keeps each node's
  configuration, keys and state as archives, and can restore a node from them onto an empty VM. So
  there is little reason to back up the node VMs as well, unless you want to - which may save you a
  backup licence or two. Back up the manager instead: the archives are kept there. An archive
  restores Haprion, not the machine. Keep a routine of your own for making a new VM to restore onto.
- **The nodes fetch; the manager never pushes.** Each key the manager holds on a node can run only
  one fixed command there. Configuration and certificates are always fetched by the node, which checks
  a release before it switches to it.
- **Saving, publishing and deploying are three steps.** A change becomes a version when it is
  published; a deploy rolls out exactly the version the person saw, the nodes that do not hold
  the virtual address first and its owner last.
- **The command line is the engine.** The web interface calls the same commands and has no
  configuration path of its own for the clusters, and every change to one is a job with a
  recorded outcome. Accounts, settings and drafts belong to the interface: they are written to its
  database and audited there.
- **The screen never asks the nodes.** What the interface shows comes from a poller, so a page
  load cannot overload or hang on a node.
- **Certificates are renewed with existing tools.** Haprion does not implement ACME itself: it runs
  certbot, and the NDES enrollment client, twice a day on its own schedule, and distributes what they
  renew.
- **Optional capabilities are switched on per installation**, under *Settings → Features*. The
  WAF engine, the advanced configuration layer, distributing certificates to other services -
  hosts that fetch them over rsync, SFTP or HTTPS - and node backups are off on a new
  installation; node backups include restoring a node onto an empty VM or over itself.
- **The interface loads nothing from the internet.** Fonts, scripts and icons are local, so it works
  while the network it manages is broken. What the manager and the nodes themselves reach, and when, is
  one table: [What the machines must reach](docs/install.md#what-the-machines-must-reach).
- **Built to be scripted.** Commands answer with `--json`, and every setting the interface offers can
  be set from the command line, so a tool such as Ansible can drive a whole installation.

## Security model

Environment-specific configuration and credentials never belong in this repository or its Git
history. Real cluster identifiers, hosts, addresses, domains, accounts, paths, SSH keys,
certificates, HAProxy configuration, and published releases are loaded from protected runtime
configuration outside the installed source package.

The web, worker, and poller processes use separate operating-system identities. None of them can
read a certificate's private key or a key that can change a node; the two narrow exceptions – the
traffic collector's read-only key to the nodes' logs, and the sign-in helper's own key – are described
in PRIVILEGE.md. Privileged operations cross narrow, allowlisted helper interfaces. See
[`docs/PRIVILEGE.md`](docs/PRIVILEGE.md) for the frozen target contract. Vulnerabilities are
reported privately, as [`SECURITY.md`](SECURITY.md) describes.

Certificate issuance runs through an exact root helper around Certbot; DNS provider credentials
entered in the web interface are sealed against a host key the web process cannot open. A
certificate file uploaded in the interface - with or without its private key - is sealed the same
way inside the request that carries it, so the web process holds the key only for the duration of
that request and stores nothing it can read back; only the root helper opens the file. A key can
also be made on the manager, with a signing request for any CA to sign; the key then never exists
anywhere else, and the signed certificate is uploaded back without one. Renewal runs twice a day,
through certbot for Let's Encrypt certificates and through the same enrollment path for those from a
Microsoft CA over NDES/SCEP. Node state is backed up on a
schedule and a node can be restored from its archive onto an empty VM or over itself; providing that
VM, backing up the management host and the rest of a recovery plan are the operator's, and
[`docs/DISASTER-RECOVERY.md`](docs/DISASTER-RECOVERY.md) is the template for writing it down.

## Repository layout

```text
src/haprion/      the management engine and its command-line interface
ui/               the web interface, a distribution of its own with its own lockfile
install/          installation steps for the manager, the nodes and the web platform
certbot/          the locked Certbot environment and its DNS plugins
schemas/v1/       versioned JSON command schemas
fixtures/         valid and invalid contract examples
contract-tests/   schema and semantic contract verification
examples/         generic configuration examples
tests/            engine tests
tools/            development, packaging and security gates
docs/             installation, user manual, contracts and security documentation
```

## Development

Python dependencies are resolved in the committed lockfiles (`uv.lock` for the engine,
`ui/uv.lock` for the interface); `.python-version` selects the minimum supported Python 3.13. With
[`uv`](https://docs.astral.sh/uv/) installed, set up both environments, the browser the interface
tests drive, and the pinned standalone checks with:

```bash
./tools/bootstrap-dev
```

Chromium needs a few system libraries; on a host that lacks them,
`sudo .venv-ui/bin/playwright install-deps chromium` adds them. Then run the complete local gate
with the repository's example denylist - the same command `bootstrap-dev` prints:

```bash
PATH="$PWD/.venv/bin:$PWD/.tools/shellcheck/0.11.0:$PWD/.tools/actionlint/1.7.12:$PATH" \
GITLEAKS_BIN="$PWD/.tools/gitleaks/8.30.1/gitleaks" \
HAPRION_UI_PYTHON="$PWD/.venv-ui/bin/python" \
PLAYWRIGHT_BROWSERS_PATH="$PWD/.tools/playwright" \
HAPRION_SECRET_RULES="$PWD/tools/denylist.example.rules" \
./run-checks
```

Maintainers additionally supply a private environment denylist outside the repository. The gate
runs source and history secret scanning, Ruff, ShellCheck, actionlint, zizmor, strict mypy, branch
coverage, unit and frozen contract tests, an sdist/wheel smoke test, and dependency auditing.
CodeQL is the heavier pre-push and release gate described in
[`docs/SECURITY-CHECKS.md`](docs/SECURITY-CHECKS.md).

The gate also runs the interface's migrations, grants and SQL against a disposable real
PostgreSQL cluster with `ui/tools/test-database`, so it needs PostgreSQL installed; its accounts
and isolation boundary are described in [`docs/SECURITY-CHECKS.md`](docs/SECURITY-CHECKS.md#disposable-database-integration-gate).

Versioned installation and rollback under `/opt/haprion` are described in
[`docs/install.md`](docs/install.md) and [`docs/user-manual.md`](docs/user-manual.md).

## License

Haprion is free software under the GNU Affero General Public License, version 3 or (at your option)
any later version - [`LICENSE`](LICENSE). Running a modified version for others over a network obliges
you to offer them its source.
