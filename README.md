<h1 align="center">
  <img src="site/assets/logo.svg" alt="" width="48" height="48" align="absmiddle">
  TelltaleDNS
</h1>

<div align="center">

[![CI](https://github.com/paimonsoror/telltaledns/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/paimonsoror/telltaledns/actions/workflows/ci.yml?query=branch%3Amain)
[![CodeQL](https://github.com/paimonsoror/telltaledns/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/paimonsoror/telltaledns/security/code-scanning?query=branch%3Amain)
[![Release](https://img.shields.io/github/v/release/paimonsoror/telltaledns?sort=semver)](https://github.com/paimonsoror/telltaledns/releases/latest)
[![License: Apache-2.0 OR MIT](https://img.shields.io/badge/license-Apache--2.0%20OR%20MIT-blue.svg)](#license)
[![Dependabot](https://img.shields.io/badge/dependabot-enabled-025e8c?logo=dependabot)](https://github.com/paimonsoror/telltaledns/pulls?q=is%3Apr+author%3Aapp%2Fdependabot)

<!-- languages:begin -->
**Languages:** web UI in English, Français (99%), Русский (88%) and 简体中文 (82%) · installer in English and 简体中文 · [help translate](https://paimonsoror.github.io/telltaledns/dev-languages.html)
<!-- languages:end -->

**See every question. Answer on your terms.**

</div>

Every connection on your network starts with a DNS lookup. TelltaleDNS answers it in microseconds, filters it by your rules per device, and shows you exactly who asked, what they asked, and why it answered the way it did. It runs on a Raspberry Pi, in Kubernetes, or on both as one cluster that keeps answering even when parts of it fail.

> A *telltale* is the strip of yarn sailors tie to a sail to see what the wind is really doing. DNS is your network's telltale: it reveals what every device is up to.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/dashboard-dark.jpg">
    <img alt="The TelltaleDNS dashboard: queries, blocked share, cache hits, upstream latency, and active clients as plain numbers with their change; one chart of queries and blocked over 15 minutes with a change marker; and the top domains, blocked names, and clients with their groups" src="docs/images/dashboard-light.jpg" width="900">
  </picture>
  <br>
  <sub>The dashboard on a demo network. Every device, name, and address in it is made up.</sub>
</p>

## Mission
Give everyone who runs a home or small network an honest, real-time view of what their devices are doing, and full control over it, without trading away speed, footprint, or reliability.

- **See:** every query is attributed to a device, explained, and timed per stage.
- **Decide:** your rules per device and group, enforced instantly at no performance cost.
- **Never fail:** DNS keeps answering from its last good config, whatever happens to the control plane.
- **Run anywhere:** the same artifact on a Pi, in a cluster, or both at once.

## What it does
- **Every answer explained.** The query log ties each query to a named device, times every stage, and says why it was answered that way. Names come from your router (UniFi, OPNsense or FRITZ!Box), from what devices announce over mDNS, or from the UI, and TelltaleDNS recognizes what each device is (a Roku player, a camera, a thermostat) from its maker and the names it asks for.
- **Your rules, per device.** Blocklists, groups for each network or VLAN, schedules, safe search, blocked services, rewrites, and quick rules. Before you save a change, see what it would have done to yesterday's real traffic.
- **Encrypted both ways.** DoT, DoH, and DoQ for your devices and to your upstreams, DNSSEC validation, and full recursion when you'd rather not forward at all.
- **Watch it work.** A dashboard for the whole cluster, one node, or one site. A heatmap of when your network asks, a flow from each group to its answers, answer times as a heatmap, every change marked on every chart, and which devices and names spent the error budget. Compare nodes side by side, see a device's rhythm and its day, and put it all on a wall display. Device anomalies and alerts; Prometheus metrics, OpenTelemetry, dnstap, and event sinks for your SIEM.
- **One cluster, many places.** A Pi and Kubernetes nodes share one config and one management plane. A witness lets a replica take over automatically, and the config can live in Git. Changes can reach a few canary nodes first and roll back by themselves if those start failing, and maintenance mode takes a node out of service without dropped queries or false alarms.
- **Private by design.** Privacy levels decide how much of each query is kept, from everything to counters only, and every change lands in an audit log.
- **Ready for agents.** A documented REST API with OpenAPI, `telltale ctl` for the shell, and MCP tools with plans and approval for AI agents.
- **Small and fast.** One static binary in an image of about 16 MiB compressed, for amd64, arm64, and 32-bit Pi OS (15.4 to 16.2 MiB by architecture; the build fails above 17.50 MiB). In the October 2026 measurements of the shipped build it idled at 13.7 MiB 40 seconds after start and 16.1 MiB after 3 minutes (not measured again on 0.13), held a million blocked names in 60 MiB, and sent 99.999 % of cached and blocked answers within 250 µs of the query arriving, under load from another machine ([measurements and dates](docs/v1-gate.md)).
- **Verifiable.** Images are signed with cosign, each release binary carries its dependency list and an SBOM, and two builds of the same commit are identical ([how to check](docs/running/install-and-operate.md#versions-and-updates)).

## Quick start
On a Raspberry Pi or any Linux machine with systemd (no Docker needed):
```sh
curl -fsSLO https://raw.githubusercontent.com/paimonsoror/telltaledns/main/deploy/systemd/install.sh
less install.sh                     # read it before running it as root
sudo sh install.sh
sudo -u telltale /usr/local/bin/telltale auth setup-token -c /etc/telltale/telltale.toml     # then open http://<host>:8053/
```
Prefer Docker? On any Linux host with Docker:
```sh
mkdir telltale && cd telltale
curl -fsSLO https://raw.githubusercontent.com/paimonsoror/telltaledns/main/deploy/compose/compose.yaml
curl -fsSLO https://raw.githubusercontent.com/paimonsoror/telltaledns/main/deploy/compose/telltale.toml
docker compose up -d
docker compose exec telltale telltale auth setup-token     # then open http://<host>:8053/
```
The web UI and API use plain HTTP by default. Before using them beyond a network you trust, turn on HTTPS with `[api] tls = { self_signed = true }` (see [Users, roles and sign-in](docs/running/users-and-sign-in.md), "HTTPS without a proxy").

Check port 53 before the first start: `sudo ss -Hultpn 'sport = :53'` should print nothing. On Ubuntu, systemd-resolved holds the port, and the container then stops at start with "Address in use" and Docker restarts it in a loop. To run beside it, uncomment the `[[listen]]` example in `telltale.toml` and put in this machine's own address ("Port 53 already in use" in [`docs/running/install-and-operate.md`](docs/running/install-and-operate.md#raspberry-pi-and-linux)).

Kubernetes (Helm) is covered in [`docs/running/kubernetes.md`](docs/running/kubernetes.md); clustering in [`docs/running/cluster.md`](docs/running/cluster.md), and moving from Pi-hole or Technitium in [`docs/running/install-and-operate.md`](docs/running/install-and-operate.md).

**Status:** pre-1.0. Tagged [releases](https://github.com/paimonsoror/telltaledns/releases) are stable (`latest`), and `edge` is built from every commit on `main`. Releases before 1.0 can still change configuration keys and APIs, and their notes call out every such change; the [roadmap](spec/10-roadmap-and-tasks.md) shows what's next. Project site: **https://paimonsoror.github.io/telltaledns/**

| Read this | If you want |
|---|---|
| [FAQ](https://paimonsoror.github.io/telltaledns/faq.html) | Quick answers to what people ask most: replacing other setups, root-server resolving, blocking categories, per-device encrypted DNS, clusters |
| [`EXECUTIVE-SUMMARY.md`](EXECUTIVE-SUMMARY.md) | What TelltaleDNS is built around, and the projects that inspired it |
| [`docs/analysis.md`](docs/analysis.md) | Design notes: what we learned from Pi-hole and Technitium |
| [`docs/stability.md`](docs/stability.md), [`docs/recovery.md`](docs/recovery.md) | What has stayed compatible between releases, and how to go back to an earlier version |
| [`spec/`](spec/00-overview.md) | The build specification (requirements, architecture, ADRs, roadmap) |
| [`AGENTS.md`](AGENTS.md) | Instructions for the agent or developer implementing it |

## Spec index
0. [Overview](spec/00-overview.md): vision, goals, release-gate metrics
1. [Requirements](spec/01-requirements.md): numbered P0/P1/P2 contract
2. [Architecture](spec/02-architecture.md): roles, crates, threading, data flow
3. [Resolution pipeline](spec/03-resolution-pipeline.md): listeners, cache, DNSSEC, recursion
4. [Upstreams](spec/04-upstreams.md): protocols, presets, strategies, custom plugins
5. [Filtering](spec/05-filtering.md): list syntax, FST/DFA snapshots, groups, schedules
6. [Observability](spec/06-observability.md): QueryEvent, metrics, query-log store, analytics
7. [API and UI](spec/07-api-and-ui.md)
8. [Deployment, config, security](spec/08-deployment-config-security.md): Helm, Pi, auth (local + OIDC)
9. [Testing and benchmarks](spec/09-testing-and-benchmarks.md)
10. [Roadmap and tasks](spec/10-roadmap-and-tasks.md)
11. [Decisions (ADRs)](spec/11-decisions.md)
12. [Clustering and HA](spec/12-clustering-and-ha.md)
13. [Agent API and MCP](spec/13-agent-api-and-mcp.md)

## Contributors
Thank you to everyone who helps make TelltaleDNS better, whether by reporting what they found running it for real, writing code, or improving the docs:

<!-- ALL-CONTRIBUTORS-LIST:START - Do not remove or modify this section -->
<!-- prettier-ignore-start -->
<!-- markdownlint-disable -->
<table>
  <tbody>
    <tr>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/gregpakes"><img src="https://avatars.githubusercontent.com/u/102243?v=4?s=100" width="100px;" alt="Greg Pakes"/><br /><sub><b>Greg Pakes</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/commits?author=gregpakes" title="Code">💻</a> <a href="https://github.com/paimonsoror/telltaledns/issues?q=author%3Agregpakes" title="Bug reports">🐛</a> <a href="https://github.com/paimonsoror/telltaledns/commits?author=gregpakes" title="Tests">⚠️</a> <a href="https://github.com/paimonsoror/telltaledns/issues/38" title="Ideas, Planning, & Feedback">🤔</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/JohnDepon"><img src="https://avatars.githubusercontent.com/u/44707713?v=4?s=100" width="100px;" alt="John Depon"/><br /><sub><b>John Depon</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/commits?author=JohnDepon" title="Code">💻</a> <a href="https://github.com/paimonsoror/telltaledns/commits?author=JohnDepon" title="Tests">⚠️</a> <a href="https://github.com/paimonsoror/telltaledns/commits?author=JohnDepon" title="Documentation">📖</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/tusc"><img src="https://avatars.githubusercontent.com/u/9438017?v=4?s=100" width="100px;" alt="Carlos Talbot"/><br /><sub><b>Carlos Talbot</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/commits?author=tusc" title="Code">💻</a> <a href="https://github.com/paimonsoror/telltaledns/commits?author=tusc" title="Tests">⚠️</a> <a href="https://github.com/paimonsoror/telltaledns/commits?author=tusc" title="Documentation">📖</a> <a href="https://github.com/paimonsoror/telltaledns/pull/67" title="Packaging/porting to new platform">📦</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/nbacheller"><img src="https://avatars.githubusercontent.com/u/39126942?v=4?s=100" width="100px;" alt="Nathan Bacheller"/><br /><sub><b>Nathan Bacheller</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/issues?q=commenter%3Anbacheller" title="Bug reports">🐛</a> <a href="https://github.com/paimonsoror/telltaledns/issues/7" title="Ideas, Planning, & Feedback">🤔</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/rowdynl"><img src="https://avatars.githubusercontent.com/u/672760?v=4?s=100" width="100px;" alt="Rowdy"/><br /><sub><b>Rowdy</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/issues?q=author%3Arowdynl" title="Bug reports">🐛</a> <a href="https://github.com/paimonsoror/telltaledns/issues/65" title="Ideas, Planning, & Feedback">🤔</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/rough-ton"><img src="https://avatars.githubusercontent.com/u/155464445?v=4?s=100" width="100px;" alt="Michael Roughton"/><br /><sub><b>Michael Roughton</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/commits?author=rough-ton" title="Code">💻</a> <a href="https://github.com/paimonsoror/telltaledns/issues?q=author%3Arough-ton" title="Bug reports">🐛</a> <a href="https://github.com/paimonsoror/telltaledns/commits?author=rough-ton" title="Tests">⚠️</a> <a href="https://github.com/paimonsoror/telltaledns/commits?author=rough-ton" title="Documentation">📖</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/Rajackar"><img src="https://avatars.githubusercontent.com/u/16381086?v=4?s=100" width="100px;" alt="Rajackar"/><br /><sub><b>Rajackar</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/issues?q=author%3ARajackar" title="Bug reports">🐛</a> <a href="https://github.com/paimonsoror/telltaledns/issues/73" title="Ideas, Planning, & Feedback">🤔</a></td>
    </tr>
    <tr>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/airart320"><img src="https://avatars.githubusercontent.com/u/34941535?v=4?s=100" width="100px;" alt="airart320"/><br /><sub><b>airart320</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/commits?author=airart320" title="Code">💻</a> <a href="https://github.com/paimonsoror/telltaledns/issues?q=author%3Aairart320" title="Bug reports">🐛</a> <a href="https://github.com/paimonsoror/telltaledns/commits?author=airart320" title="Tests">⚠️</a> <a href="https://github.com/paimonsoror/telltaledns/commits?author=airart320" title="Documentation">📖</a> <a href="https://github.com/paimonsoror/telltaledns/issues/77" title="Ideas, Planning, & Feedback">🤔</a> <a href="https://github.com/paimonsoror/telltaledns/pull/225" title="Translation">🌍</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/snnh"><img src="https://avatars.githubusercontent.com/u/90502347?v=4?s=100" width="100px;" alt="snnh"/><br /><sub><b>snnh</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/commits?author=snnh" title="Code">💻</a> <a href="https://github.com/paimonsoror/telltaledns/commits?author=snnh" title="Tests">⚠️</a> <a href="https://github.com/paimonsoror/telltaledns/commits?author=snnh" title="Documentation">📖</a> <a href="https://github.com/paimonsoror/telltaledns/pull/101" title="Translation">🌍</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/cheebun"><img src="https://avatars.githubusercontent.com/u/16890291?v=4?s=100" width="100px;" alt="Cheebun"/><br /><sub><b>Cheebun</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/issues?q=author%3Acheebun" title="Bug reports">🐛</a> <a href="https://github.com/paimonsoror/telltaledns/issues/91" title="Ideas, Planning, & Feedback">🤔</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/gael1980"><img src="https://avatars.githubusercontent.com/u/35664315?v=4?s=100" width="100px;" alt="Gael"/><br /><sub><b>Gael</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/issues?q=author%3Agael1980" title="Bug reports">🐛</a> <a href="https://github.com/paimonsoror/telltaledns/issues/91" title="Ideas, Planning, & Feedback">🤔</a> <a href="https://github.com/paimonsoror/telltaledns/pull/170" title="Translation">🌍</a> <a href="https://github.com/paimonsoror/telltaledns/pull/202" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/gvijayakumar-16"><img src="https://avatars.githubusercontent.com/u/12172731?v=4?s=100" width="100px;" alt="Vijayakumar"/><br /><sub><b>Vijayakumar</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/issues?q=author%3Agvijayakumar-16" title="Bug reports">🐛</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/spiralshapeturtle"><img src="https://avatars.githubusercontent.com/u/16855935?v=4?s=100" width="100px;" alt="spiralshapeturtle"/><br /><sub><b>spiralshapeturtle</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/issues?q=author%3Aspiralshapeturtle" title="Bug reports">🐛</a> <a href="https://github.com/paimonsoror/telltaledns/issues/161" title="Ideas, Planning, & Feedback">🤔</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/aslafy-z"><img src="https://avatars.githubusercontent.com/u/8191198?v=4?s=100" width="100px;" alt="Zadkiel AHARONIAN"/><br /><sub><b>Zadkiel AHARONIAN</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/commits?author=aslafy-z" title="Code">💻</a> <a href="https://github.com/paimonsoror/telltaledns/commits?author=aslafy-z" title="Tests">⚠️</a> <a href="https://github.com/paimonsoror/telltaledns/commits?author=aslafy-z" title="Documentation">📖</a> <a href="https://github.com/paimonsoror/telltaledns/issues/135" title="Ideas, Planning, & Feedback">🤔</a></td>
    </tr>
    <tr>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/sampl3x"><img src="https://avatars.githubusercontent.com/u/22300802?v=4?s=100" width="100px;" alt="sampl3x"/><br /><sub><b>sampl3x</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/issues?q=author%3Asampl3x" title="Bug reports">🐛</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/chroonag"><img src="https://avatars.githubusercontent.com/u/35899234?v=4?s=100" width="100px;" alt="Daniel"/><br /><sub><b>Daniel</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/issues/133" title="Ideas, Planning, & Feedback">🤔</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/grahamfairbank"><img src="https://avatars.githubusercontent.com/u/114204805?v=4?s=100" width="100px;" alt="Graham Fairbank"/><br /><sub><b>Graham Fairbank</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/commits?author=grahamfairbank" title="Documentation">📖</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/Kiddo4993"><img src="https://avatars.githubusercontent.com/u/233211146?v=4?s=100" width="100px;" alt="Dylan Duan"/><br /><sub><b>Dylan Duan</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/pull/156" title="Translation">🌍</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/iteterin"><img src="https://avatars.githubusercontent.com/u/45710701?v=4?s=100" width="100px;" alt="Илья Тетерин"/><br /><sub><b>Илья Тетерин</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/pull/160" title="Translation">🌍</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/cbernha986"><img src="https://avatars.githubusercontent.com/u/25326374?v=4?s=100" width="100px;" alt="cbernha986"/><br /><sub><b>cbernha986</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/issues?q=author%3Acbernha986" title="Bug reports">🐛</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/PierpaoloPernici"><img src="https://avatars.githubusercontent.com/u/1764464?v=4?s=100" width="100px;" alt="Pierpaolo Pernici"/><br /><sub><b>Pierpaolo Pernici</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/issues/129" title="Ideas, Planning, & Feedback">🤔</a></td>
    </tr>
    <tr>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/bazzly1"><img src="https://avatars.githubusercontent.com/u/26470557?v=4?s=100" width="100px;" alt="bazzly1"/><br /><sub><b>bazzly1</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/issues/181" title="Ideas, Planning, & Feedback">🤔</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/VNxDein"><img src="https://avatars.githubusercontent.com/u/162845632?v=4?s=100" width="100px;" alt="Dein"/><br /><sub><b>Dein</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/issues/192" title="Ideas, Planning, & Feedback">🤔</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/liru55"><img src="https://avatars.githubusercontent.com/u/123709459?v=4?s=100" width="100px;" alt="liru55"/><br /><sub><b>liru55</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/issues?q=author%3Aliru55" title="Bug reports">🐛</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/lyn1dev"><img src="https://avatars.githubusercontent.com/u/78355114?v=4?s=100" width="100px;" alt="lyn1"/><br /><sub><b>lyn1</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/pull/211" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/flaviomartil"><img src="https://avatars.githubusercontent.com/u/60192455?v=4?s=100" width="100px;" alt="Flávio Martil"/><br /><sub><b>Flávio Martil</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/pull/215" title="Translation">🌍</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/DataHearth"><img src="https://avatars.githubusercontent.com/u/28595242?v=4?s=100" width="100px;" alt="Antoine Langlois"/><br /><sub><b>Antoine Langlois</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/commits?author=DataHearth" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/vtacquet"><img src="https://avatars.githubusercontent.com/u/5128967?v=4?s=100" width="100px;" alt="Vincent Tacquet"/><br /><sub><b>Vincent Tacquet</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/issues/265" title="Bug reports">🐛</a></td>
    </tr>
    <tr>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/quer3q"><img src="https://avatars.githubusercontent.com/u/63728788?v=4?s=100" width="100px;" alt="quer3q"/><br /><sub><b>quer3q</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/issues/264" title="Bug reports">🐛</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/molehome"><img src="https://avatars.githubusercontent.com/u/271336900?v=4?s=100" width="100px;" alt="Oliver Bell"/><br /><sub><b>Oliver Bell</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/issues?q=author%3Amolehome" title="Bug reports">🐛</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/luk6173"><img src="https://avatars.githubusercontent.com/u/24668586?v=4?s=100" width="100px;" alt="luk"/><br /><sub><b>luk</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/issues/255" title="Ideas, Planning, & Feedback">🤔</a> <a href="https://github.com/paimonsoror/telltaledns/issues/261" title="Bug reports">🐛</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/ovizii"><img src="https://avatars.githubusercontent.com/u/837902?v=4?s=100" width="100px;" alt="ovizii"/><br /><sub><b>ovizii</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/issues/254" title="Ideas, Planning, & Feedback">🤔</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/5oulTaker"><img src="https://avatars.githubusercontent.com/u/38704878?v=4?s=100" width="100px;" alt="5oulTaker"/><br /><sub><b>5oulTaker</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/issues/249" title="Bug reports">🐛</a> <a href="https://github.com/paimonsoror/telltaledns/issues/250" title="Ideas, Planning, & Feedback">🤔</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/goppinath"><img src="https://avatars.githubusercontent.com/u/4173985?v=4?s=100" width="100px;" alt="Goppinath Thurairajah"/><br /><sub><b>Goppinath Thurairajah</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/issues/247" title="Bug reports">🐛</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/barneacode"><img src="https://avatars.githubusercontent.com/u/27821057?v=4?s=100" width="100px;" alt="BarneaCode"/><br /><sub><b>BarneaCode</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/issues?q=author%3Abarneacode" title="Ideas, Planning, & Feedback">🤔</a> <a href="https://github.com/paimonsoror/telltaledns/pulls?q=author%3Abarneacode" title="Documentation">📖</a></td>
    </tr>
    <tr>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/dlboiuk"><img src="https://avatars.githubusercontent.com/u/111503956?v=4?s=100" width="100px;" alt="dlboiuk"/><br /><sub><b>dlboiuk</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/issues/231" title="Bug reports">🐛</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/maiis"><img src="https://avatars.githubusercontent.com/u/23975?v=4?s=100" width="100px;" alt="Emmanuel Vuignier"/><br /><sub><b>Emmanuel Vuignier</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/issues/104" title="Bug reports">🐛</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/camoteq"><img src="https://avatars.githubusercontent.com/u/70735451?v=4?s=100" width="100px;" alt="camoteq"/><br /><sub><b>camoteq</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/issues/78" title="Bug reports">🐛</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/gnacho"><img src="https://avatars.githubusercontent.com/u/10582292?v=4?s=100" width="100px;" alt="Nacho"/><br /><sub><b>Nacho</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/issues/12" title="Tests">⚠️</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/mnaiman"><img src="https://avatars.githubusercontent.com/u/2264442?v=4?s=100" width="100px;" alt="Max"/><br /><sub><b>Max</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/issues/49" title="Ideas, Planning, & Feedback">🤔</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/vecjh"><img src="https://avatars.githubusercontent.com/u/9317589?v=4?s=100" width="100px;" alt="vecjh"/><br /><sub><b>vecjh</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/issues/150" title="Ideas, Planning, & Feedback">🤔</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/DennisGaida"><img src="https://avatars.githubusercontent.com/u/2392217?v=4?s=100" width="100px;" alt="Dennis Gaida"/><br /><sub><b>Dennis Gaida</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/issues/93" title="Documentation">📖</a></td>
    </tr>
    <tr>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/luiiscaamacho-boop"><img src="https://avatars.githubusercontent.com/u/275872620?v=4?s=100" width="100px;" alt="luiiscaamacho-boop"/><br /><sub><b>luiiscaamacho-boop</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/issues/217" title="Bug reports">🐛</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/SpiralDragonHub"><img src="https://avatars.githubusercontent.com/u/275368225?v=4?s=100" width="100px;" alt="SpiralDragonHub"/><br /><sub><b>SpiralDragonHub</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/issues/262" title="Bug reports">🐛</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/muhammad-tariq-zaman"><img src="https://avatars.githubusercontent.com/u/84483820?v=4?s=100" width="100px;" alt="Muhammad Tariq Zaman"/><br /><sub><b>Muhammad Tariq Zaman</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/issues/262" title="Answering Questions">💬</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/nflferreira"><img src="https://avatars.githubusercontent.com/u/6631396?v=4?s=100" width="100px;" alt="NUNO FERREIRA"/><br /><sub><b>NUNO FERREIRA</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/issues/271" title="Bug reports">🐛</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/Dual-0"><img src="https://avatars.githubusercontent.com/u/37346547?v=4?s=100" width="100px;" alt="Oli Oeli"/><br /><sub><b>Oli Oeli</b></sub></a><br /><a href="https://github.com/paimonsoror/telltaledns/issues/273" title="Bug reports">🐛</a></td>
    </tr>
  </tbody>
</table>

<!-- markdownlint-restore -->
<!-- prettier-ignore-end -->

<!-- ALL-CONTRIBUTORS-LIST:END -->

This project follows the [all-contributors](https://github.com/all-contributors/all-contributors) specification. Contributions of any kind are welcome: [open an issue](https://github.com/paimonsoror/telltaledns/issues) or a pull request.

### Built with Claude
TelltaleDNS is developed with [Claude Code](https://claude.com/claude-code), Anthropic's coding agent, working from this repository's specification under the maintainer's direction. Claude writes much of the code, tests, and documentation; the maintainer sets the priorities, decides what ships, and approves every release and rollout.

The history shows exactly where Claude took part: every commit it worked on carries a `Co-Authored-By: Claude` trailer, naming the model. `git log --grep "Co-Authored-By: Claude"` lists them.

## License
Licensed under either of [Apache License 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.
