# Roadmap

What v1 does not do yet, what comes next, and the known limitations of the current state. The
history of what was built is in `CHANGELOG.md`; design decisions are in `docs/adr/`.

## Known limitations

- The production trust root is embedded, so the signed data package is the default. A current
  package must be published on the configured mirror before it can provide advisory data;
  embedding the root alone provides none. `VARDE_MODE=direct` retains direct queries
  (`docs/data-package.md`, `docs/configuration.md`).
- Notification channels are configured through environment variables only; the settings page shows
  them read-only, so channel secrets never pass through the UI.
- Resolved findings are reported in the weekly digest only, not in a message of their own.
- The interface is English only.
- The data package carries the release tags of catalog images and, beside the projects' own
  advisories, records of osv.dev and the NVD (ADR 0041, ADR 0042). For an image outside the
  catalog, release tags are known only with registry versions switched on. NVD ranges are as
  precise as the NVD's CPE configurations.
- A flaw is urgent because of an attack path only when the path starts with it (ADR 0034); what
  lies behind it is at least P2 on a path from the internet.
- Varde installs agents on Linux hosts with systemd or OpenRC, for linux/amd64 and linux/arm64
  (ADR 0031); elsewhere the agent is run by hand.
- Every installed package of hosts and container images is checked against complete public
  datasets downloaded whole (ADR 0047): Debian, Ubuntu, Alpine, Wolfi, Chainguard, and through
  osv.dev's exports Go, PyPI, Maven, crates.io, RubyGems, Packagist, NuGet, AlmaLinux, Rocky
  Linux, openSUSE and RHEL. npm packages are checked only with `DIRECT_OSV` on. Issues without a
  fix yet are counted, not reported. Debian releases past their long-term support (11 and older)
  are not in the tracker and stay unchecked. The datasets come from their publishers, not yet
  signed in the data package, and air-gapped installations have no copy of them.
- Agents send a full snapshot when something changed and a heartbeat otherwise, instead of diffs
  (ADR 0019).
- Exposure reads Traefik labels and the routes of connected reverse proxies (Traefik API, Nginx
  Proxy Manager); other proxies and router port forwards stay invisible.
- Distribution packages are compared with their distribution's security data on Debian, Ubuntu,
  Alpine, AlmaLinux, Rocky Linux, openSUSE Leap and Tumbleweed, RHEL/UBI, Wolfi and Chainguard
  (ADR 0028, ADR 0036, ADR 0047). Distributions without usable package data, such as Fedora, stay
  not comparable. Ubuntu's data names fixed issues only, and its kernel records are left out.
- Attack paths are a model (ADR 0034): router port forwards and firewalls are invisible, the
  port-to-package map and library lists are heuristics, and a path through a library is marked
  indirect. Without listening sockets (agents, SSH inventories) a host's findings stay unclear.
- App dependencies are read in container images, and on hosts with an agent only for Go and Rust
  programs (ADR 0049): Go build information and npm lock files,
  installed Python metadata, PHP Composer metadata, Ruby gem specifications, .NET dependency
  manifests, Maven coordinates in Java archives, and Rust programs built with cargo-auditable
  (ADR 0036). Reads have size, file-count and nesting limits; arbitrary Rust binaries, dependencies
  without supported metadata, programs on hosts outside the package manager other than Go and Rust
  programs an agent reads (ADR 0049), and snap and Flatpak metadata are not checked. rpm
  databases before rpm 4.16 (Berkeley DB, NDB) are not read.
- Security fixes named only in release notes come with the data package, not in direct mode
  (ADR 0044). They are found by their wording and never count as affected; a fix described
  without any of the words is missed.
- Device firmware is reported only where a controller says an update is available (UniFi); no
  advisory feed covers it.

## Direction: agentless first

Varde works without agents. Installed once on a Docker host, it discovers what runs in the networks
the user allows and records the inventory through the official integration interfaces of each
platform (Proxmox VE API, Docker Engine API over SSH or TLS, and the APIs of common homelab
services). The agent stays an optional collector for hosts Varde cannot reach, for example in
another VLAN or behind a VPN. ADR 0020 records the decision.

- **Official interfaces only.** Each integration uses what the platform documents for this
  purpose, with the least privilege it offers (read-only API tokens, restricted SSH keys).
- **Modular.** Every integration can be switched on and off on its own; nothing runs unless the
  user enabled it.
- **Guided onboarding.** Each integration comes with a setup flow that says exactly what to create
  on the other side (token, role, key line), checks the connection and explains failures in plain
  words.
- **Product tour.** A guided tour through the main pages, as in WebSSH.
- **Apps first.** The interface starts from what runs and what each app needs (ADR 0043).

## Stages

Recognition first: alerts are only worth something when the inventory is right. A stage starts when
the acceptance of the previous one is met; `make eval` measures it (ADR 0023).

1. **Discovery (in progress).** Done: relations (guest to node), stacks and mounts, all LXC
   containers of a node through one key, ranked next steps, Traefik, Nginx Proxy Manager, Fritz!Box
   and OPNsense with read-only credentials. Open: Pi-hole, AdGuard Home, Caddy, Docker over TLS and
   Podman, each blocked on a narrow credential or a testable interface (ADR 0024); restart policy
   (needs a per-container inspect). Acceptance: the lab without duplicates and with correct
   relations; measured in the corpus, still to be confirmed on a real Proxmox cluster.
2. **Versions (in progress).** Done: floating tags through the registry, apps derived from source
   labels (ADR 0025), package databases and app manifests of images with dpkg/rpm/apk comparison
   (ADR 0026), container drift (ADR 0027), Go build information and the language metadata readers
   of ADR 0036. A Go binary built as `(devel)` does not provide a usable app version, but its
   toolchain and versioned modules can still be checked. Open: a central digest index in the feed.
   Acceptance: version coverage target in the corpus.
3. **Distribution advisories and library (in progress).** Done: Debian, Ubuntu and Alpine security
   data, AlmaLinux, Rocky Linux and openSUSE Leap notices through osv.dev with the dpkg, apk and
   rpm order, vendor builds left out, OpenVEX export, nginx in the catalog (ADR 0028); in the
   corpus, patched distribution packages yield no false findings; twelve more verified catalog
   entries with corpus cases; RHEL/UBI, Wolfi, Chainguard and openSUSE Tumbleweed (ADR 0036).
   Acceptance: patched distribution packages yield no false findings.
4. **Remediation.** Done: the release tag that fixes a container, from the registry's tag list and
   in the running tag's form, Compose lines and commands, end of life from endoflife.date, Discord
   and Telegram, the product tour (ADR 0029); integration management on the network page.

## Later

- The vulnerability datasets of ADR 0047 as signed shards of the data package, fetched per
  release and ecosystem, so that installations contact one host and air-gapped ones get them.
- CVSS scores and EPSS for every CVE in the data package, for records the ratings do not cover.
- Reading an image's packages from its layers when every container of it changed its package
  files.

- More integrations: Docker over TLS, Portainer, the Caddy API, Home Assistant.
- More dependency metadata formats and dependencies on hosts outside the package manager;
  snaps and flatpaks; rpm databases before rpm 4.16.
- Roles (read-only users) and notification channels configured in the UI.
- v2: the central feed pipeline (`bifrost0x/varde-feed`) and feed mode as the default.
