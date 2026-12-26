# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.0] - 2026-12-26

### Added

- Programs installed outside the package manager are checked on hosts with an agent (ADR 0049):
  Go programs and Rust programs built with cargo-auditable in `/usr/local/bin`, `/usr/local/sbin`,
  under `/opt`, and those running services were started from. Their modules and crates are
  compared with the Go and crates.io data on any distribution. The system's page lists each
  program with the module versions it needs, and the updates list has a card for them, without a
  package-manager command.

### Changed

- A redesigned interface (ADR 0050). The navigation stands at the side and lists every page of
  the three areas; on a phone it stays a bar whose entries wrap. The front page shows the beacon
  on its hill, lit while an update is urgent. An app that needs an update is one row with the
  version, what it fixes, the line to copy and the way to the steps. Steps and evidence, settings,
  tables, forms, the timeline and the sign-in page share one set of components, in a dark and a
  light scheme. Every page keeps its address.

### Security

- Built with Go 1.27.5, which fixes GO-2026-7037, GO-2026-7038, GO-2026-7039, GO-2026-7049,
  GO-2026-7051 and GO-2026-7052 in `net/http`, `mime/multipart` and `encoding/json`.

## [0.1.0] - 2026-12-03

### Added

- The way back after an upgrade: a release starts on a database a newer release migrated, as long
  as the newer one changed nothing it cannot run on, so going back to the previous version needs
  no restore. A migration that breaks this raises the database's schema floor and is named in the
  changelog.
- The exact way to apply each update, in the terms of what deployed it (ADR 0048): a Compose
  command that runs from any directory with the project's name and files, the clicks in
  Portainer for its stacks and on Unraid's Docker page for its containers, the image pull for a
  container started with `docker run`, and for a host the package manager's command for exactly
  the packages an update fixes, also through `pct exec` on the Proxmox node for an LXC container.
  Varde shows these and runs nothing.
- `VARDE_WEBSSH_URL` (Settings › WebSSH): every command offers **Copy and open WebSSH**, which
  copies it and opens your WebSSH in a new tab to paste it on the host.
- Every package of hosts and container images is checked against complete public vulnerability
  data by default (ADR 0047): the Debian security tracker, Canonical's OVAL data for Ubuntu, the
  secdb files of Alpine, Wolfi and Chainguard, and osv.dev's exports for Go, PyPI, Maven,
  crates.io, RubyGems, Packagist, NuGet, AlmaLinux, Rocky Linux, openSUSE and RHEL. The files are
  downloaded whole, at most once a day and only for the releases and ecosystems present, so no
  request names a package or a version; matching stays local. Records without a severity of their
  own take the NVD score from Canonical's CVE data. `VARDE_VULNDB` (Settings › Package
  vulnerability data) switches it off; the settings list each dataset with its state.
- A security report on every app's page: the flaws by severity, grouped by the package that has
  them, with the installed version, the version that fixes all of a package's flaws, the CVE, the
  CVSS score, the dataset of each record and since when it is open. It downloads as CSV.
- A flaw's page names the CVE instead of a distribution's record ID, the dataset and the date of
  its data, and where its score comes from when the record rates nothing itself.
- Settings › Versions: **Read newer images from the registry before suggesting them** (off by
  default) and **Also suggest a new major version of a pinned tag**. `VARDE_UPSTREAM_TTL` sets how
  long a registry answer stands (default `6h`).
- The network scan keeps what a device states about itself (ADR 0046): manufacturer, model,
  firmware and serial number from the UPnP description, mDNS TXT records and SNMP ENTITY-MIB,
  the certificate, the page title and a favicon hash, the SSH host key (without logging in) and
  the MAC address from the ARP table where Varde runs on the segment. Each machine shows how
  far it is identified, the system page lists the fields, and the API has a `level` on
  machines; where Varde reads the ARP table, a device's services in the API include an `arp`
  entry with port 0.
- A device Varde does not recognise can be reported: the system page shows the evidence and
  offers an issue link and a download of it. The evidence holds the model facts and drops
  address, host name, serial number, MAC address and fingerprints. Varde sends nothing itself.
- The data package carries the security fixes that projects name only in their release notes
  (ADR 0044). For apps whose advisories are not complete, a version below such a release gets
  a finding to check yourself, with the release that fixes it and the lines of the notes that
  named it. It is never counted as affected and sends no notification; a project's own
  advisory decides where both describe the same flaw.
- The Gaps page offers the images Varde does not recognise as a list to download: repositories
  only, without versions, container or host names, and without images on registries of your
  own. Varde sends it nowhere; it is for attaching to a catalog suggestion.
- The inventory names the newest release of a container's image when it is newer than the
  version running, from the release tags of the data package. With registry versions on, Varde
  also lists the tags of images the package does not cover, findings or not.
- The data package carries advisories from osv.dev and, for apps whose projects publish no
  complete advisories, from the NVD (ADR 0042). Such apps (nginx, for example) get findings
  without the installation asking anyone; each finding says which source the record was read
  from, and a project's own advisory decides where both describe the same flaw.
- The data package carries the release tags of every catalog image (ADR 0041). Update
  suggestions name a tag the registry lists without registry versions switched on, and the
  version to update to is a release that exists: a fixed version an advisory names that was
  never published gives way to the next release that was.
- Generated catalog entries (ADR 0040): the daily data build writes entries for index images
  without a reviewed one, ships those that pass six checks (blob `generated`, ranked below
  reviewed entries, coverage at most partial) and publishes the readable list as
  `catalog/generated.md` and `.json` on the branch `data`.
- Release fixes (ADR 0040): the data package carries the package lists of the newest release of
  catalog apps (blob `releases`, each distinct package list once, within a size budget that
  serves reviewed apps first). A container's finding names the release that fixes how many of
  its image-package flaws and which stay open, for the platform of the container's host; Varde
  makes no extra request for it.
- A weekly check of the reviewed catalog (`cmd/catalogcheck`, workflow `catalog-check`) proposes
  corrections in one pull request, `catalog: weekly check`, once the secret
  `CATALOG_CHECK_TOKEN` exists.
- Edge image: every push to `main` is built and pushed to GHCR as `ghcr.io/bifrost0x/varde:edge`,
  signed with cosign. Until the first release it is also tagged `latest` there; releases then
  own `latest` on Docker Hub and GHCR. The Compose examples run `ghcr.io/bifrost0x/varde:latest`
  without further settings; `VARDE_VERSION` pins a version and `VARDE_IMAGE` names another
  registry.
- Data package (ADR 0039): with a trust root, an installation reads its advisories, the KEV list,
  EPSS scores and the recognition table from one signed package the project builds once a day,
  and asks no other source about its apps. Settings › Data package shows what is in use and
  updates it on demand; asking GitHub about apps the package does not cover is a switch, off by
  default (`VARDE_DIRECT_QUERIES`). The project's trust root is built in, so this is the
  default; `VARDE_MODE=direct` keeps the direct queries. The package is built by `cmd/packagebuilder` and a
  daily workflow; `cmd/vardekeys` makes the keys offline (`docs/data-package.md`).
- Recognition beyond the catalog (ADR 0038): a first-party index of image repositories and the
  projects that publish them is built into the binary, so apps without a catalog entry are
  recognised and checked against their project's advisories without any download. The uplink
  switch under Settings changes between the free data and a subscription at runtime.
- Wider detection (ADR 0036):
  - Python, PHP, Ruby, .NET and Java packages in images, and Rust programs built with
    cargo-auditable, are checked against their OSV ecosystems, each in its own version order (image
    reader format 3; migration 0028 marks reads that stopped at a size bound).
  - Wolfi, Chainguard, openSUSE Tumbleweed and Red Hat Enterprise Linux / UBI images and hosts are
    checked against their distribution data.
  - Integrations for Synology DSM, QNAP, TrueNAS, Unraid and Home Assistant OS read the system's
    own version and check it against advisories; the scan offers them on devices it recognises.
  - Scans ask every address by mDNS and SSDP and name printers, speakers and smart home devices by
    what they announce; with `VARDE_SNMP_COMMUNITY` or an SNMP v3 user they read the system
    description of switches, UPS, printers and NAS.
  - Docker Engine and containerd from Docker's own repositories are checked against their
    advisories; FRITZ!OS and the firmware of each UniFi device are recorded per system.
- History (ADR 0035): every finding records when it was opened, reopened and resolved, and why it
  ended: an update (with the version before and after), the package removed, the container or
  system gone, or the advisory no longer applying (migration 0027; existing findings start with
  their known dates). "History" under Findings shows what was fixed per period and system, the
  median time to fix per priority, what has waited longest and a timeline; each finding shows its
  own history next to the actions taken on it. The page prints as a report and exports as CSV.
- Findings are grouped by what fixes them: one card per container (pull a newer image and recreate
  it), per system's packages (install the updates, with the command) or per app, most urgent
  first. Grouping by package and one row per advisory remain. The overview leads with the number
  of urgent updates to do and shows them right below the counters; "KEV" reads "exploited".
- Installing the agent tests right away whether the host reaches the server's agent port
  (`varde check-server`) and names the reason when it does not, instead of a silent "not
  connected". The guide keeps offering the hosts whose agent did not get through, also after
  another host's agent connected. The removal commands for the agent say that they run as root.
- `varde backup <file>` writes a consistent backup of the database, the agent CA and the keys
  while the server runs; `varde restore <file>` unpacks one into an empty data directory.
- `VARDE_HOST_ADDRESS` names the machine Varde runs on in the network: it ties "this host" to its
  scan record and is the server address agents are given.
- A suppression can be lifted on the finding's page. An advisory source that keeps failing for two
  days becomes a notice.
- Distribution data is read the way each distribution publishes it: binary package names on
  AlmaLinux, Rocky Linux and openSUSE, the kernel at the running version (not headers or
  `linux-libc-dev`, which are left out of images), source versions of Debian packages, Ubuntu Pro
  records for LTS releases past standard support, notices where a release has no per-CVE records
  (Debian 11), and Raspberry Pi OS as Debian. Distroless images are read from `status.d`; images
  whose package database Varde cannot read (rpm before 4.16) say so instead of looking clean.
- Attack paths (ADR 0034): every analysis builds the ways an attacker gets in, from the internet
  (proxy routes under public domains) or the LAN (scanned and listening services, published
  ports), through a flaw in a reachable service or a library it uses, out of a container
  (privileged, Docker socket, host root, shared kernel), to root, from an LXC guest to its Proxmox
  node, to containers on the same Docker network and to the next machine. "Attack paths" shows
  each path step by step with the fix that cuts it; the overview shows the top three.
- Background noise: findings no path uses, with the reason (physical access only, a local flaw on a
  machine no path reaches, a container nothing reaches, a package no listening service uses), have
  their own page and stay at P3 (P2 when known exploited). Findings on a path from the internet
  become P1 when known exploited or CVSS 7+, amplifiers and LAN paths at least P2. Findings carry
  a badge and a filter; notifications name the path (migration 0022).
- The inventory command reads the sockets a host listens on, in new sections older readers skip
  (migration 0021); the Docker collector reads the settings that decide what a
  container can do on its host. Distribution records without a severity take the CVSS vector of
  their CVE, so the attack vector of package findings is known.
- Container images on AlmaLinux, Rocky Linux and openSUSE (rpm 4.16+ SQLite database) have their
  packages checked; the database is read by a bounded reader of the file format, never by SQL.
- The dependencies of apps in container images are checked: the Go modules and toolchain compiled
  into the program the image runs (read as a stream, only the build information is kept) and the
  npm packages of the app's `package-lock.json`, against the Go vulnerability database and GitHub's
  npm advisories on osv.dev, including known malicious npm packages.
- Images on `ghcr.io/<owner>/<repo>` without a source label get a derived catalog entry like
  labelled ones; a guessed repository that does not exist is no failing source.
- UniFi devices with a newer firmware on offer are listed as a notice, with model, address and
  version.
- Varde tells when a host's updates wait for a restart: a newer kernel is installed than the one
  running (also Proxmox kernels), or Debian's or Ubuntu's restart note is set. The systems list,
  the system's page and the overview show it (inventory command version 3, migration 0020).
- Issues in the packages of a container's image that no newer image fixes yet are counted on the
  container ("without fix"), like those of host packages.
- The packages of container images are checked against their distribution's security data and
  reported on the container, with a newer image as the action (ADR 0033). Agents read the images of
  their own containers when "Read the package lists of images" is on; the server keeps an agent's
  record only for images its own containers use and never over another source's (migration 0019).
- Every installed package of every host is checked against its distribution's security data
  (Debian, Ubuntu, Alpine, AlmaLinux, Rocky Linux, openSUSE Leap), not only those of catalog apps:
  each update that fixes a vulnerability is a finding with the version that fixes it. osv.dev
  evaluates the installed versions in batches; only affecting records are downloaded and kept until
  they change. Debian's "unimportant" issues are dropped; issues without a fix yet are counted per
  package on the system's page ("without fix", migration 0018) and become findings once an update
  fixes them. Switched with the osv.dev source, which the guide now asks for (ADR 0032).
- UniFi integration (UniFi Network 9.0+): the client list with address, MAC and name, through the
  official integration API with a view-only API key. Devices the scan recognises as UniFi OS,
  OPNsense or Fritz!Box offer their connection; Portainer hosts point to the agent.
- Project skeleton: `varde server` with `/healthz`, `varde healthcheck`, `varde version`.
- Hardened container image (distroless static, non-root, read-only compatible).
- CI: lint, race tests, fuzz smoke, govulncheck, license headers, image size budget and smoke test.
- Architecture decision records, threat model draft, brand assets.
- Local Docker inventory through a read-only socket proxy, event-driven with periodic resync.
- SQLite state store with embedded migrations.
- `/readyz`, `/api/v1/hosts`, `/api/v1/workloads` with manual entries (static bearer token).
- Refusal to start with a directly mounted Docker socket unless explicitly allowed.
- App catalog with 33 verified seed entries, strict loader and local overrides (`VARDE_CATALOG_DIR`).
- Identification of containers and manual entries, with version resolution from labels and tags.
- Direct-mode advisory sources: GitHub repository advisories, CISA KEV, FIRST EPSS; OSV and NVD opt-in.
- Matching engine with alias deduplication, evidence and fixed versions; `/api/v1/findings`, `/api/v1/sources`.
- Hardened outbound HTTP client with optional egress allowlist and custom CA bundle.
- Exposure detection (label, Traefik routes, port bindings) and P1/P2/P3 prioritisation.
- Finding lifecycle (acknowledge, snooze, suppress with reason and expiry) with audit log.
- Notifications via ntfy, Gotify, signed webhook and SMTP; P1 immediately, daily and weekly digests.
- Web UI: overview, findings with lifecycle actions, inventory with manual entries, coverage with
  gap suggestions, hosts, sources, settings. Dark and light theme, works at phone width.
- Accounts: one-time setup token, argon2id passwords, server-side sessions, CSRF protection,
  login throttling, trusted-proxy handling, strict Content Security Policy.
- API tokens with `read` or `write` scope; `GET /api/v1/status`, `POST /api/v1/scan`;
  OpenAPI 3.1 description in `docs/api/openapi.yaml`.
- Runtime settings (exposure domains, digest schedule, opt-in sources, policy thresholds) editable
  in the UI; environment variables take precedence and lock the field.
- `/metrics` in Prometheus text format (authenticated).
- `varde agent` for further Docker hosts: one-time enrollment tokens, internal CA, mTLS push on a
  separate listener (`VARDE_AGENT_LISTEN_ADDR`, default `:8443`), certificate pinning, immediate
  revocation, automatic rotation, `varde healthcheck agent`.
- Hosts that stop reporting and public routes Varde cannot assess are shown as blind spots and
  included once in the daily digest.
- Example deployments in `deploy/`.
- Signed central feed client (`VARDE_MODE=feed|hybrid`): Ed25519 trust root with rotation chain,
  rollback and freeze protection, content-addressed zstd blobs with size limits, staged atomic
  installation, mirrors and air-gapped import from a directory or tarball, stale-feed notice.
  The catalog can now be replaced at runtime. `cmd/feedbuilder` (development only, `-tags feeddev`).
- `varde reset-password <user>` for locked-out installations (run inside the container).
- Release workflow for signed multi-arch images with SBOM and provenance (runs only on version tags).
- Documentation: architecture, performance measurements, release procedure, security review.
- Findings grouped by app and running version, with one target version that fixes them together.
  The target prefers the running release line; a new major version is flagged, with the best
  update on the current line shown next to it. The flat view stays available.
- The overview separates new findings from acknowledged ones; the top bar beacon and the counters
  follow new findings only.
- Databases, Docker socket proxies, update helpers and Varde itself no longer count as coverage
  gaps; any unidentified image can be marked as "not an app" (audited, reversible).
- Plainer wording for findings Varde cannot confirm and for unknown versions, each with the next
  step.
- Network page: allow private ranges, scan them for hosts and services, and see what Varde reads
  each device as. Intercepted ports (a router redirecting DNS) are detected and ignored.
- Agentless integrations through official interfaces: the Proxmox VE API with a read-only token and a
  pinned certificate (nodes, VMs, containers with addresses), and Docker hosts through the Docker
  Engine API over SSH with a key restricted to `docker system dial-stdio`. Each can be switched on
  and off; agents remain optional.

### Changed

- Lower memory use: the data package is installed shard by shard and Debian's security tracker
  is read an issue at a time; the first start peaks at about 130 MiB instead of almost 300 MiB,
  and freed memory is returned after each refresh. Advisories are stored compressed, which
  shrinks the database by about 40 %.
- The interface starts from apps instead of findings (ADR 0043). The front page lists what
  runs, each app under what it needs: a card with the one version to install, why, and the
  image line to copy, or a quiet row that says what "nothing" rests on. Each app has a page
  with the steps to update it and, below, the flaws behind it. The areas are Apps, Updates and
  Setup; every earlier page keeps its address. Priorities read "Update now", "Update soon",
  "Next update" and "Check yourself" on the pages; P1 to P3 stay the names in notifications,
  the policy and the API.
- The list of updates, a flaw's page, the machine pages and the settings follow the same
  design: cards with one update each, evidence in plain words with the long parts folded,
  settings ordered by what people come for with the rest under "Advanced".
- The reminder that the connection is not encrypted appears in the Setup area and among the
  setup steps, no longer above every page. An untrusted TLS proxy is still named everywhere.
- The overview counts updates, not findings: one container or system to bring up to date is
  one, whatever number of advisories it fixes. A small homelab showed over 1,000 findings for a
  few dozen updates. The findings stay complete under Findings and in the API; the digests and
  the urgent message name the updates too ("2 updates (8 findings)").
- A known exploited flaw is never background noise: Varde cannot see firewalls, port forwards or
  every service, so "no way in" is a guess. It is listed as unclear and keeps its priority. Only
  a flaw that needs physical access stays in the noise.
- A flaw in a package of a container's image that nothing says is exploited (not in CISA KEV,
  EPSS below 0.10) and that no attack path uses is P3: it goes into the weekly digest and is fixed
  with the image's next regular update. On a container reachable from the internet the priority
  stays as before.
- Attack paths: a flaw in a library of an image or of a service opens a path only when it is
  known or likely to be exploited (CISA KEV, or EPSS from 0.10) and its attack vector is known.
  Before, any such flaw with a remote or unknown vector did, which put a path on nearly every
  container. The others are listed as unclear, with the reason. Paths are named by what they end
  on, and paths with one way in and one fix share a card.
- PostgreSQL, Redis, Valkey, MariaDB, MySQL, MongoDB and Memcached in their official images, and
  CyberChef, are catalog entries: they are compared with their own advisories. Before, the
  databases were helpers and only the packages of their images were checked. The entries are
  written from known facts and say so; they await a review against the live sources.
- The overview shows the setup guide in full only while Varde knows nothing. After that it is
  one line under the numbers that opens on a click and can be hidden.
- The Gaps page says what is checked for supporting containers, for apps with partial or limited
  advisory data and for versions Varde is still finding out; the Advisory data page lists per
  app what it is compared with and how many advisories are known; the Systems page says what a
  network scan can tell and how a machine gets listed; a connected Proxmox names the step that
  reads its guests.
- `deploy/compose.yaml` starts without any edit and publishes the web interface on port 8080 for
  the local network (before: `127.0.0.1` only). The reverse-proxy settings are one marked block.
  On a machine that is reachable from the internet, bind the port to `127.0.0.1`.

### Fixed

- A flaw in an image package without a fixed image upstream no longer asks, on its own page, for a
  newer image and a pull; it says what the app's card says. On a phone, long image references and
  the history no longer widen the page, and commands are no longer squeezed beside the copy
  button. The settings set each switch's explanation as a hint under it.
- With the shipped Compose file on rootless Docker no image package was read: one container whose
  files the engine refused (the read-only socket proxy) stopped the reading of every image. Only a
  refusal for all containers stops it now.
- A container whose app is not in the catalog counted as "not checked" although the packages of
  its image were read; the front page could say "All clear" while most containers were never
  compared. Cards and the overview now say how many packages were checked and why some were not.
- An image built on the host got "wait for the next release". The card and the pages now say to
  rebuild it with the newest base image, with the Compose command when it is a service.
- Snoozing had no effect on the pages: snoozed flaws kept their app among the updates, with their
  priority and severity. They now leave the front page's updates, the list of updates and the
  counts; an app whose flaws are all snoozed waits under **Snoozed** with what brings it back, its
  page lists the flaws marked "snoozed", and **Wake them now** takes the snooze back. The API and
  the notifications are unchanged.
- A card whose flaws are serious but unreachable no longer calls them "minor flaws"; cards show
  their flaws by severity, and containers of one image that need the same update share one card.
- A container with flawed packages in its image no longer gets "Pull a newer image" when no
  newer image exists (ADR 0045). Varde decides for each such container whether a newer image
  exists and what it fixes, from the data package and, with registry versions on, from the
  registry (a `HEAD` request for the running tag, the newest tag of the same variant and major
  version). It suggests an image only when that image fixes at least one flaw and says how many
  it fixes and introduces; otherwise the card says "No fixed image upstream yet" or why Varde
  cannot tell.
- "Update now" needs an update that fixes an urgent flaw. Urgent flaws without one are under the
  new state "Mitigate now", still notified at once, with steps to limit the risk: restrict who can
  reach the container, a Dockerfile that builds the image with the distribution's package
  updates, or a snooze until a fixed image appears.
- A flaw known to be exploited in a package of an image is urgent only when the package serves
  what the container exposes (the program it runs or a library such a program loads). Any other
  package is "in the image" and at most "update soon"; the card names the package.
- Notifications about image packages say what Varde knows of a newer image instead of asking to
  pull one.
- A flaw behind the way in of an attack path is no longer urgent because of the path. Only the
  flaw a path starts with was meant: fixing it cuts the path. Containers that share a Docker
  network with a public one all became P1; a flaw behind the way in is now at least P2 on a
  path from the internet and keeps its priority on one from the LAN.
- A workload without open findings says what that means: "none found" only where it was
  compared with complete advisory data, "none known" with the reason where the project's data
  is incomplete, and "not checked" where nothing could be compared.
- An advisory that only says from which version a flaw exists no longer keeps every later
  version affected without an update to name. Another record of the same flaw gives it its
  end: patched versions are cleared, the others get the fixed version, and the finding says
  which record it came from (ADR 0042).
- A finding names one version to update to. Its page said "update to" the advisory's own fixed
  version, a second version that fixes most advisories, and put a third into the image line.
  The analysis now chooses one (the fix on the running release line when that line fixes the
  finding, else the newer line), and the page, its image line and the notification name it;
  the advisory's fixed version and what only a newer major version fixes are said beside it.
- An advisory that names only a package of another project (a runner beside the server, a
  library the report blames, a sibling image of the same author) no longer counts as affected
  for apps without a reviewed package list: it is shown as "needs a check" with the package it
  names, is not prioritised and does not notify, and its versions are no update target of the
  app. Beside a package of the app itself, the other project's entry is left out.
- Existing findings stay active when an image's package inventory is incomplete or unavailable;
  only sufficient evidence resolves them, preserving acknowledgements and notification history.
- Update targets no longer count advisories with incomparable or missing alias version data as
  confirmed fixed, including apps with package filters.
- Weekly digests obey their configured hour as well as weekday, including after downtime.
- Grouped advisories keep the highest urgency across workloads and remain new while any copy
  is open; the advisory link points to a real finding awaiting acknowledgement.
- Agents retain pending image-package reads when the server requests a full snapshot, so a
  restored server database receives the packages with the recovered container inventory.
- A page failed with "internal error" when the database was too busy to record the visit, for
  example while a large inventory was being stored. The visit is recorded by a later request.
- New catalog entries reached installations only with the next daily data package, since an
  installation uses the package's catalog in place of its built-in one. A package is now built
  whenever the catalog or the index changes on `main`.
- The Gaps page shows the share of recognised apps as a number and counts each section; the
  supporting containers name their machine.
- Installing the agent on a host that had an agent of another Varde server, or one revoked
  here, reported it as updated while it never connected. The installer now replaces an
  enrollment this server does not know, so installing again repairs it.
- The address offered for the agent port was the name the browser used, which behind a reverse
  proxy is the proxy's; the configured `VARDE_HOST_ADDRESS` comes first.
- A finding in a package of a container's image named the container with the package's fixed
  version as if it were the app's ("Update cyberchef to 1.2.1-r0"). The page now says that the
  image is affected, that the version is the package's, and what an update does.
- Every page says so while advisory data is still being fetched; early results looked like all
  there is, and the Gaps page asked for a version label while the registry was still being asked.
- Tables with long image references or versions left their panel.
- The Compose examples start on hosts without IPv6: the socket proxy binds IPv4 only
  (`DISABLE_IPV6`). It exited in a loop where the kernel has IPv6 switched off.
- The network scan no longer shows more than 100 percent: probes that are tried again count
  towards the total.
- Opened over plain http while cookies are HTTPS-only (`VARDE_BEHIND_TLS_PROXY`,
  `VARDE_COOKIE_SECURE=always`), the sign-in says so and names the two ways out, instead of
  "Request blocked. Reload the page and try again."
- The builder's store is published compressed on the branch `data`. It holds the text of public
  advisories, whose proofs of concept quote credentials; as plain text it raised a
  secret-scanning alert on the repository with every build.
- The agent installer runs its connectivity diagnostic from a temporary root-owned copy instead
  of the agent-writable installed binary, preserving the privilege boundary on reinstall and
  supporting upload directories mounted with `noexec`. A diagnostic that cannot be staged is
  skipped and no longer fails an installation that already succeeded.
- Rejected JAR entries consume their decompression allowance, including CRC errors and false
  size declarations, so malformed archives cannot bypass the shared package-reader budgets.
- A failed digest is retried after a minute, then at doubling intervals up to an hour; only
  completed work advances the daily success time. A digest that was delivered but could not be
  recorded is not sent again. Unsent findings follow a priority downgrade into the appropriate
  digest.
- App and image-package findings use the same identity when counting overlapping advisories.
- Registry token realms respect registrable domains, including multi-label and private public
  suffixes: a registry and a token service that are separate names directly under such a suffix
  (two hosts under `duckdns.org`, for example) no longer count as one domain, and the image check
  names the refused realm. The roadmap now describes the language metadata readers already implemented.
- A container recreated under the same name (`docker compose up -d` after a pull) keeps its
  findings: they were all resolved and opened again, so the update's fixes could not be told
  apart, acknowledgements were lost and urgent findings notified again.
- A network scan no longer loses hosts from one run to the next: attempts that got no answer are
  tried again, slower and with a longer timeout, and the default rate is lower (100 attempts per
  second, 32 at a time), which a UniFi router and Docker Desktop over WLAN dropped at 300. A device
  is removed only after it missed two scans in a row and is marked after the first (migration
  0025).
- Image package reads carry a reader format: images read by an older reader are read again after
  an upgrade instead of waiting a week (migration 0024). Go programs in `/usr/local/bin` (gosu, for
  example) are read as well.
- A Go or npm advisory naming two modules of one program gives one finding per module, each with
  its own update, instead of one finding whose update fixed only one of them. The findings table
  is rebuilt without its (workload, advisory) uniqueness for this (migration 0026, every row kept);
  an existing Go or npm finding moves to its module's ID with its state, instead of being resolved
  and opened again after the upgrade.
- SQLite keeps temporary data in memory: in the read-only container it found no temp directory and
  failed with "disk I/O error" on larger sorts and table rebuilds.
- A Debian notice followed by a second notice for the same package keeps the package affected
  until the second fix is installed.
- The action for a package of an image names the package: "a newer image whose brotli is 1.2.8 or
  later", not "a newer image with 1.2.8", which read like an image version.
- The UniFi setup no longer claims that a View Only admin can create an API key: UniFi has no
  read-only keys and lets only an admin with full rights create one, and the place of the setting
  differs between Network versions.
- Buttons in the device list ("Connect Proxmox", "Install the agent") were drawn as empty white
  boxes.

### Security

- The parsers of the vulnerability datasets bound what they keep while reading, secdb files are
  read a package at a time, and a record too large for the cache is skipped instead of failing
  its dataset.
- Text an image controls no longer changes a copyable command: paths in commands are printable
  ASCII only (PowerShell also ends a quoted string at typographic quotes), and the Dockerfile
  suggested for a rebuild checks the image's user and reference.
- Built with Go 1.27.4, which fixes GO-2026-6859 in `net/http`.
- Login, setup, password change and agent enrollment reserve throttle attempts atomically; waiting
  for password hashing is bounded.
- Stricter validation of the return path after login; the return path works again.
- Feed manifests bound each blob's declared size; the API limits request bodies before
  authorisation; agent snapshots are refused once the host is revoked; development feed roots need
  `VARDE_FEED_ALLOW_DEVELOPMENT_ROOT=true`.
