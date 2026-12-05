# 0049 Programs outside the package manager are read on hosts with an agent

Status: Accepted

## Context
A host's packages are compared with its distribution's security data (ADR 0032, ADR 0047). What
a user installs outside the package manager is not: a release binary dropped into
`/usr/local/bin`, a tool unpacked under `/opt`, a program a snap or an installer script brought.
On a homelab host these are often the very services that face the network (a reverse proxy, an
exporter, a VPN, a backup tool), and many are Go or Rust programs. Varde already reads such
programs in container images: Go writes its toolchain and module versions into every binary, and
programs built with cargo-auditable carry their crate list (ADR 0036). The Go and crates.io
datasets are downloaded whole already (ADR 0047).

Two collectors read a host: the SSH inventory runs one fixed shell command, which the user has
pinned in `authorized_keys` (ADR 0030); the agent runs the same command and is a Go program on
the host. The agent runs as the system user `varde-agent` in a hardened service
(`ProtectSystem=strict`, `ProtectHome=yes`), so it cannot resolve `/proc/<pid>/exe` of other
users' processes, but it sees their command lines and can read files that everyone may read.

## Decision
- **The agent reads programs; the SSH inventory does not change.** The agent adds a
  `@@programs` section to the inventory output it already sends: one line per package of a
  program, with the program's path, the manager (`go` or `cargo`), the module or crate and its
  version. The server's inventory parser reads the section where it is present. The forced
  command in existing `authorized_keys` lines keeps working unchanged; an SSH-inventoried host
  has no programs section.
- **Where it looks.** The executables of running processes, taken from the first argument of
  their command line when that is an absolute path, and the regular files directly in
  `/usr/local/bin`, `/usr/local/sbin`, and up to three levels under `/opt`. Paths the package
  manager owns are left out: everything under `/usr/bin`, `/usr/sbin`, `/bin`, `/sbin`,
  `/usr/lib*`, `/lib*` and `/usr/libexec`, and files the dpkg file lists or the apk database
  name. Home directories, temporary directories, `/run`, `/proc`, `/sys` and `/dev` are refused
  in code, so the rule holds also under a service manager without a sandbox (OpenRC).
- **What it reads.** Only programs that carry Go build information or a cargo-auditable crate
  list; anything else is skipped and nothing else of the file is kept. At most 200 programs of
  at most 256 MiB each and 2 GiB in all per run, and a program whose path, size and modification
  time are unchanged is not read again.
- **How they are checked.** Each package of a program becomes a system workload of the host
  (`Path` set to the program), checked like a Go module or Rust crate of an image against the
  Go and crates.io datasets, on any distribution, also one without its own security data.
- **How they are fixed.** A program outside the package manager is updated the way it was
  installed; Varde names the program, its path and the fixed module version, and builds no
  package-manager command for it.

## Alternatives
- A new inventory command for the SSH inventory that lists program files: the forced command is
  pinned in each host's `authorized_keys`, so every user would have to install a new key line,
  and a shell cannot read Go build information without tools a minimal host lacks. Left for later.
- Reading `/proc/<pid>/exe`: exact even for deleted or renamed binaries, but needs root or ptrace
  rights the hardened agent does not have. The command line covers services started with an
  absolute path, which is how systemd starts them.
- Hashing every executable and matching hashes of known releases: no public source maps hashes
  to versions for the programs homelabs run.
- Snap and Flatpak metadata: their own version strings name the package, not the software's
  upstream release, and no advisory data uses them. Go and Rust programs inside a snap are read
  when they run.

## Consequences
- Hosts with an agent show the Go modules and Rust crates of programs installed outside the
  package manager, with the program's path; hosts read over SSH do not, and their page says so.
- Programs that are neither Go nor Rust (C, C++, Python scripts, Java outside images) stay
  invisible; the limitation stays in the roadmap.
- The agent reads more files on its host; it reads only the files named above, keeps nothing but
  the package list, and sends that to its own Varde only.
