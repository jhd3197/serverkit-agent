# ServerKit Agent Changelog

All notable changes to the **ServerKit agent** are documented here.

The agent is versioned and released independently from the ServerKit control
panel. Release builds are produced by the `Agent Release` workflow and tagged
`vX.Y.Z`; each tag publishes Linux (amd64/arm64) binaries + `.deb`/`.rpm`,
Windows (x64/arm64) `.msi` installers, and a multi-arch Docker build. Registry publication requires a configured publisher.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [1.4.2]

The container build now cross-compiles on the native builder and checks the
embedded Go architecture against the requested platform. The prior Dockerfile
selected amd64 for both amd64 and arm64. The 1.4.1 release was stopped before
publication. Use 1.4.2 for the complete set of packages.

## [1.4.1]

Build Windows installers with native archive extraction and skip empty RPM
debug packages for stripped Go binaries. Test packages on pull requests before
publishing the image or release. The 1.4.0 tag did not produce a full release.

## [1.4.0]

Upgrade both previous builds labeled 1.3.0. This release gives the permission
levels and reliability updates their own version. The release includes the
source commit and checksums. Published files are never replaced on reruns.

### Fixed

- Commands now run on a bounded worker pool (`security.max_concurrent_commands`,
  default 8) instead of on the websocket read loop, so long commands no longer
  stall pings and drop the connection. When all workers are busy the command
  is answered immediately with an "agent busy" error. Socket writes are
  serialized and shutdown cancels running commands.
- Reconnect backoff is capped without overflow and jittered (+-20%).
- Service checks are bounded by a timeout (default 5s, per-check
  `timeout_seconds`, clamped 1-30s) and report `timeout` instead of hanging;
  new `http` custom check type.
- Data races on auth credentials and the monitor reporter state.
- Log files are created `0600` (dirs `0750`); existing files are tightened.

### Added

- **Permission levels** (`monitor` < `protect` < `full`), set in
  `permissions.level` of `config.yaml` and changeable only locally. A config
  without the key keeps today's behaviour (`full`).
  - `monitor`: report-only. No websocket/poll session, no subscriptions, no
    terminal; the agent only sends signed `POST /api/v1/agent/report`
    requests (HMAC-SHA256 over `timestamp.nonce.sha256(body)`, random nonce
    per request) with metrics and service checks.
  - `protect`: only security actions run: `firewall:allow_port`,
    `firewall:deny_port`, `firewall:status`, `firewall:allow_ip`,
    `firewall:deny_ip`, `fail2ban:status|ban|unban`,
    `crowdsec:decisions:list|ban|unban`,
    `cloudflare:origin_lock:status|apply|remove`. Everything else is
    rejected (and recorded in the Activity log) before any handler runs;
    handlers above the level are not even registered.
- New security handlers (fixed argv, no shell, strict input validation). The
  Cloudflare origin lock restricts 80/443 to Cloudflare's published ranges via
  `ufw` (embedded fallback list, live refresh when reachable), never touches
  SSH, and refuses when `ufw` is missing or inactive.
- Service checks (web server, PHP-FPM, MySQL/MariaDB/PostgreSQL, disk/CPU/
  memory thresholds, optional `monitor.checks`) sent with heartbeats and
  monitor reports. Registration, auth and heartbeat payloads carry
  `permission_level`.
- `serverkit-agent permissions show|set <level>` (root, typed confirmation or
  `--yes`, restarts the service); `register --level`; `install.sh --level`
  / `--reconfigure` / `--yes` and `install.ps1 -Level` / `-Reconfigure` /
  `-Yes`. The level appears in `status` and the IPC status.

### Changed

- Installing without `--level` shows a menu on a terminal; non-interactive
  installs default to `full` with a loud warning. Re-running the installer
  with a different level on an installed agent is refused without
  `--reconfigure`.

## [1.3.0] - 2026-10-26

### Added

- **`ssh:keys:add` / `ssh:keys:remove` / `ssh:keys:list`** (capability
  `ssh.keys`, Linux with root or passwordless sudo) — manage one user's
  `authorized_keys` without handing the panel raw file writes. Keys are
  matched by key material, written atomically, serialized host-wide, and a
  failed read is never mistaken for an empty file. Optional key options,
  `expiry-time=` on OpenSSH 8.2+, and creating the login user. Used by the
  Faro extension's access grants.
- **Pair straight to ServerKit Cloud** — an agent on a machine with no panel
  can enrol with Cloud directly and become a server once approved.

### Fixed

- `packages:list` on Debian/Ubuntu reads the installed set with
  `dpkg-query` (apt-get has no list subcommand, so it exited 100).

## [1.2.0] - 2026-07-25

### Added

- **Fleet v2 capability pack** — lights up three panel surfaces that were
  dormant because no shipped agent advertised their capabilities:
  - **`doctor:probe`** (capability `doctor.probe`) — one batched round trip
    returning per-unit active state + root-fs disk percent, so a fleet-doctor
    sweep is a single call per box instead of N `systemd:status` calls plus
    `system:metrics`. Read-only; unknown units reported absent, never an error.
  - **`survey:read`** (capability `survey`) — the read-only Observe "flight".
    The panel ships a declarative probe catalog as untrusted input; the agent
    runs it against a FIXED allowlist of read-only primitives (file-exists,
    glob, parse-light, unit-status, socket-list, process-names, cert-meta) and
    can only combine them — never a shell command, never whole-file contents,
    never private keys. Size- and time-bounded, partial-safe.
  - **`systemd.restart` capability** — the restart handler already existed; it
    is now advertised only when the agent can actually escalate (root or
    passwordless sudo), so a `NoNewPrivileges` deb install never lights up
    repair buttons it cannot honor. Response conforms to `{restarted, unit}`.
  - **`cron:update`** (capability `cron.update`) — edit a crontab entry in
    place via an atomic whole-table rewrite; disabled state and the
    `# ServerKit: <name>` comment are preserved. Because ids are
    content-derived, an edit returns the fresh Entry (new id) for the panel to
    adopt.
- **Self-reported footprint** — `system_info` now includes the agent's real
  `install_dir` (running binary's directory) and `config_dir` (directory of the
  loaded config file), so the panel's target-aware UIs (File Manager quick
  links) reflect the actual install instead of assuming installer defaults.
- **Native Windows experience** — Windows service host, native first-run setup
  wizard, system tray, dark-mode aware UI, and an MSI installer that opens the
  pairing wizard right after install (no browser or external WebView2 runtime
  required). ARM64 Windows builds included.
- **Desktop console UI** — embedded React UI (`agent/ui`) served over local IPC
  for status, logs, activity, and actions.
- **Pairing flows** — short-code and passphrase pairing with keypair enrollment
  and the `sk1` connection-string format.
- **Dual transport** — Socket.IO/WebSocket primary transport with automatic,
  permanent fallback to HTTP polling when the WebSocket connection flaps.
- **Remote operations** — handlers for files, packages, services, cron, sudo,
  Docker (incl. extra ops), Cloudflare tunnels, runtime management, and streamed
  job progress.
- **Capability probing** — host capability detection reported to the panel and
  re-sent on a periodic cadence; system info pushed and persisted.
- **Self-update** — built-in updater with periodic version checks.

### Fixed

- Stopped dropping capability/system-info payloads on transient `/poll` failures.
- Resolved silent failures around empty logs, dead WebSocket connections, and
  locked-out agents.
- Windows builds use the `-H=windowsgui` subsystem so Start-menu launches no
  longer flash a stray console window; CLI subcommands still re-hook stdio when
  run from a real terminal.
- Pinned the Go toolchain to 1.23 for CI compatibility; fixed Docker and MSI
  (WiX v5) builds in the release workflow.

## [1.0.4] - 2026-03-28
## [1.0.3] - 2026-03-24
## [1.0.2] - 2026-03-03
## [1.0.1] - 2026-01-24
## [1.0.0] - 2026-01-24

Initial tagged agent releases: cross-platform Go agent with HMAC-SHA256
authentication, Docker integration, system metrics, and auto-reconnect, plus the
multi-platform release pipeline (binaries, `.deb`/`.rpm`, MSI, Docker).
