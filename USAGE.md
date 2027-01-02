# SentinelKit

SentinelKit is a defensive local Linux posture auditor written in Rust.

It reads only local system configuration and `/proc` state. It does not scan remote hosts, exploit services, capture traffic, or change system settings.

## Checks

- SSH root-login and password-authentication policy
- Kernel forwarding, redirects, and reverse-path filtering
- Duplicate UID 0 accounts
- Permissions of password files, SSH host keys, and sudo and SSH settings
- Login umask
- Libraries that `/etc/ld.so.preload` forces into every program
- Locally observed TCP listeners
- Text and JSON reports

## Usage

```bash
cargo run
sudo cargo run -- --json
```

Running without elevated privileges is sufficient for most readable system checks.

## Linux support targets

| Distribution family | Status |
|---|---|
| Debian / Ubuntu | Primary target |
| Arch / Arch-based | Supported |
| Fedora / RHEL | Supported |
| Alpine | Basic `/proc` checks |

The auditor reads `/proc` and standard configuration files; it does not replace a full compliance framework.

## Development

```bash
cargo test
cargo fmt --check
cargo clippy -- -D warnings
```

## Snapshots and pipelines

```sh
sentinel-kit --root /mnt/image --fail-under 80
```

`--root` audits the files of a mounted image or copied system. `--fail-under` exits with status 1 when the score is lower. Empty passwords, weak SSH settings and weak kernel hardening are reported.

## Shorter report

`sentinel-kit --min-severity medium` lists only medium and high findings. The score still counts everything.

Listening ports that only the machine itself can reach are marked `local only`.

Files that could not be read are named under the score, because their checks did not happen. Use `sudo` for a full report.

## Markdown report

`sentinel-kit --markdown > audit.md` writes the findings as a table for a ticket or an audit note.

## Changes since last time

```sh
sentinel-kit --json > baseline.json
sentinel-kit --baseline baseline.json --fail-on-new
```

`--baseline` marks findings that are `NEW` and lists the ones that are fixed. `--fail-on-new` exits
with status 1 when a listed finding is new, so a scheduled job only complains about changes. A changed
list of listening ports counts as new; add `--min-severity low` to leave that out. Save the baseline
without `--min-severity`. Nothing is called fixed while a file could not be read.
