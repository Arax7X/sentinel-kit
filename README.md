# SentinelKit

![Rust CI](https://github.com/Arax7X/sentinel-kit/actions/workflows/rust.yml/badge.svg)
![Release](https://img.shields.io/github/v/release/Arax7X/sentinel-kit)

SentinelKit is a defensive local Linux posture auditor written in Rust.

It reads only local system configuration and `/proc` state. It does not scan remote hosts, exploit services, capture traffic, or change system settings.

## Checks

- SSH root-login and password-authentication policy
- Kernel forwarding, redirects, and reverse-path filtering
- Duplicate UID 0 accounts
- Login umask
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
