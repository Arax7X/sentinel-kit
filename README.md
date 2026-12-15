# SentinelKit

![Rust CI](https://github.com/Arax7X/sentinel-kit/actions/workflows/rust.yml/badge.svg)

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

## Development

```bash
cargo test
cargo fmt --check
cargo clippy -- -D warnings
```
