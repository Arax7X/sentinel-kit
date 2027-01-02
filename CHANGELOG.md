# Changelog

## Unreleased

- A library in `/etc/ld.so.preload` is reported as high, and the file is checked for loose permissions.
- An account with an empty password field in `/etc/passwd` is reported.
- Every file that `sshd_config` includes is read, from any folder and from other included files.
- Cutting the output short, as with `| head`, no longer ends in a panic.
- Kernels that let any user load BPF programs are reported.
- Password files, SSH host keys, and sudo and SSH settings that the wrong people can read or change are reported.
- `PermitRootLogin yes` is low, not high, when no password can log anyone in.
- Password logins are not reported when `AuthenticationMethods` asks for a key every time.
- accept_source_route 1 is reported.
- dmesg_restrict 0 is reported.
- ptrace_scope 0 is reported.
- fs.suid_dumpable 1 is reported.
- CBC and arcfour ciphers are reported.
- IgnoreRhosts no is reported.
- StrictModes no is reported.
- ICMP redirects are judged for each interface: `all` set to 0 no longer hides an interface that still accepts them, and a router that has them off per interface is not reported.
- Password logins that PAM still allows through keyboard-interactive are reported, although `PasswordAuthentication` is `no`.
- `NOPASSWD: /bin/ls, PASSWD: ALL` is no longer reported, and `ALL` after a second `(user)` is.
- A sudo rule followed by a comment, or written for a user ID such as `#1001`, is no longer missed.
- Missing SYN flood protection is reported.
- PermitUserEnvironment is reported.
- Host-based SSH login is reported.
- Sudo rules that allow every command without a password are reported.
- `--baseline` marks new and fixed findings since a saved `--json` report, and `--fail-on-new` fails a job on new ones.
- Password logins left at the sshd default (the setting absent or commented out) are now reported.
- An SSH setting written above the `Include` line now wins over the drop-in files, as it does for sshd.
- `--markdown` writes the report as a table.
- A lower-case `include` and quoted values in the SSH settings are read, so risky logins are not missed.
- A `Match` block in an SSH drop-in file no longer hides the settings in the files after it.
- Reverse-path filtering set on each interface (Fedora, Arch) is no longer reported as off.
- Files that could not be read are listed instead of passing silently.
- Ports that only accept connections from the same machine are marked `local only`.
- With `--root`, the report names the audited system from its `/etc/hostname`.
- Root login by key only (`prohibit-password`) is now low, not high.
- SSH drop-in files, `Key=value` and first-value-wins are handled as sshd does
- A umask written as 0022 is found
- Loose reverse-path filtering (2) is no longer reported as off
- Listening ports are listed in number order

## 0.1.0

- Initial local Linux posture report
- SSH, kernel, account, filesystem, and listener checks
- Text and JSON output
