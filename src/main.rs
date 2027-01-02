/// `println!`, except that a reader that stops early, as `head` does, ends the
/// program quietly instead of with a panic.
macro_rules! println {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        if let Err(error) = writeln!(std::io::stdout(), $($arg)*) {
            if error.kind() == std::io::ErrorKind::BrokenPipe {
                std::process::exit(141);
            }
            panic!("failed printing to stdout: {error}");
        }
    }};
}

/// `print!`, except that a reader that stops early, as `head` does, ends the
/// program quietly instead of with a panic.
macro_rules! print {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        if let Err(error) = write!(std::io::stdout(), $($arg)*) {
            if error.kind() == std::io::ErrorKind::BrokenPipe {
                std::process::exit(141);
            }
            panic!("failed printing to stdout: {error}");
        }
    }};
}

use clap::Parser;
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(name = "sentinel-kit")]
#[command(about = "Audit local Linux security posture without network scanning")]
struct Cli {
    #[arg(long)]
    json: bool,
    /// Print a table for a ticket or an audit note
    #[arg(long, conflicts_with = "json")]
    markdown: bool,
    /// Audit the files under this folder instead of the running system.
    #[arg(long, default_value = "/")]
    root: PathBuf,
    /// Exit with status 1 when the score is lower than this.
    #[arg(long)]
    fail_under: Option<u32>,
    /// Only list findings at this severity or higher. The score counts all of them.
    #[arg(long, value_parser = ["high", "medium", "low", "info"], default_value = "info")]
    min_severity: String,
    /// Mark what is new and what is fixed since an earlier --json report
    #[arg(long, value_name = "FILE")]
    baseline: Option<PathBuf>,
    /// Exit with status 1 when a listed finding is not in the baseline
    #[arg(long, requires = "baseline")]
    fail_on_new: bool,
}

#[derive(Clone, Debug, Serialize)]
struct Finding {
    category: &'static str,
    severity: &'static str,
    check: String,
    evidence: String,
    recommendation: String,
    /// Whether the baseline lacked it. Left out when there is no baseline.
    #[serde(skip_serializing_if = "Option::is_none")]
    new: Option<bool>,
}

#[derive(Serialize)]
struct Report {
    host: String,
    score: u32,
    findings: Vec<Finding>,
    summary: BTreeMap<&'static str, usize>,
    /// Files that exist but could not be read, so their checks did not happen.
    not_checked: Vec<String>,
    /// Findings of the baseline that are gone.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    fixed: Vec<Fixed>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
struct Fixed {
    severity: String,
    check: String,
    evidence: String,
}

/// The findings of a report saved with --json.
fn read_baseline(path: &Path) -> Result<Vec<Fixed>, String> {
    let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let report: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let findings = report["findings"]
        .as_array()
        .ok_or("it is not a report saved with --json")?;
    findings
        .iter()
        .map(|finding| {
            let text = |key: &str| finding[key].as_str().map(String::from);
            Some(Fixed {
                severity: text("severity")?,
                check: text("check")?,
                evidence: text("evidence")?,
            })
        })
        .collect::<Option<_>>()
        .ok_or_else(|| "it is not a report saved with --json".into())
}

fn compare(report: &mut Report, baseline: Vec<Fixed>) {
    let same = |f: &Finding, old: &Fixed| f.check == old.check && f.evidence == old.evidence;
    for finding in &mut report.findings {
        finding.new = Some(!baseline.iter().any(|old| same(finding, old)));
    }
    // A check whose file could not be read did not happen, so nothing is known to be fixed.
    if report.not_checked.is_empty() {
        report.fixed = baseline
            .into_iter()
            .filter(|old| !report.findings.iter().any(|f| same(f, old)))
            .collect();
    }
}

/// The audited system's own name, or the folder's name when it has none.
fn host_name(root: &Path) -> String {
    let written = fs::read_to_string(root.join("etc/hostname")).unwrap_or_default();
    if !written.trim().is_empty() {
        return written.trim().to_string();
    }
    root.file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("unknown")
        .to_string()
}

fn unreadable(root: &Path) -> Vec<String> {
    let mut files: Vec<String> = [
        "etc/ssh/sshd_config",
        "etc/passwd",
        "etc/shadow",
        "etc/login.defs",
        "etc/ld.so.preload",
    ]
    .map(String::from)
    .to_vec();
    if let Ok(entries) = fs::read_dir(root.join("etc/ssh/sshd_config.d")) {
        files.extend(entries.flatten().filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            name.ends_with(".conf")
                .then(|| format!("etc/ssh/sshd_config.d/{name}"))
        }));
    }
    files.extend(sudoers_files(root));
    files.extend(ssh_config(root).into_iter().flat_map(|c| c.unreadable));
    files.retain(|file| {
        fs::read(root.join(file)).is_err_and(|e| e.kind() != std::io::ErrorKind::NotFound)
    });
    files.sort();
    files.dedup();
    files
}

/// The lines of one sshd file that apply to everyone: those before any Match block.
fn global_lines(file: &str) -> impl Iterator<Item = &str> {
    file.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .take_while(|line| {
            let key = line.split(|c: char| c.is_whitespace() || c == '=').next();
            !key.is_some_and(|key| key.eq_ignore_ascii_case("match"))
        })
}

/// Where a file of the audited system really is. A link in a mounted image that
/// starts with "/" means that system's root, not this machine's.
fn in_root(root: &Path, file: &str) -> PathBuf {
    let mut path = root.join(file);
    for _ in 0..8 {
        let Ok(target) = fs::read_link(&path) else {
            break;
        };
        path = match target.strip_prefix("/") {
            Ok(inside) => root.join(inside),
            Err(_) => path.parent().unwrap_or(root).join(target),
        };
    }
    path
}

/// Whether a file name fits a pattern with `*` and `?`, as Include takes.
fn fits(pattern: &[u8], name: &[u8]) -> bool {
    match pattern.split_first() {
        None => name.is_empty(),
        Some((b'*', rest)) => (0..=name.len()).any(|at| fits(rest, &name[at..])),
        Some((c, rest)) => name
            .split_first()
            .is_some_and(|(n, name)| (*c == b'?' || c == n) && fits(rest, name)),
    }
}

/// What sshd_config says, with every Include put in the place where it is written.
#[derive(Default)]
struct SshConfig {
    lines: Vec<String>,
    /// Included files or folders that exist but could not be read.
    unreadable: Vec<String>,
    /// Something included is not known, so any setting may be hiding in it.
    incomplete: bool,
}

impl SshConfig {
    fn add(&mut self, root: &Path, text: &str, open: &mut Vec<String>) {
        for line in global_lines(text) {
            let mut words = line
                .split(|c: char| c.is_whitespace() || c == '=')
                .filter(|word| !word.is_empty());
            let include = words
                .next()
                .is_some_and(|k| k.eq_ignore_ascii_case("include"));
            if !include {
                self.lines.push(line.to_string());
                continue;
            }
            for target in words {
                self.include(root, target.trim_matches('"'), open);
            }
        }
    }

    fn include(&mut self, root: &Path, target: &str, open: &mut Vec<String>) {
        // A name that does not start with "/" is looked for in /etc/ssh.
        let target = match target.strip_prefix('/') {
            Some(absolute) => absolute.to_string(),
            None => format!("etc/ssh/{target}"),
        };
        let (folder, name) = target.rsplit_once('/').unwrap_or(("", &target));
        let files = if !target.contains(['*', '?']) {
            vec![target.clone()]
        } else if folder.contains(['*', '?']) {
            self.incomplete = true;
            return;
        } else {
            match fs::read_dir(in_root(root, folder)) {
                Ok(entries) => {
                    let mut found: Vec<String> = entries
                        .flatten()
                        .filter_map(|entry| entry.file_name().into_string().ok())
                        .filter(|n| !n.starts_with('.') && fits(name.as_bytes(), n.as_bytes()))
                        .map(|n| format!("{folder}/{n}"))
                        .collect();
                    found.sort();
                    found
                }
                Err(e) => {
                    if e.kind() != std::io::ErrorKind::NotFound {
                        self.unreadable.push(folder.to_string());
                        self.incomplete = true;
                    }
                    return;
                }
            }
        };
        for file in files {
            // sshd stops at 16 levels; a file that includes itself goes no further.
            if open.len() >= 16 || open.contains(&file) {
                continue;
            }
            match fs::read_to_string(in_root(root, &file)) {
                Ok(text) => {
                    open.push(file);
                    // A Match block ends with the file it is written in.
                    self.add(root, &text, open);
                    open.pop();
                }
                Err(e) => {
                    self.incomplete = true;
                    if e.kind() != std::io::ErrorKind::NotFound {
                        self.unreadable.push(file);
                    }
                }
            }
        }
    }
}

fn ssh_config(root: &Path) -> Option<SshConfig> {
    let main = fs::read_to_string(in_root(root, "etc/ssh/sshd_config")).ok()?;
    let mut config = SshConfig::default();
    config.add(root, &main, &mut Vec::new());
    Some(config)
}

fn ssh_audit(root: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    let Some(config) = ssh_config(root) else {
        return findings;
    };
    let all_read = !config.incomplete;
    // The first value of each setting, by name.
    let mut seen = std::collections::HashMap::new();

    for line in config.lines.iter().map(String::as_str) {
        // "Key value" and "Key=value" are both allowed.
        let mut parts = line
            .split(|c: char| c.is_whitespace() || c == '=')
            .filter(|part| !part.is_empty());
        let key = parts.next().unwrap_or_default().to_ascii_lowercase();
        // sshd accepts a quoted value, as in PermitRootLogin "yes".
        let value = parts.next().unwrap_or_default().trim_matches('"');
        let value = value.to_ascii_lowercase();
        // The old name of KbdInteractiveAuthentication still sets it.
        let name = match key.as_str() {
            "challengeresponseauthentication" => "kbdinteractiveauthentication",
            name => name,
        };
        if seen.contains_key(name) {
            continue;
        }
        // AuthenticationMethods is a list of lists, so the whole line is kept.
        let whole = if name == "authenticationmethods" {
            line.to_ascii_lowercase()
        } else {
            value.clone()
        };
        seen.insert(name.to_string(), whole);
        if key == "permitrootlogin"
            && matches!(
                value.as_str(),
                "yes" | "prohibit-password" | "without-password"
            )
        {
            // Key-only root login, the OpenSSH default, is far weaker a risk than a password.
            let severity = if value == "yes" { "high" } else { "low" };
            findings.push(Finding {
                category: "ssh",
                severity,
                check: "root SSH login policy".into(),
                evidence: format!("PermitRootLogin {value}"),
                recommendation: "Disable direct root login and require an administrator account with MFA or hardware-backed authentication.".into(),
                new: None,
            });
        }
        if key == "permitemptypasswords" && value == "yes" {
            findings.push(Finding {
                category: "ssh",
                severity: "high",
                check: "empty SSH passwords".into(),
                evidence: "PermitEmptyPasswords yes".into(),
                recommendation: "Set PermitEmptyPasswords no.".into(),
                new: None,
            });
        }
        if key == "hostbasedauthentication" && value == "yes" {
            findings.push(Finding {
                category: "ssh",
                severity: "medium",
                check: "host-based SSH login".into(),
                evidence: "HostbasedAuthentication yes".into(),
                recommendation:
                    "Set HostbasedAuthentication no; it trusts whole machines instead of people."
                        .into(),
                new: None,
            });
        }
        if key == "permituserenvironment" && value != "no" {
            findings.push(Finding {
                category: "ssh",
                severity: "medium",
                check: "user environment over SSH".into(),
                evidence: format!("PermitUserEnvironment {value}"),
                recommendation:
                    "Set PermitUserEnvironment no; users can otherwise change what runs at login."
                        .into(),
                new: None,
            });
        }
        if key == "strictmodes" && value == "no" {
            findings.push(Finding {
                category: "ssh",
                severity: "medium",
                check: "SSH file permission checks".into(),
                evidence: "StrictModes no".into(),
                recommendation:
                    "Set StrictModes yes; keys in files others can write are otherwise accepted."
                        .into(),
                new: None,
            });
        }
        if key == "ignorerhosts" && value == "no" {
            findings.push(Finding {
                category: "ssh",
                severity: "medium",
                check: "rhosts files over SSH".into(),
                evidence: "IgnoreRhosts no".into(),
                recommendation:
                    "Set IgnoreRhosts yes so users cannot name trusted hosts themselves.".into(),
                new: None,
            });
        }
        if key == "ciphers"
            && !value.starts_with('-')
            && value
                .split(',')
                .any(|c| c.contains("cbc") || c.contains("arcfour"))
        {
            findings.push(Finding {
                category: "ssh",
                severity: "medium",
                check: "weak SSH ciphers".into(),
                evidence: format!("Ciphers {value}"),
                recommendation: "Remove the CBC and arcfour ciphers from the list.".into(),
                new: None,
            });
        }
        if key == "passwordauthentication" && value == "yes" {
            findings.push(password_login("PasswordAuthentication yes"));
        }
    }
    // Leaving the line out, or commented out, does not switch password logins off.
    if all_read && !seen.contains_key("passwordauthentication") {
        findings.push(password_login(
            "PasswordAuthentication not set (default yes)",
        ));
    }
    // With PAM, keyboard-interactive asks for the password even when
    // PasswordAuthentication is off.
    let setting = |name: &str| seen.get(name).map(String::as_str);
    let key_needed = setting("authenticationmethods").is_some_and(|line| {
        let lists: Vec<_> = line
            .split(|c: char| c.is_whitespace() || c == '=')
            .filter(|part| !part.is_empty())
            .skip(1)
            .collect();
        !lists.is_empty() && lists.iter().all(|list| list.contains("publickey"))
    });
    // A password asked for on top of a key lets nobody in by itself.
    if key_needed {
        findings.retain(|f| f.check != "password authentication");
    }
    // Where no password can log anyone in, "yes" lets root in with a key only.
    let no_password = key_needed
        || (all_read
            && setting("passwordauthentication") == Some("no")
            && (setting("kbdinteractiveauthentication") == Some("no")
                || setting("usepam") == Some("no")));
    if no_password {
        for finding in &mut findings {
            if finding.check == "root SSH login policy" {
                finding.severity = "low";
            }
        }
    }
    if setting("passwordauthentication") == Some("no")
        && setting("usepam") == Some("yes")
        && !key_needed
    {
        let evidence = match setting("kbdinteractiveauthentication") {
            Some("yes") => Some("KbdInteractiveAuthentication yes with UsePAM yes"),
            None if all_read => {
                Some("KbdInteractiveAuthentication not set (default yes) with UsePAM yes")
            }
            _ => None,
        };
        if let Some(evidence) = evidence {
            let mut finding = password_login(evidence);
            finding.recommendation = "Set KbdInteractiveAuthentication no; PAM can still ask for a password although PasswordAuthentication is no.".into();
            findings.push(finding);
        }
    }
    findings
}

fn password_login(evidence: &str) -> Finding {
    Finding {
        category: "ssh",
        severity: "medium",
        check: "password authentication".into(),
        evidence: evidence.into(),
        recommendation: "Prefer SSH key or certificate authentication and disable password login when operationally safe.".into(),
        new: None,
    }
}

/// The kernel filters an interface with the higher of its own rp_filter and the `all`
/// one. systemd-based systems set only the interfaces, leaving `all` at 0.
fn unfiltered_interfaces(root: &Path) -> Option<Vec<String>> {
    let conf = root.join("proc/sys/net/ipv4/conf");
    let value = |name: &str| fs::read_to_string(conf.join(name).join("rp_filter"));
    let mut interfaces = Vec::new();
    let mut off = Vec::new();
    for entry in fs::read_dir(&conf).ok()?.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if ["all", "default", "lo"].contains(&name.as_str()) {
            continue;
        }
        if let Ok(own) = value(&name) {
            if own.trim() == "0" {
                off.push(name.clone());
            }
            interfaces.push(name);
        }
    }
    off.sort();
    (!interfaces.is_empty()).then_some(off)
}

/// The interfaces that take ICMP redirects. A router needs both its own setting and
/// the `all` one to be on; any other machine needs only one of them.
fn redirected_interfaces(root: &Path) -> Option<Vec<String>> {
    let conf = root.join("proc/sys/net/ipv4/conf");
    let on = |name: &str, key: &str| {
        let value = fs::read_to_string(conf.join(name).join(key));
        value.ok().map(|v| v.trim() != "0")
    };
    let all = on("all", "accept_redirects")?;
    let mut interfaces = 0;
    let mut accepting = Vec::new();
    for entry in fs::read_dir(&conf).ok()?.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if ["all", "default", "lo"].contains(&name.as_str()) {
            continue;
        }
        if let Some(own) = on(&name, "accept_redirects") {
            interfaces += 1;
            let takes = if on(&name, "forwarding") == Some(true) {
                all && own
            } else {
                all || own
            };
            if takes {
                accepting.push(name);
            }
        }
    }
    accepting.sort();
    (interfaces > 0).then_some(accepting)
}

fn kernel_audit(root: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    // Settings where a specific value is the hardened one.
    for (relative, wanted, label) in [
        (
            "kernel/randomize_va_space",
            "2",
            "address space randomisation",
        ),
        ("fs/protected_symlinks", "1", "symlink protection"),
        ("fs/protected_hardlinks", "1", "hard link protection"),
        ("net/ipv4/tcp_syncookies", "1", "SYN flood protection"),
    ] {
        let Ok(value) = fs::read_to_string(root.join("proc/sys").join(relative)) else {
            continue;
        };
        // tcp_syncookies 2 sends cookies always, which is protected as well.
        let fine =
            value.trim() == wanted || (label == "SYN flood protection" && value.trim() == "2");
        if !fine {
            findings.push(Finding {
                category: "kernel",
                severity: "medium",
                check: label.into(),
                evidence: format!("{relative} is {}, expected {wanted}", value.trim()),
                recommendation: "Set the expected value in /etc/sysctl.d and reload.".into(),
                new: None,
            });
        }
    }
    let checks = [
        (
            "net/ipv4/ip_forward",
            "IPv4 forwarding",
            "Network forwarding is enabled",
        ),
        (
            "net/ipv4/conf/all/rp_filter",
            "reverse-path filtering",
            "Reverse-path filtering is not enabled",
        ),
        (
            "net/ipv4/conf/all/accept_redirects",
            "ICMP redirects",
            "ICMP redirects are accepted",
        ),
    ];

    for (relative, label, evidence) in checks {
        let path = root.join("proc/sys").join(relative);
        let Ok(value) = fs::read_to_string(path) else {
            continue;
        };
        let value = value.trim();
        let unsafe_value = match relative {
            "net/ipv4/conf/all/rp_filter" => value != "1" && value != "2",
            _ => value == "1",
        };
        let mut evidence = format!("{evidence}: {value}");
        let mut unsafe_value = unsafe_value;
        if relative == "net/ipv4/conf/all/rp_filter" && unsafe_value {
            if let Some(off) = unfiltered_interfaces(root) {
                unsafe_value = !off.is_empty();
                evidence = format!("{evidence} (on {})", off.join(", "));
            }
        }
        if relative == "net/ipv4/conf/all/accept_redirects" {
            if let Some(on) = redirected_interfaces(root) {
                unsafe_value = !on.is_empty();
                evidence = format!("ICMP redirects are accepted on {}", on.join(", "));
            }
        }
        if unsafe_value {
            findings.push(Finding {
                category: "kernel",
                severity: if relative == "net/ipv4/conf/all/rp_filter" { "medium" } else { "low" },
                check: label.into(),
                evidence,
                recommendation: "Review this sysctl against the host role and apply a documented, persistent configuration.".into(),
                new: None,
            });
        }
    }
    if let Ok(value) = fs::read_to_string(root.join("proc/sys/kernel/unprivileged_bpf_disabled")) {
        if value.trim() == "0" {
            findings.push(Finding {
                category: "kernel",
                severity: "medium",
                check: "unprivileged BPF".into(),
                evidence: "Any user can load BPF programs into the kernel".into(),
                recommendation: "Set kernel.unprivileged_bpf_disabled to 1 in /etc/sysctl.d."
                    .into(),
                new: None,
            });
        }
    }
    if let Ok(value) = fs::read_to_string(root.join("proc/sys/fs/suid_dumpable")) {
        if value.trim() == "1" {
            findings.push(Finding {
                category: "kernel",
                severity: "low",
                check: "memory dumps of privileged programs".into(),
                evidence: "fs/suid_dumpable is 1".into(),
                recommendation: "Set fs.suid_dumpable to 0 in /etc/sysctl.d and reload.".into(),
                new: None,
            });
        }
    }
    if let Ok(value) = fs::read_to_string(root.join("proc/sys/kernel/yama/ptrace_scope")) {
        if value.trim() == "0" {
            findings.push(Finding {
                category: "kernel",
                severity: "low",
                check: "process inspection".into(),
                evidence: "Any process can inspect others of the same user".into(),
                recommendation: "Set kernel.yama.ptrace_scope to 1 in /etc/sysctl.d and reload."
                    .into(),
                new: None,
            });
        }
    }
    if let Ok(value) = fs::read_to_string(root.join("proc/sys/kernel/dmesg_restrict")) {
        if value.trim() == "0" {
            findings.push(Finding {
                category: "kernel",
                severity: "low",
                check: "kernel log access".into(),
                evidence: "Any user can read the kernel log".into(),
                recommendation: "Set kernel.dmesg_restrict to 1 in /etc/sysctl.d and reload."
                    .into(),
                new: None,
            });
        }
    }
    if let Ok(value) =
        fs::read_to_string(root.join("proc/sys/net/ipv4/conf/all/accept_source_route"))
    {
        if value.trim() == "1" {
            findings.push(Finding {
                category: "kernel",
                severity: "medium",
                check: "source routed packets".into(),
                evidence: "Source routed packets are accepted".into(),
                recommendation:
                    "Set net.ipv4.conf.all.accept_source_route to 0 in /etc/sysctl.d and reload."
                        .into(),
                new: None,
            });
        }
    }
    findings
}

fn account_audit(root: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    let path = root.join("etc/passwd");
    let Ok(contents) = fs::read_to_string(path) else {
        return findings;
    };
    for line in contents.lines() {
        let fields = line.split(':').collect::<Vec<_>>();
        if fields.len() < 7 {
            continue;
        }
        let uid = fields[2].parse::<u32>().unwrap_or(u32::MAX);
        if uid == 0 && fields[0] != "root" {
            findings.push(Finding {
                category: "accounts",
                severity: "high",
                check: "duplicate UID 0 account".into(),
                evidence: format!("{} has UID 0", fields[0]),
                recommendation: "Remove duplicate privileges or assign a unique, non-zero UID."
                    .into(),
                new: None,
            });
        }
    }
    findings
}

/// Accounts whose password field is empty. It is usually in /etc/shadow, which an
/// "x" in /etc/passwd points to, but an empty field in /etc/passwd counts as well.
fn password_audit(root: &Path) -> Vec<Finding> {
    let mut names = Vec::new();
    for file in ["etc/shadow", "etc/passwd"] {
        let contents = fs::read_to_string(root.join(file)).unwrap_or_default();
        for line in contents.lines() {
            let mut fields = line.split(':');
            if let (Some(name), Some("")) = (fields.next(), fields.next()) {
                // A "+" or "-" line takes accounts from a network directory.
                let real = !name.is_empty() && !name.starts_with(['+', '-', '#']);
                if real && !names.contains(&name.to_string()) {
                    names.push(name.to_string());
                }
            }
        }
    }
    names
        .into_iter()
        .map(|name| Finding {
            category: "accounts",
            severity: "high",
            check: "empty password".into(),
            evidence: format!("{name} has no password"),
            recommendation: "Set a password or lock the account with passwd -l.".into(),
            new: None,
        })
        .collect()
}

/// The sudoers file and the files sudo reads from sudoers.d.
fn sudoers_files(root: &Path) -> Vec<String> {
    let mut files = vec!["etc/sudoers".to_string()];
    if let Ok(entries) = fs::read_dir(root.join("etc/sudoers.d")) {
        files.extend(entries.flatten().filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            // sudo skips names with a dot and editor backups ending in ~.
            (!name.contains('.') && !name.ends_with('~')).then(|| format!("etc/sudoers.d/{name}"))
        }));
    }
    files.sort();
    files
}

/// A sudoers line without its comment. `#1000` is a user ID and `#include` has no
/// rule after it, so a `#` followed by a digit does not start a comment.
fn without_comment(line: &str) -> &str {
    let comment = line
        .match_indices('#')
        .find(|(at, _)| !line[at + 1..].starts_with(|c: char| c.is_ascii_digit()));
    comment.map_or(line, |(at, _)| &line[..at]).trim_end()
}

/// A library named in /etc/ld.so.preload is loaded into every program, which is how
/// many rootkits hide. Few systems need the file at all.
fn preload_audit(root: &Path) -> Vec<Finding> {
    let Ok(contents) = fs::read_to_string(in_root(root, "etc/ld.so.preload")) else {
        return Vec::new();
    };
    // Names are separated by spaces, colons or new lines; "#" starts a comment.
    let libraries: Vec<&str> = contents
        .lines()
        .filter_map(|line| line.split('#').next())
        .flat_map(|line| line.split(|c: char| c.is_whitespace() || c == ':'))
        .filter(|name| !name.is_empty())
        .collect();
    if libraries.is_empty() {
        return Vec::new();
    }
    vec![Finding {
        category: "filesystem",
        severity: "high",
        check: "library loaded into every program".into(),
        evidence: format!("etc/ld.so.preload names {}", libraries.join(", ")),
        recommendation:
            "Check which package installed each library; remove entries nobody can explain.".into(),
        new: None,
    }]
}

/// Rules that hand out every command without asking for a password.
fn sudo_audit(root: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    for file in sudoers_files(root) {
        let Ok(contents) = fs::read_to_string(root.join(&file)) else {
            continue;
        };
        // A backslash at the end carries a rule on to the next line.
        for line in contents.replace("\\\n", " ").lines().map(str::trim) {
            let line = without_comment(line);
            let anything = line.split("NOPASSWD:").skip(1).any(|commands| {
                // PASSWD: asks again for this command and the ones after it.
                let free = commands.split("PASSWD:").next().unwrap_or_default();
                free.split(',').any(|command| {
                    // Each command may follow a "(user)" and tags such as SETENV:.
                    let command = command.rsplit(')').next().unwrap_or_default();
                    command
                        .rsplit(':')
                        .next()
                        .is_some_and(|c| c.trim() == "ALL")
                })
            });
            let never_asks = line.starts_with("Defaults") && line.contains("!authenticate");
            if anything || never_asks {
                findings.push(Finding {
                    category: "privileges",
                    severity: "high",
                    check: "sudo without a password".into(),
                    evidence: format!("{file}: {line}"),
                    recommendation: "Require a password, or allow only the exact commands needed."
                        .into(),
                    new: None,
                });
            }
        }
    }
    findings
}

fn file_audit(root: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    let path = root.join("etc/login.defs");
    if let Ok(contents) = fs::read_to_string(path) {
        for line in contents
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
        {
            let mut parts = line.split_whitespace();
            let key = parts.next().unwrap_or_default();
            let value = parts.next().unwrap_or_default();
            if key == "UMASK" && matches!(value, "000" | "022" | "0000" | "0022") {
                let severity = if value.trim_start_matches('0').is_empty() {
                    "medium"
                } else {
                    "low"
                };
                findings.push(Finding {
                    category: "filesystem",
                    severity,
                    check: "default login umask".into(),
                    evidence: format!("UMASK {value}"),
                    recommendation: "Review whether a stricter, service-aware umask is appropriate for this host.".into(),
                    new: None,
                });
            }
        }
    }
    findings
}

/// Account, sudo and SSH files whose permissions let the wrong people in.
#[cfg(unix)]
fn permission_audit(root: &Path) -> Vec<Finding> {
    use std::os::unix::fs::MetadataExt;
    let mut files: Vec<String> = ["etc/passwd", "etc/group", "etc/shadow", "etc/gshadow"]
        .map(String::from)
        .to_vec();
    files.push("etc/ssh/sshd_config".into());
    files.push("etc/ld.so.preload".into());
    files.extend(sudoers_files(root));
    for folder in ["etc/ssh", "etc/ssh/sshd_config.d"] {
        let Ok(entries) = fs::read_dir(root.join(folder)) else {
            continue;
        };
        files.extend(entries.flatten().filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let host_key = name.starts_with("ssh_host_") && name.ends_with("_key");
            (host_key || name.ends_with(".conf") && folder.ends_with(".d"))
                .then(|| format!("{folder}/{name}"))
        }));
    }
    files.sort();
    let mut findings = Vec::new();
    for file in files {
        // A link in a mounted image may point at a file of the machine reading it.
        let Ok(found) = fs::symlink_metadata(root.join(&file)) else {
            continue;
        };
        if !found.is_file() {
            continue;
        }
        let mode = found.mode() & 0o7777;
        // Only root and, on some systems, a group made for it may read these.
        let secret = file.ends_with("shadow") || file.contains("ssh_host_");
        let read = secret && mode & 0o004 != 0;
        let written = mode & 0o002 != 0 || (mode & 0o020 != 0 && (secret || found.gid() != 0));
        if read || written {
            let who = if written { "changed" } else { "read" };
            findings.push(Finding {
                category: "filesystem",
                severity: "high",
                check: format!("file that others can {who}"),
                evidence: format!("{file} has mode {mode:04o}"),
                recommendation: "Take the extra permission away with chmod, then check whether the file was used or changed.".into(),
                new: None,
            });
        }
    }
    findings
}

#[cfg(not(unix))]
fn permission_audit(_root: &Path) -> Vec<Finding> {
    Vec::new()
}

/// Loopback addresses as /proc writes them: 127.x.x.x and ::1.
fn is_loopback(address: &str) -> bool {
    (address.len() == 8 && address.ends_with("7F"))
        || address == "00000000000000000000000001000000"
        || (address.starts_with("0000000000000000FFFF0000") && address.ends_with("7F"))
}

/// Listening ports, and whether each only accepts connections from this machine.
fn listeners(root: &Path) -> BTreeMap<u16, bool> {
    let mut ports = BTreeMap::new();
    for relative in ["proc/net/tcp", "proc/net/tcp6"] {
        let Ok(contents) = fs::read_to_string(root.join(relative)) else {
            continue;
        };
        for line in contents.lines().skip(1) {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            if fields.len() < 4 || fields[3] != "0A" {
                continue;
            }
            if let Some((address, hex_port)) = fields[1].rsplit_once(':') {
                if let Ok(port) = u16::from_str_radix(hex_port, 16) {
                    // One reachable address is enough to make the port reachable.
                    *ports.entry(port).or_insert(true) &= is_loopback(address);
                }
            }
        }
    }
    ports
}

fn listening_ports(root: &Path) -> Vec<String> {
    listeners(root)
        .into_iter()
        .map(|(port, local)| {
            if local {
                format!("{port} (local only)")
            } else {
                port.to_string()
            }
        })
        .collect()
}

fn rank(severity: &str) -> u8 {
    match severity {
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

fn score(findings: &[Finding]) -> u32 {
    let deductions: u32 = findings
        .iter()
        .map(|finding| match finding.severity {
            "high" => 12,
            "medium" => 6,
            "low" => 2,
            _ => 1,
        })
        .sum();
    100u32.saturating_sub(deductions)
}

fn run(root: &Path) -> Report {
    let mut findings = Vec::new();
    findings.extend(ssh_audit(root));
    findings.extend(kernel_audit(root));
    findings.extend(account_audit(root));
    findings.extend(password_audit(root));
    findings.extend(sudo_audit(root));
    findings.extend(preload_audit(root));
    findings.extend(file_audit(root));
    findings.extend(permission_audit(root));

    let listening = listening_ports(root);
    if !listening.is_empty() {
        findings.push(Finding {
            category: "network",
            severity: "info",
            check: "TCP listeners observed".into(),
            evidence: format!("Listening ports: {}", listening.join(", ")),
            recommendation: "Review each listener for an approved service, bind address, and documented exposure.".into(),
            new: None,
        });
    }

    let mut summary = BTreeMap::new();
    for finding in &findings {
        *summary.entry(finding.severity).or_insert(0) += 1;
    }
    Report {
        host: host_name(root),
        score: score(&findings),
        findings,
        summary,
        not_checked: unreadable(root),
        fixed: Vec::new(),
    }
}

fn markdown(report: &Report) -> String {
    let cell = |s: &str| {
        let line: String = s
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        line.replace('|', "\\|")
    };
    let mut out = format!(
        "**{}**: security score {}/100\n",
        cell(&report.host),
        report.score
    );
    if !report.not_checked.is_empty() {
        out.push_str(&format!(
            "\nNot checked, could not read: {}\n",
            cell(&report.not_checked.join(", "))
        ));
    }
    if !report.findings.is_empty() {
        out.push_str("\n| Severity | Check | Evidence | What to do |\n|---|---|---|---|\n");
    }
    for f in &report.findings {
        let new = if f.new == Some(true) { "new: " } else { "" };
        out.push_str(&format!(
            "| {} | {new}{} | {} | {} |\n",
            f.severity,
            cell(&f.check),
            cell(&f.evidence),
            cell(&f.recommendation)
        ));
    }
    if !report.fixed.is_empty() {
        out.push_str("\nFixed since the baseline:\n\n");
        for f in &report.fixed {
            out.push_str(&format!("- {}: {}\n", cell(&f.check), cell(&f.evidence)));
        }
    }
    out
}

fn main() {
    let cli = Cli::parse();
    if !cli.root.is_dir() {
        eprintln!("sentinel-kit: {} is not a folder", cli.root.display());
        std::process::exit(2);
    }
    let baseline = cli.baseline.as_deref().map(|path| {
        read_baseline(path).unwrap_or_else(|e| {
            eprintln!("sentinel-kit: cannot use {}: {e}", path.display());
            std::process::exit(2);
        })
    });
    let mut report = run(&cli.root);
    if let Some(baseline) = baseline {
        compare(&mut report, baseline);
    }
    report
        .findings
        .retain(|f| rank(f.severity) >= rank(&cli.min_severity));
    report
        .fixed
        .retain(|f| rank(&f.severity) >= rank(&cli.min_severity));
    if cli.markdown {
        print!("{}", markdown(&report));
    } else if cli.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        );
    } else {
        println!("SentinelKit local posture report");
        println!("Host: {}", report.host);
        println!("Security score: {}/100", report.score);
        if !report.not_checked.is_empty() {
            println!(
                "Not checked, could not read: {} (try sudo)",
                report.not_checked.join(", ")
            );
        }
        for finding in &report.findings {
            let new = if finding.new == Some(true) {
                "NEW "
            } else {
                ""
            };
            println!(
                "{new}[{}] {} — {}",
                finding.severity, finding.check, finding.evidence
            );
            println!("  Recommendation: {}", finding.recommendation);
        }
        for old in &report.fixed {
            println!("Fixed since the baseline: {} — {}", old.check, old.evidence);
        }
    }
    if cli.fail_under.is_some_and(|minimum| report.score < minimum) {
        std::process::exit(1);
    }
    if cli.fail_on_new && report.findings.iter().any(|f| f.new == Some(true)) {
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn score_never_drops_below_zero() {
        let findings = vec![
            Finding {
                category: "test",
                severity: "high",
                check: "test".into(),
                evidence: "test".into(),
                recommendation: "test".into(),
                new: None,
            };
            20
        ];
        assert_eq!(score(&findings), 0);
    }

    #[test]
    fn listening_ports_can_be_empty() {
        assert!(listening_ports(Path::new("/path/that/does/not/exist")).is_empty());
    }
}

#[cfg(test)]
mod port_order {
    use super::*;

    fn root(name: &str, files: &[(&str, &str)]) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!("sk-{name}-{}", std::process::id()));
        for (path, text) in files {
            let full = root.join(path);
            fs::create_dir_all(full.parent().unwrap()).unwrap();
            fs::write(full, text).unwrap();
        }
        root
    }

    #[test]
    fn ports_are_in_number_order() {
        let text = "header\n0: 00000000:03E8 0:0 0A\n1: 00000000:0016 0:0 0A\n";
        let root = root("ports", &[("proc/net/tcp", text)]);
        assert_eq!(listening_ports(&root), ["22", "1000"]);
    }
}

#[cfg(test)]
mod rp_filter {
    use super::*;

    fn root(name: &str, files: &[(&str, &str)]) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!("sk-{name}-{}", std::process::id()));
        for (path, text) in files {
            let full = root.join(path);
            fs::create_dir_all(full.parent().unwrap()).unwrap();
            fs::write(full, text).unwrap();
        }
        root
    }

    #[test]
    fn loose_mode_is_not_a_finding() {
        let root = root("rp", &[("proc/sys/net/ipv4/conf/all/rp_filter", "2\n")]);
        assert!(kernel_audit(&root).is_empty());
    }
}

#[cfg(test)]
mod umask {
    use super::*;

    fn root(name: &str, files: &[(&str, &str)]) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!("sk-{name}-{}", std::process::id()));
        for (path, text) in files {
            let full = root.join(path);
            fs::create_dir_all(full.parent().unwrap()).unwrap();
            fs::write(full, text).unwrap();
        }
        root
    }

    #[test]
    fn four_digit_umask() {
        let root = root("umask", &[("etc/login.defs", "UMASK 0022\n")]);
        assert_eq!(file_audit(&root).len(), 1);
    }
}

#[cfg(test)]
mod ssh_dropins {
    use super::*;

    fn root(name: &str, files: &[(&str, &str)]) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!("sk-{name}-{}", std::process::id()));
        for (path, text) in files {
            let full = root.join(path);
            fs::create_dir_all(full.parent().unwrap()).unwrap();
            fs::write(full, text).unwrap();
        }
        root
    }

    #[test]
    fn drop_in_wins_over_the_main_file() {
        let root = root(
            "ssh",
            &[
                (
                    "etc/ssh/sshd_config",
                    "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\n",
                ),
                (
                    "etc/ssh/sshd_config.d/a.conf",
                    "PermitRootLogin no\nPasswordAuthentication=yes\n",
                ),
            ],
        );
        let found: Vec<_> = ssh_audit(&root).into_iter().map(|f| f.evidence).collect();
        assert_eq!(found, ["PasswordAuthentication yes"]);
    }
}

#[cfg(test)]
mod empty_password {
    use super::*;

    #[test]
    fn only_the_empty_hash_is_reported() {
        let root = std::env::temp_dir().join(format!("sk-shadow-{}", std::process::id()));
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::write(root.join("etc/shadow"), "a::1:\nb:!:1:\nc:$6$x:1:\n").unwrap();
        let found = password_audit(&root);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].evidence, "a has no password");
    }
}

#[cfg(test)]
mod empty_ssh {
    use super::*;

    #[test]
    fn empty_passwords_are_high() {
        let root = std::env::temp_dir().join(format!("sk-emptyssh-{}", std::process::id()));
        fs::create_dir_all(root.join("etc/ssh")).unwrap();
        fs::write(
            root.join("etc/ssh/sshd_config"),
            "PermitEmptyPasswords yes\n",
        )
        .unwrap();
        assert_eq!(ssh_audit(&root)[0].severity, "high");
    }
}

#[cfg(test)]
mod hardening {
    use super::*;

    #[test]
    fn weak_value_is_reported() {
        let root = std::env::temp_dir().join(format!("sk-aslr-{}", std::process::id()));
        fs::create_dir_all(root.join("proc/sys/kernel")).unwrap();
        fs::write(root.join("proc/sys/kernel/randomize_va_space"), "0\n").unwrap();
        assert_eq!(kernel_audit(&root).len(), 1);
    }
}

#[cfg(test)]
mod severity_order {
    use super::*;

    #[test]
    fn higher_severities_rank_higher() {
        assert!(rank("high") > rank("medium"));
        assert!(rank("medium") > rank("low"));
        assert!(rank("low") > rank("info"));
    }
}

#[cfg(test)]
mod key_only_root {
    use super::*;

    #[test]
    fn key_only_root_login_is_low() {
        let root = std::env::temp_dir().join(format!("sk-keyroot-{}", std::process::id()));
        fs::create_dir_all(root.join("etc/ssh")).unwrap();
        for (value, severity) in [("yes", "high"), ("prohibit-password", "low")] {
            let text = format!("PermitRootLogin {value}\n");
            fs::write(root.join("etc/ssh/sshd_config"), text).unwrap();
            assert_eq!(ssh_audit(&root)[0].severity, severity);
        }
    }
}

#[cfg(test)]
mod snapshot_name {
    use super::*;

    #[test]
    fn a_snapshot_reports_its_own_host_name() {
        let root = std::env::temp_dir().join(format!("sk-host-{}", std::process::id()));
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::write(root.join("etc/hostname"), "db01\n").unwrap();
        assert_eq!(host_name(&root), "db01");
    }
}

#[cfg(test)]
mod local_only {
    use super::*;

    #[test]
    fn loopback_listeners_are_marked() {
        let root = std::env::temp_dir().join(format!("sk-local-{}", std::process::id()));
        fs::create_dir_all(root.join("proc/net")).unwrap();
        let text =
            "header\n0: 0100007F:1538 0:0 0A\n1: 00000000:0016 0:0 0A\n2: 0100007F:0016 0:0 0A\n";
        fs::write(root.join("proc/net/tcp"), text).unwrap();
        assert_eq!(listening_ports(&root), ["22", "5432 (local only)"]);
    }
}

#[cfg(test)]
mod match_in_drop_in {
    use super::*;

    #[test]
    fn a_match_block_does_not_hide_the_main_file() {
        let root = std::env::temp_dir().join(format!("sk-match-{}", std::process::id()));
        fs::create_dir_all(root.join("etc/ssh/sshd_config.d")).unwrap();
        fs::write(
            root.join("etc/ssh/sshd_config"),
            "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\nPasswordAuthentication no\nMatch User a\nPasswordAuthentication yes\n",
        )
        .unwrap();
        fs::write(
            root.join("etc/ssh/sshd_config.d/sftp.conf"),
            "Match Group sftp\n  PermitRootLogin no\n",
        )
        .unwrap();
        let found: Vec<_> = ssh_audit(&root).into_iter().map(|f| f.evidence).collect();
        assert_eq!(found, ["PermitRootLogin yes"]);
    }
}

#[cfg(test)]
mod rp_filter_per_interface {
    use super::*;

    #[test]
    fn interfaces_that_filter_make_up_for_all_being_off() {
        let root = std::env::temp_dir().join(format!("sk-rpif-{}", std::process::id()));
        let conf = root.join("proc/sys/net/ipv4/conf");
        for (name, value) in [("all", "0"), ("default", "2"), ("lo", "0"), ("eth0", "2")] {
            fs::create_dir_all(conf.join(name)).unwrap();
            fs::write(conf.join(name).join("rp_filter"), value).unwrap();
        }
        assert!(kernel_audit(&root).is_empty());
        fs::write(conf.join("eth0/rp_filter"), "0").unwrap();
        assert!(kernel_audit(&root)[0].evidence.ends_with("(on eth0)"));
    }
}

#[cfg(test)]
mod not_checked {
    use super::*;

    #[test]
    fn a_file_that_cannot_be_read_is_named() {
        let root = std::env::temp_dir().join(format!("sk-unread-{}", std::process::id()));
        // A folder where a file belongs cannot be read, even by root.
        fs::create_dir_all(root.join("etc/shadow")).unwrap();
        assert_eq!(run(&root).not_checked, ["etc/shadow"]);
    }
}

#[cfg(test)]
mod sshd_spelling {
    use super::*;

    #[test]
    fn lower_case_include_and_quoted_values_are_read() {
        let root = std::env::temp_dir().join(format!("sk-spell-{}", std::process::id()));
        fs::create_dir_all(root.join("etc/ssh/sshd_config.d")).unwrap();
        fs::write(
            root.join("etc/ssh/sshd_config"),
            "include sshd_config.d/*.conf\nPasswordAuthentication no\n",
        )
        .unwrap();
        fs::write(
            root.join("etc/ssh/sshd_config.d/a.conf"),
            "PermitRootLogin \"yes\"\n",
        )
        .unwrap();
        let found = ssh_audit(&root);
        fs::remove_dir_all(&root).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].severity, "high");
    }
}

#[cfg(test)]
mod markdown_report {
    use super::*;

    #[test]
    fn cells_cannot_break_the_table() {
        let report = Report {
            host: "web|1".into(),
            score: 90,
            findings: vec![Finding {
                category: "test",
                severity: "low",
                check: "check".into(),
                evidence: "a\nb|c".into(),
                recommendation: "fix".into(),
                new: None,
            }],
            summary: BTreeMap::new(),
            not_checked: Vec::new(),
            fixed: Vec::new(),
        };
        let text = markdown(&report);
        assert!(text.starts_with("**web\\|1**: security score 90/100"));
        assert!(text.contains("| low | check | a b\\|c | fix |"), "{text}");
    }
}

#[cfg(test)]
mod include_position {
    use super::*;

    #[test]
    fn a_line_above_include_wins_over_the_drop_ins() {
        let root = std::env::temp_dir().join(format!("sk-incpos-{}", std::process::id()));
        fs::create_dir_all(root.join("etc/ssh/sshd_config.d")).unwrap();
        fs::write(
            root.join("etc/ssh/sshd_config"),
            "PasswordAuthentication no\nInclude /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\n",
        )
        .unwrap();
        fs::write(
            root.join("etc/ssh/sshd_config.d/50-cloud-init.conf"),
            "PasswordAuthentication yes\nPermitRootLogin no\n",
        )
        .unwrap();
        let found = ssh_audit(&root);
        fs::remove_dir_all(&root).unwrap();
        assert!(found.is_empty(), "{found:?}");
    }
}

#[cfg(test)]
mod password_default {
    use super::*;

    #[test]
    fn a_commented_out_setting_still_allows_passwords() {
        let root = std::env::temp_dir().join(format!("sk-pwdefault-{}", std::process::id()));
        fs::create_dir_all(root.join("etc/ssh")).unwrap();
        let config = root.join("etc/ssh/sshd_config");
        fs::write(&config, "#PasswordAuthentication yes\n").unwrap();
        let found = ssh_audit(&root);
        assert_eq!(found.len(), 1);
        assert!(found[0].evidence.ends_with("(default yes)"));
        // A file included from elsewhere might switch it off, so nothing is claimed.
        fs::write(&config, "Include /etc/ssh/local.conf\n").unwrap();
        assert!(ssh_audit(&root).is_empty());
        fs::remove_dir_all(&root).unwrap();
    }
}

#[cfg(test)]
mod baseline {
    use super::*;

    #[test]
    fn new_and_fixed_findings_are_told_apart() {
        let root = std::env::temp_dir().join(format!("sk-base-{}", std::process::id()));
        fs::create_dir_all(root.join("etc/ssh")).unwrap();
        let config = root.join("etc/ssh/sshd_config");
        fs::write(&config, "PermitRootLogin yes\nPasswordAuthentication yes\n").unwrap();
        let saved = root.join("before.json");
        fs::write(&saved, serde_json::to_string(&run(&root)).unwrap()).unwrap();

        fs::write(
            &config,
            "PermitEmptyPasswords yes\nPasswordAuthentication yes\n",
        )
        .unwrap();
        let mut report = run(&root);
        compare(&mut report, read_baseline(&saved).unwrap());
        let new: Vec<_> = report
            .findings
            .iter()
            .map(|f| (f.check.as_str(), f.new))
            .collect();
        assert_eq!(
            new,
            [
                ("empty SSH passwords", Some(true)),
                ("password authentication", Some(false))
            ]
        );
        assert_eq!(report.fixed.len(), 1);
        assert_eq!(report.fixed[0].check, "root SSH login policy");

        // A file that cannot be read proves nothing was fixed.
        fs::create_dir_all(root.join("etc/shadow")).unwrap();
        let mut report = run(&root);
        compare(&mut report, read_baseline(&saved).unwrap());
        assert!(report.fixed.is_empty());

        fs::write(&saved, "{}").unwrap();
        assert!(read_baseline(&saved).is_err());
        fs::remove_dir_all(&root).unwrap();
    }
}

#[cfg(test)]
mod sudo {
    use super::*;

    #[test]
    fn only_rules_for_every_command_without_a_password_are_reported() {
        let root = std::env::temp_dir().join(format!("sk-sudo-{}", std::process::id()));
        fs::create_dir_all(root.join("etc/sudoers.d")).unwrap();
        fs::write(
            root.join("etc/sudoers"),
            "# bob ALL=(ALL) NOPASSWD: ALL\nbob ALL=(ALL) NOPASSWD: /usr/bin/systemctl restart app\n\
             carl ALL=(ALL) ALL\n",
        )
        .unwrap();
        fs::write(
            root.join("etc/sudoers.d/deploy"),
            "deploy ALL=(ALL) NOPASSWD: SETENV: ALL\n%dev ALL=(ALL) NOPASSWD: \\\n  ALL\nDefaults !authenticate\n",
        )
        .unwrap();
        fs::write(
            root.join("etc/sudoers.d/old.bak"),
            "x ALL=(ALL) NOPASSWD: ALL\n",
        )
        .unwrap();
        let found = sudo_audit(&root);
        assert_eq!(found.len(), 3, "{found:?}");
        assert!(found
            .iter()
            .all(|f| f.evidence.starts_with("etc/sudoers.d/deploy: ")));
    }
}

#[cfg(test)]
mod host_login {
    use super::*;

    #[test]
    fn it_is_reported_only_when_unsafe() {
        let root = std::env::temp_dir().join(format!("sk-host_login-{}", std::process::id()));
        fs::create_dir_all(root.join("etc/ssh")).unwrap();
        fs::write(
            root.join("etc/ssh/sshd_config"),
            "HostbasedAuthentication yes\n",
        )
        .unwrap();
        assert!(ssh_audit(&root)
            .iter()
            .any(|f| f.check == "host-based SSH login"));
        fs::write(
            root.join("etc/ssh/sshd_config"),
            "HostbasedAuthentication no\n",
        )
        .unwrap();
        assert!(!ssh_audit(&root)
            .iter()
            .any(|f| f.check == "host-based SSH login"));
        fs::remove_dir_all(&root).unwrap();
    }
}

#[cfg(test)]
mod user_environment {
    use super::*;

    #[test]
    fn it_is_reported_only_when_unsafe() {
        let root = std::env::temp_dir().join(format!("sk-user_environment-{}", std::process::id()));
        fs::create_dir_all(root.join("etc/ssh")).unwrap();
        fs::write(
            root.join("etc/ssh/sshd_config"),
            "PermitUserEnvironment yes\n",
        )
        .unwrap();
        assert!(ssh_audit(&root)
            .iter()
            .any(|f| f.check == "user environment over SSH"));
        fs::write(
            root.join("etc/ssh/sshd_config"),
            "PermitUserEnvironment no\n",
        )
        .unwrap();
        assert!(!ssh_audit(&root)
            .iter()
            .any(|f| f.check == "user environment over SSH"));
        fs::remove_dir_all(&root).unwrap();
    }
}

#[cfg(test)]
mod syn_cookies {
    use super::*;

    #[test]
    fn switched_off_is_reported() {
        let root = std::env::temp_dir().join(format!("sk-syn-{}", std::process::id()));
        let folder = root.join("proc/sys/net/ipv4");
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join("tcp_syncookies"), "0\n").unwrap();
        assert!(kernel_audit(&root)
            .iter()
            .any(|f| f.check == "SYN flood protection"));
        // 2 sends cookies all the time, which is also protected.
        for safe in ["1\n", "2\n"] {
            fs::write(folder.join("tcp_syncookies"), safe).unwrap();
            assert!(kernel_audit(&root).is_empty());
        }
        fs::remove_dir_all(&root).unwrap();
    }
}

#[cfg(test)]
mod sudo_comments {
    use super::*;

    #[test]
    fn comments_are_not_part_of_a_rule() {
        let root = std::env::temp_dir().join(format!("sk-sudo-comments-{}", std::process::id()));
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::write(root.join("etc/sudoers"), "a ALL=(ALL) NOPASSWD: ALL # for CI\n#1001 ALL=(ALL) NOPASSWD: ALL\n# b ALL=NOPASSWD: ALL\nc ALL=NOPASSWD: /bin/ls # not: ALL\n").unwrap();
        let found: Vec<_> = sudo_audit(&root).into_iter().map(|f| f.evidence).collect();
        assert_eq!(
            found,
            [
                "etc/sudoers: a ALL=(ALL) NOPASSWD: ALL",
                "etc/sudoers: #1001 ALL=(ALL) NOPASSWD: ALL"
            ]
        );
    }
}

#[cfg(test)]
mod sudo_tags {
    use super::*;

    #[test]
    fn a_later_tag_or_user_is_followed() {
        let root = std::env::temp_dir().join(format!("sk-sudo-tags-{}", std::process::id()));
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::write(
            root.join("etc/sudoers"),
            "a ALL=(ALL) NOPASSWD: /bin/ls, PASSWD: ALL\nb ALL=NOPASSWD: /bin/ls, (root) ALL\n",
        )
        .unwrap();
        let found: Vec<_> = sudo_audit(&root).into_iter().map(|f| f.evidence).collect();
        assert_eq!(found, ["etc/sudoers: b ALL=NOPASSWD: /bin/ls, (root) ALL"]);
    }
}

#[cfg(test)]
mod ssh_keyboard_interactive {
    use super::*;

    fn found(name: &str, config: &str) -> Vec<String> {
        let root = std::env::temp_dir().join(format!("sk-kbd-{name}-{}", std::process::id()));
        fs::create_dir_all(root.join("etc/ssh")).unwrap();
        fs::write(root.join("etc/ssh/sshd_config"), config).unwrap();
        ssh_audit(&root).into_iter().map(|f| f.evidence).collect()
    }

    #[test]
    fn pam_can_still_ask_for_a_password() {
        let base = "PasswordAuthentication no\nUsePAM yes\n";
        assert_eq!(
            found("default", base),
            ["KbdInteractiveAuthentication not set (default yes) with UsePAM yes"]
        );
        for (name, extra) in [
            ("off", "KbdInteractiveAuthentication no\n"),
            ("old-name", "ChallengeResponseAuthentication no\n"),
            (
                "key-too",
                "AuthenticationMethods publickey,keyboard-interactive\n",
            ),
        ] {
            assert!(found(name, &format!("{base}{extra}")).is_empty(), "{name}");
        }
        assert!(found("no-pam", "PasswordAuthentication no\n").is_empty());
    }
}

#[cfg(test)]
mod redirects {
    use super::*;

    fn found(name: &str, all: &str, own: &str, forwarding: &str) -> usize {
        let root = std::env::temp_dir().join(format!("sk-redir-{name}-{}", std::process::id()));
        for (path, value) in [
            ("all/accept_redirects", all),
            ("eth0/accept_redirects", own),
            ("eth0/forwarding", forwarding),
        ] {
            let full = root.join("proc/sys/net/ipv4/conf").join(path);
            fs::create_dir_all(full.parent().unwrap()).unwrap();
            fs::write(full, value).unwrap();
        }
        kernel_audit(&root).len()
    }

    #[test]
    fn each_interface_counts() {
        assert_eq!(found("host-own", "0", "1", "0"), 1);
        assert_eq!(found("host-off", "0", "0", "0"), 0);
        assert_eq!(found("router-own-off", "1", "0", "1"), 0);
        assert_eq!(found("router-on", "1", "1", "1"), 1);
    }
}

#[cfg(test)]
mod strict_modes {
    use super::*;

    #[test]
    fn it_is_reported_only_when_unsafe() {
        let root = std::env::temp_dir().join(format!("sk-strict_modes-{}", std::process::id()));
        let file = root.join("etc/ssh/sshd_config");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, "StrictModes no\n").unwrap();
        assert!(ssh_audit(&root)
            .iter()
            .any(|f| f.check == "SSH file permission checks"));
        fs::write(&file, "StrictModes yes\n").unwrap();
        assert!(!ssh_audit(&root)
            .iter()
            .any(|f| f.check == "SSH file permission checks"));
        fs::remove_dir_all(&root).unwrap();
    }
}

#[cfg(test)]
mod rhosts {
    use super::*;

    #[test]
    fn it_is_reported_only_when_unsafe() {
        let root = std::env::temp_dir().join(format!("sk-rhosts-{}", std::process::id()));
        let file = root.join("etc/ssh/sshd_config");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, "IgnoreRhosts no\n").unwrap();
        assert!(ssh_audit(&root)
            .iter()
            .any(|f| f.check == "rhosts files over SSH"));
        fs::write(&file, "IgnoreRhosts yes\n").unwrap();
        assert!(!ssh_audit(&root)
            .iter()
            .any(|f| f.check == "rhosts files over SSH"));
        fs::remove_dir_all(&root).unwrap();
    }
}

#[cfg(test)]
mod weak_ciphers {
    use super::*;

    #[test]
    fn it_is_reported_only_when_unsafe() {
        let root = std::env::temp_dir().join(format!("sk-weak_ciphers-{}", std::process::id()));
        let file = root.join("etc/ssh/sshd_config");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, "Ciphers aes256-ctr,3des-cbc\n").unwrap();
        assert!(ssh_audit(&root)
            .iter()
            .any(|f| f.check == "weak SSH ciphers"));
        fs::write(&file, "Ciphers -3des-cbc\n").unwrap();
        assert!(!ssh_audit(&root)
            .iter()
            .any(|f| f.check == "weak SSH ciphers"));
        fs::remove_dir_all(&root).unwrap();
    }
}

#[cfg(test)]
mod suid_dump {
    use super::*;

    #[test]
    fn it_is_reported_only_when_unsafe() {
        let root = std::env::temp_dir().join(format!("sk-suid_dump-{}", std::process::id()));
        let file = root.join("proc/sys/fs/suid_dumpable");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, "1\n").unwrap();
        assert!(kernel_audit(&root)
            .iter()
            .any(|f| f.check == "memory dumps of privileged programs"));
        fs::write(&file, "0\n").unwrap();
        assert!(!kernel_audit(&root)
            .iter()
            .any(|f| f.check == "memory dumps of privileged programs"));
        fs::remove_dir_all(&root).unwrap();
    }
}

#[cfg(test)]
mod ptrace {
    use super::*;

    #[test]
    fn it_is_reported_only_when_unsafe() {
        let root = std::env::temp_dir().join(format!("sk-ptrace-{}", std::process::id()));
        let file = root.join("proc/sys/kernel/yama/ptrace_scope");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, "0\n").unwrap();
        assert!(kernel_audit(&root)
            .iter()
            .any(|f| f.check == "process inspection"));
        fs::write(&file, "1\n").unwrap();
        assert!(!kernel_audit(&root)
            .iter()
            .any(|f| f.check == "process inspection"));
        fs::remove_dir_all(&root).unwrap();
    }
}

#[cfg(test)]
mod dmesg {
    use super::*;

    #[test]
    fn it_is_reported_only_when_unsafe() {
        let root = std::env::temp_dir().join(format!("sk-dmesg-{}", std::process::id()));
        let file = root.join("proc/sys/kernel/dmesg_restrict");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, "0\n").unwrap();
        assert!(kernel_audit(&root)
            .iter()
            .any(|f| f.check == "kernel log access"));
        fs::write(&file, "1\n").unwrap();
        assert!(!kernel_audit(&root)
            .iter()
            .any(|f| f.check == "kernel log access"));
        fs::remove_dir_all(&root).unwrap();
    }
}

#[cfg(test)]
mod source_route {
    use super::*;

    #[test]
    fn it_is_reported_only_when_unsafe() {
        let root = std::env::temp_dir().join(format!("sk-source_route-{}", std::process::id()));
        let file = root.join("proc/sys/net/ipv4/conf/all/accept_source_route");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, "1\n").unwrap();
        assert!(kernel_audit(&root)
            .iter()
            .any(|f| f.check == "source routed packets"));
        fs::write(&file, "0\n").unwrap();
        assert!(!kernel_audit(&root)
            .iter()
            .any(|f| f.check == "source routed packets"));
        fs::remove_dir_all(&root).unwrap();
    }
}

#[cfg(test)]
mod key_always_needed {
    use super::*;

    #[test]
    fn a_password_on_top_of_a_key_is_not_a_password_login() {
        let root = std::env::temp_dir().join(format!("sk-twostep-{}", std::process::id()));
        fs::create_dir_all(root.join("etc/ssh")).unwrap();
        for (methods, found) in [("publickey,password", 0), ("publickey password", 1)] {
            let text = format!("PasswordAuthentication yes\nAuthenticationMethods {methods}\n");
            fs::write(root.join("etc/ssh/sshd_config"), text).unwrap();
            assert_eq!(ssh_audit(&root).len(), found, "{methods}");
        }
        fs::remove_dir_all(&root).unwrap();
    }
}

#[cfg(test)]
mod root_with_passwords_off {
    use super::*;

    #[test]
    fn root_login_is_high_only_when_a_password_can_be_used() {
        let root = std::env::temp_dir().join(format!("sk-rootkey-{}", std::process::id()));
        fs::create_dir_all(root.join("etc/ssh")).unwrap();
        for (rest, severity) in [
            ("PasswordAuthentication no\n", "high"),
            ("PasswordAuthentication no\nUsePAM no\n", "low"),
            (
                "PasswordAuthentication no\nUsePAM yes\nKbdInteractiveAuthentication no\n",
                "low",
            ),
            ("AuthenticationMethods publickey\n", "low"),
            ("PasswordAuthentication no\nUsePAM yes\n", "high"),
            ("PasswordAuthentication yes\n", "high"),
        ] {
            let text = format!("PermitRootLogin yes\n{rest}");
            fs::write(root.join("etc/ssh/sshd_config"), text).unwrap();
            assert_eq!(ssh_audit(&root)[0].severity, severity, "{rest}");
        }
        fs::remove_dir_all(&root).unwrap();
    }
}

#[cfg(all(test, unix))]
mod permissions {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn open_secrets_and_writable_settings_are_reported() {
        let root = std::env::temp_dir().join(format!("sk-modes-{}", std::process::id()));
        fs::create_dir_all(root.join("etc/ssh")).unwrap();
        let mode = |file: &str, mode: u32| {
            fs::write(root.join(file), "").unwrap();
            fs::set_permissions(root.join(file), fs::Permissions::from_mode(mode)).unwrap();
        };
        // The usual modes, including Fedora's group-readable host keys.
        mode("etc/passwd", 0o644);
        mode("etc/shadow", 0o640);
        mode("etc/sudoers", 0o440);
        mode("etc/ssh/ssh_host_ed25519_key", 0o640);
        mode("etc/ssh/ssh_host_ed25519_key.pub", 0o644);
        assert!(permission_audit(&root).is_empty());
        mode("etc/passwd", 0o666);
        mode("etc/shadow", 0o644);
        mode("etc/ssh/ssh_host_ed25519_key", 0o604);
        let found: Vec<_> = permission_audit(&root)
            .into_iter()
            .map(|f| f.evidence)
            .collect();
        assert_eq!(
            found,
            [
                "etc/passwd has mode 0666",
                "etc/shadow has mode 0644",
                "etc/ssh/ssh_host_ed25519_key has mode 0604",
            ]
        );
        fs::remove_dir_all(&root).unwrap();
    }
}

#[cfg(test)]
mod bpf {
    use super::*;

    #[test]
    fn only_a_zero_is_reported() {
        for (value, expected) in [("0", 1), ("1", 0), ("2", 0)] {
            let root = std::env::temp_dir().join(format!("sk-bpf{value}-{}", std::process::id()));
            let folder = root.join("proc/sys/kernel");
            fs::create_dir_all(&folder).unwrap();
            fs::write(folder.join("unprivileged_bpf_disabled"), value).unwrap();
            let found = kernel_audit(&root);
            assert_eq!(found.len(), expected, "{value}");
            fs::remove_dir_all(root).unwrap();
        }
    }
}

#[cfg(test)]
mod every_include {
    use super::*;

    #[test]
    fn included_files_are_read_wherever_they_are() {
        let root = std::env::temp_dir().join(format!("sk-incl-{}", std::process::id()));
        for (file, text) in [
            (
                "etc/ssh/sshd_config",
                "Include custom/*.conf /etc/ssh/one.conf\nPasswordAuthentication yes\n",
            ),
            ("etc/ssh/custom/a.conf", "Include /etc/more/deep.conf\n"),
            (
                "etc/more/deep.conf",
                "PasswordAuthentication no\nPermitRootLogin yes\n",
            ),
            (
                "etc/ssh/one.conf",
                "Include one.conf\nPermitEmptyPasswords yes\n",
            ),
        ] {
            let path = root.join(file);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        let found: Vec<_> = ssh_audit(&root).into_iter().map(|f| f.evidence).collect();
        assert_eq!(found, ["PermitRootLogin yes", "PermitEmptyPasswords yes"]);
        fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn an_absolute_link_stays_inside_the_audited_system() {
        let root = std::env::temp_dir().join(format!("sk-link-{}", std::process::id()));
        fs::create_dir_all(root.join("etc/ssh")).unwrap();
        fs::create_dir_all(root.join("usr/share/policy-for-test")).unwrap();
        fs::write(
            root.join("usr/share/policy-for-test/ssh.txt"),
            "Ciphers aes256-cbc\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(
            "/usr/share/policy-for-test/ssh.txt",
            root.join("etc/ssh/policy.config"),
        )
        .unwrap();
        fs::write(
            root.join("etc/ssh/sshd_config"),
            "Include policy.config\nPasswordAuthentication no\n",
        )
        .unwrap();
        let found: Vec<_> = ssh_audit(&root).into_iter().map(|f| f.evidence).collect();
        assert_eq!(found, ["Ciphers aes256-cbc"]);
        fs::remove_dir_all(&root).unwrap();
    }
}

#[cfg(test)]
mod empty_in_passwd {
    use super::*;

    #[test]
    fn passwd_is_looked_at_too() {
        let root = std::env::temp_dir().join(format!("sk-pwd-{}", std::process::id()));
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::write(
            root.join("etc/passwd"),
            "root:x:0:0::/root:/bin/sh\nguest::1000:1000::/h:/bin/sh\n+::::::\n",
        )
        .unwrap();
        let found: Vec<_> = password_audit(&root)
            .into_iter()
            .map(|f| f.evidence)
            .collect();
        assert_eq!(found, ["guest has no password"]);
        fs::remove_dir_all(&root).unwrap();
    }
}

#[cfg(test)]
mod system_preload {
    use super::*;

    #[test]
    fn a_preloaded_library_is_reported_and_comments_are_not() {
        let root = std::env::temp_dir().join(format!("sk-preload-{}", std::process::id()));
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::write(root.join("etc/ld.so.preload"), "# none\n\n").unwrap();
        assert!(preload_audit(&root).is_empty());
        fs::write(
            root.join("etc/ld.so.preload"),
            "/lib/a.so:/lib/b.so # why\n",
        )
        .unwrap();
        assert_eq!(
            preload_audit(&root)[0].evidence,
            "etc/ld.so.preload names /lib/a.so, /lib/b.so"
        );
        fs::remove_dir_all(&root).unwrap();
    }
}
