# Build Review Scripts v3

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Version](https://img.shields.io/badge/Version-3.0.0-informational.svg)](#whats-new-in-v3)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-blue.svg)](#scripts-included)

Automated security configuration reviews for Windows, Linux and macOS hosts. The checks are based on CIS Benchmarks, DISA STIGs and findings that come up repeatedly in real build reviews. Each script produces a report you can paste straight into a penetration test write-up, plus optional JSON, CSV and HTML exports.

> **For authorised security assessments only.** Get written permission before you run these scripts on any system.

---

## Table of Contents

- [What's new in v3](#whats-new-in-v3)
- [Scripts included](#scripts-included)
- [Requirements](#requirements)
- [Quick start](#quick-start)
- [Usage](#usage)
  - [Linux](#linux-build-review)
  - [Windows (PowerShell)](#windows-build-review-powershell)
  - [Windows (launcher)](#windows-launcher)
  - [macOS](#macos-security-audit)
- [Output](#output)
- [Severity ratings](#severity-ratings)
- [Exit codes and CI use](#exit-codes-and-ci-use)
- [Assessment coverage](#assessment-coverage)
- [After the assessment](#after-the-assessment)
- [Contributing](#contributing)
- [Disclaimer](#disclaimer)
- [License](#license)

---

## What's new in v3

All three scripts are now at **v3.0.0** and work the same way.

**Consistent across every platform**
- **Finding IDs.** Every finding gets a stable ID: `LNX-001`, `WIN-001` or `MAC-001`.
- **One severity scale.** `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `CHECK`, `PASS` and `INFO`. `CHECK` means "verify this manually" and replaces the old macOS `ERROR`.
- **Exports.** Add JSON, CSV or a self-contained HTML report with `--json`, `--csv`, `--html` or `--all-formats` (`-Json`, `-Csv`, `-HTMLReport` or `-AllFormats` on Windows). The HTML report has severity cards, filter buttons and a search box.
- **Exit codes.** `0` means no Critical or High findings, `1` means High findings and `2` means Critical findings, so the scripts can gate CI pipelines.
- **Output options.** `-o` / `-OutputPath` takes a file or a directory. Quiet mode writes report files only.
- **Report protection.** Reports are created readable only by their owner, because they contain sensitive data. When a script runs under `sudo`, the reports belong to the invoking user.
- **Summary.** The end of each run lists every Critical and High finding with its ID.
- **CSV safety.** CSV exports guard against formula injection.

**Linux (`linux-build-review.sh`, previously v1.0.0)**
- **Accuracy fixes.**
  - SSH settings come from `sshd -T`, so `Include` files and defaults are respected. The fallback parser uses sshd's first-match-wins rule.
  - The MySQL check no longer reports root as passwordless just because a `~/.my.cnf` exists.
- **New: OS end-of-life.** Date-based checks for Ubuntu, Debian, CentOS, RHEL clones and Amazon Linux.
- **New: privilege escalation.**
  - sudo version ranges for CVE-2021-3156 (Baron Samedit), CVE-2023-22809, CVE-2025-32462 and CVE-2025-32463.
  - pkexec (PwnKit, CVE-2021-4034).
  - GTFOBins SUID binaries and file capabilities.
  - Writable systemd units and library paths, and container runtime sockets.
- **New: credential exposure.**
  - Unencrypted SSH private keys.
  - Cloud, container and tool credential files.
  - Secrets in shell history and configuration files.
- **New: other coverage.**
  - Mount options, kernel hardening sysctls, CPU vulnerability mitigations and bootloader passwords.
  - IPv6-aware firewall checks.
  - Externally exposed sensitive ports, including an unauthenticated Docker API on 2375.
- **Speed.** One filesystem pass replaces several. `--quick` skips it, and `--skip-updates` skips the package update check.

**Windows (`Windows-Build-Review.ps1`, previously v1.0.0)**
- **New: OS support status.** Build-based end-of-life tables for Windows Server, Windows 10 (including LTSC) and Windows 11.
- **Policy-aware settings.**
  - Password and lockout policy is read with `secedit`, and the audit policy is parsed from `auditpol /backup`, so results don't depend on the display language.
  - RDP and WinRM checks read Group Policy as well as local settings.
- **New: credential protection.** LSA protection (RunAsPPL 1 and 2), Credential Guard, HVCI and stored autologon passwords.
- **New: network protocols.** SMB server and client signing, LLMNR, NetBIOS, mDNS and WPAD, and legacy SCHANNEL protocols.
- **New: Defender detail.** Tamper Protection, ASR rules and overly broad exclusions. Defender being passive is no longer reported as a failure when a third-party AV is installed.
- **Privilege escalation.**
  - Service binary, folder and service ACL (SDDL) permissions.
  - Unquoted service paths, only when an intermediate folder is writable.
  - Scheduled tasks, writable machine PATH entries, Run keys and AlwaysInstallElevated for every loaded user hive.
- **New: credential exposure.** HiveNightmare, unattend files, PowerShell history, profile credential files, WinSCP, KeePass, `web.config` and Windows LAPS as well as legacy LAPS.
- **New: security features.** Application control (AppLocker and WDAC), PowerShell Constrained Language Mode and PowerShell v2, Sysmon, log forwarding and SmartScreen.
- **Behaviour changes.**
  - `Clear-Host` was removed, so the console history survives.
  - Reports no longer land in `C:\Windows\System32` when the script runs from an elevated prompt.

**Windows launcher (`Run-Windows-Build-Review.bat`)**
- Arguments are forwarded to the PowerShell script, including through the UAC elevation prompt.
- The launcher checks that the `.ps1` file is present and runs from its own folder.
- It explains the exit code and passes it back. Set `NOPAUSE=1` for unattended use.

**macOS (`macos_security_audit.sh`, previously `macos_security_auditv2.sh` v2.0.0)**
- **New: support status.** macOS 13 and older are reported as unsupported.
- **New: login window.** Name and password fields, password hints, login banner and console access.
- **New: other checks.** Network time sync and the sudo CVE checks.
- **New: credential exposure.** Unencrypted SSH keys, cloud credentials and secrets in shell history.
- **Compatibility.** Runs on the bash 3.2 that ships with macOS. No Homebrew bash needed.

---

## Scripts included

| Script | Platform | Description |
|--------|----------|-------------|
| `linux-build-review.sh` | Linux | Bash script with 12 assessment phases |
| `Windows-Build-Review.ps1` | Windows | PowerShell script with 10 assessment phases |
| `Run-Windows-Build-Review.bat` | Windows | Double-click launcher that elevates and runs the PowerShell script |
| `macos_security_audit.sh` | macOS | Bash script with 17 assessment sections |

---

## Requirements

| Platform | Requirements | Tested on |
|----------|--------------|-----------|
| Linux | Bash 4.0+ and GNU coreutils/findutils. Root is recommended. | Ubuntu 18.04+, Debian 10+, RHEL/Rocky/Alma 8+, CentOS 7, Amazon Linux 2/2023 |
| Windows | PowerShell 5.1 or 7.x. Run as Administrator for full coverage. | Windows 10/11, Windows Server 2016–2025 |
| macOS | The built-in `/bin/bash` 3.2. Run with sudo for full coverage. | macOS 12 Monterey to macOS 26 Tahoe, Intel and Apple Silicon |

None of the scripts install anything or need network access. The one exception is the optional package and update checks, which you can skip.

---

## Quick start

```bash
# Linux
git clone https://github.com/Mr-Whiskerss/Build_Review_Auto_Scripts.git
cd Build_Review_Auto_Scripts
chmod +x linux-build-review.sh
sudo ./linux-build-review.sh --all-formats
```

```powershell
# Windows (elevated PowerShell)
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\Windows-Build-Review.ps1 -AllFormats
```

```bash
# macOS
chmod +x macos_security_audit.sh
sudo ./macos_security_audit.sh --all-formats
```

To copy a script to a target with no internet access, use `scp` (Linux and macOS) or `Copy-Item -ToSession` / RDP clipboard (Windows).

---

## Usage

### Linux build review

```text
Usage: sudo linux-build-review.sh [options]

  -o, --output FILE    Write the text report to FILE (or into FILE if it is a directory)
  -q, --quiet          No terminal output; write the report files only
      --no-color       Disable colours
      --json           Also write findings as JSON   (<report>.json)
      --csv            Also write findings as CSV    (<report>.csv)
      --html           Also write an HTML report     (<report>.html)
      --all-formats    Shorthand for --json --csv --html
      --skip-updates   Skip the package update check
      --quick          Skip slow filesystem-wide scans
  -V, --version        Print the version and exit
  -h, --help           Show this help message
```

```bash
sudo ./linux-build-review.sh                          # Text report in the current directory
sudo ./linux-build-review.sh --all-formats -o /tmp/   # Text, JSON, CSV and HTML in /tmp
sudo ./linux-build-review.sh --quick --skip-updates   # Fast run: no filesystem scan or package check
./linux-build-review.sh                               # Unprivileged run (limited coverage)
```

The default report name is `linux-review-<host>-<timestamp>.txt`.

### Windows build review (PowerShell)

| Parameter | Description |
|-----------|-------------|
| `-OutputPath <path>` | File or directory for the text report. The default is the script folder. |
| `-HTMLReport` | Also write an HTML report |
| `-Json` | Also write findings as JSON |
| `-Csv` | Also write findings as CSV |
| `-AllFormats` | Shorthand for `-Json -Csv -HTMLReport` |
| `-SkipPrivEsc` | Skip phase 8 (privilege escalation) |
| `-SkipUpdates` | Skip the slow Windows Update search for pending updates |
| `-SkipSysvol` | Skip the SYSVOL Group Policy Preference password search on domain-joined hosts |
| `-Quiet` | No console output; write report files only |

```powershell
.\Windows-Build-Review.ps1
.\Windows-Build-Review.ps1 -OutputPath C:\Reviews\ -AllFormats
.\Windows-Build-Review.ps1 -SkipUpdates -SkipSysvol -Quiet -Json
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Windows-Build-Review.ps1 -AllFormats
```

The default report name is `Windows-Review-<host>-<timestamp>.txt`.

### Windows launcher

Double-click `Run-Windows-Build-Review.bat`, or run it from `cmd.exe`. The launcher:

1. Checks that `Windows-Build-Review.ps1` is in the same folder.
2. Prompts for elevation if needed. If you decline, it continues with limited coverage.
3. Runs the script with `-ExecutionPolicy Bypass` and passes on any arguments you gave it.
4. Explains the exit code and returns it.

```bat
Run-Windows-Build-Review.bat
Run-Windows-Build-Review.bat -AllFormats -OutputPath C:\Reviews\
set NOPAUSE=1 && Run-Windows-Build-Review.bat -Quiet -Json
```

> The PowerShell script replaces the old standalone `Windows-Build-Review.bat`. On hosts where PowerShell is blocked, use PowerShell 7 portable (`pwsh.exe`), or collect the data manually.

### macOS security audit

```text
Usage: sudo macos_security_audit.sh [options]

  -o, --output FILE    Write the text report to FILE (or into FILE if it is a directory)
  -q, --quiet          No terminal output; write the report files only
      --no-color       Disable colours only
      --json           Also write findings as JSON   (<report>.json)
      --csv            Also write findings as CSV    (<report>.csv)
      --html           Also write an HTML report     (<report>.html)
      --all-formats    Shorthand for --json --csv --html
      --skip-updates   Skip the slow softwareupdate -l check
  -V, --version        Print the version and exit
  -h, --help           Show this help message
```

```bash
sudo ./macos_security_audit.sh
sudo ./macos_security_audit.sh --all-formats -o ~/Desktop/
sudo ./macos_security_audit.sh -q --json --skip-updates
```

The default report name is `macos_audit_<host>_<timestamp>.txt`.

> Without sudo, the TCC database, FileVault details, firewall settings and some user checks are reported as `CHECK`.

---

## Output

Every run writes a plain-text report without colour codes. Exports use the same base name:

```text
linux-review-web01-20261201_103000.txt     # Full console output
linux-review-web01-20261201_103000.json    # Machine-readable findings
linux-review-web01-20261201_103000.csv     # One row per finding (Excel / Sheets)
linux-review-web01-20261201_103000.html    # Self-contained, filterable report
```

### Text report

```text
================================================================================
 PHASE 3: USER AND AUTHENTICATION REVIEW
================================================================================

--- 3.3 SSH Server Configuration ---

[PASS] PermitRootLogin is no
[MEDIUM] SSH password authentication is enabled
    Enforce key-based authentication
[HIGH] NOPASSWD sudo rules present
    Users can run commands as root without re-authenticating
    | deploy ALL=(ALL) NOPASSWD: ALL

================================================================================
 ASSESSMENT SUMMARY
================================================================================
  Critical: 1   High: 4   Medium: 9   Low: 6   Check: 3   Pass: 41   Info: 12
  Overall Risk: CRITICAL

  Critical and High findings:
  [CRITICAL] LNX-087 sudo 1.9.15p5 is vulnerable to CVE-2025-32463 (chroot)
  [HIGH]     LNX-031 NOPASSWD sudo rules present
```

### JSON

```json
{
  "tool": "linux-build-review",
  "version": "3.0.0",
  "host": "web01",
  "os": "Ubuntu 24.04.1 LTS",
  "generated": "2026-12-01T10:30:00Z",
  "summary": { "critical": 1, "high": 4, "medium": 9, "low": 6, "check": 3, "pass": 41, "info": 12, "overall_risk": "CRITICAL" },
  "findings": [
    {
      "id": "LNX-031",
      "severity": "HIGH",
      "section": "3.4 Sudo Configuration",
      "title": "NOPASSWD sudo rules present",
      "detail": "Users can run commands as root without re-authenticating",
      "evidence": ["deploy ALL=(ALL) NOPASSWD: ALL"]
    }
  ]
}
```

Example queries:

```bash
jq -r '.findings[] | select(.severity=="CRITICAL" or .severity=="HIGH") | "\(.id)\t\(.title)"' report.json
jq '.summary' report.json
```

```powershell
(Get-Content report.json | ConvertFrom-Json).findings | Where-Object severity -eq 'HIGH'
```

### CSV

The columns are `ID, Severity, Section, Title, Detail, Evidence`. Evidence lines are joined with ` | `. Values beginning with `=`, `+`, `-` or `@` get a leading `'`, so spreadsheets don't run them as formulas.

### HTML

A single file with no external resources. It shows host details, severity count cards and an overall risk rating, plus a findings table you can filter by severity or search by text. Open it in any browser or attach it to a ticket.

---

## Severity ratings

| Severity | Meaning | Example |
|----------|---------|---------|
| **CRITICAL** | Immediate compromise or trivial privilege escalation | Docker socket writable by users, unattend.xml with a password, vulnerable sudo |
| **HIGH** | Significant risk; fix before go-live | WDigest enabled, SSH root login with password, no firewall, EOL OS |
| **MEDIUM** | Weakens the security posture | SMB signing not required, weak password policy, LLMNR enabled |
| **LOW** | Best-practice deviation | No login banner, PowerShell transcription off |
| **CHECK** | Needs manual verification, either because data couldn't be collected or the result depends on context | Non-standard SUID binary, insufficient privileges |
| **PASS** | Control is configured securely | FileVault on, RunAsPPL enabled |
| **INFO** | Context for the report | OS version, listening ports, installed agents |

Treat severities as a starting point. Adjust them for the system's role and exposure before you report.

---

## Exit codes and CI use

| Code | Meaning |
|------|---------|
| `0` | No Critical or High findings |
| `1` | At least one High finding, and no Criticals |
| `2` | At least one Critical finding |
| `64` | Invalid command-line option (Linux and macOS only; PowerShell returns `1` for bad parameters) |

```bash
# Fail a pipeline stage on any Critical finding; keep the reports as artifacts
sudo ./linux-build-review.sh -q --all-formats -o ./reports/
rc=$?
[ "$rc" -ge 2 ] && { echo "Critical findings - see reports/"; exit 1; }
```

```powershell
.\Windows-Build-Review.ps1 -Quiet -Json -OutputPath .\reports\
if ($LASTEXITCODE -ge 1) { throw "High or Critical findings detected" }
```

```bash
# Weekly scheduled audit (root crontab)
0 9 * * 1 /opt/build-review/linux-build-review.sh -q --json -o /var/log/build-review/
```

---

## Assessment coverage

### Linux: 12 phases

| Phase | Checks |
|-------|--------|
| 1. System information | OS and kernel, OS end-of-life date, virtualisation, running services, listening ports, externally exposed sensitive ports |
| 2. Patch management | Pending and security updates (apt, dnf/yum, zypper), unattended upgrades, reboot required |
| 3. Users and authentication | UID 0 accounts, empty passwords, privileged groups (sudo/wheel/docker/lxd/disk), effective sshd config, sudoers (NOPASSWD, `!authenticate`, wildcards, writable includes), `.rhosts`/`hosts.equiv`, home directory permissions |
| 4. PAM and password policy | pwquality/cracklib, faillock/tally2 lockout, login.defs aging, UMASK, password hashing algorithm |
| 5. Filesystem | SUID/SGID inventory, world-writable files and directories, unowned files, permissions on shadow/passwd/sudoers, `/tmp` and `/dev/shm` mount options, file capabilities |
| 6. Network | Kernel network sysctls, ufw/firewalld/nftables/iptables (IPv4 and IPv6), legacy services (telnet, rsh, tftp, FTP), NFS exports (`no_root_squash`), SNMP communities |
| 7. Logging and auditing | auditd status and rules, rsyslog/journald, remote forwarding, log permissions, time sync, AIDE/Tripwire |
| 8. Kernel and boot | SELinux/AppArmor, ASLR, kptr/dmesg restrict, ptrace scope, unprivileged BPF/userns, CPU mitigations, risky kernel modules, GRUB password, Secure Boot, core dumps, kernel version |
| 9. Credential exposure | Unencrypted SSH keys, `authorized_keys` permissions, AWS/GCP/Azure/kube/docker/git credentials, secrets in shell history and config files |
| 10. Scheduled tasks | System and user crontabs, at jobs, systemd timers, writable cron scripts, cron.allow/deny |
| 11. Privilege escalation | GTFOBins SUID binaries, sudo CVE ranges, PwnKit, writable systemd units and service binaries, writable library paths and `ld.so.preload`, container runtime sockets |
| 12. Third-party services | Apache/Nginx (version disclosure, directory listing), MySQL/MariaDB (passwordless root), PostgreSQL (`trust` auth), Redis/Memcached/MongoDB/Elasticsearch exposure, Docker/Podman configuration |

### Windows: 10 phases

| Phase | Checks |
|-------|--------|
| 1. OS and patching | Build-based support status (Server, 10, 10 LTSC, 11), hotfix age, pending updates, WSUS over HTTP, Windows Update policy, EOL and high-risk software, remote access tools |
| 2. Users and accounts | Built-in Administrator and Guest, accounts without a required password, non-expiring passwords, accounts unused for 90+ days, broad groups in local Administrators, secedit password and lockout policy, autologon passwords, inactivity lock |
| 3. Remote access | RDP with NLA, encryption level and security layer (policy-aware); WinRM unencrypted traffic, Basic auth and listeners; OpenSSH server config |
| 4. Security configuration | WDigest, RunAsPPL, Credential Guard and HVCI, cached logons, LM compatibility, NoLMHash, anonymous SAM/share access, SMBv1, SMB signing (server and client), share ACLs, LLMNR/NetBIOS/mDNS/WPAD, SCHANNEL legacy protocols, UAC, AutoRun, Print Spooler and Point and Print |
| 5. Firewall | Profile state and default action, logging, inbound allow-any rules on sensitive ports, listening ports |
| 6. Endpoint protection | Registered AV, EDR and agent detection (process names), Defender real-time protection, signature age, Tamper Protection, cloud protection, PUA, ASR rules, broad exclusions |
| 7. Logging | Advanced audit policy by subcategory GUID, CIS event log sizes, Script Block, Module and Transcription logging, PowerShell v2, Sysmon, WEF and SIEM forwarding |
| 8. Privilege escalation | Token privileges (SeImpersonate and others), AlwaysInstallElevated (HKLM and every user hive), unquoted service paths with writable folders, weak service binary, folder and SDDL permissions, writable scheduled task binaries, writable machine PATH entries, writable Run key targets, Credential Manager entries |
| 9. Credential exposure | Unattend and sysprep files, HiveNightmare, backup SAM files, PowerShell history, credential files in profiles (SSH, FileZilla, RDCMan, gcloud, AWS), WinSCP sessions, KeePass databases, `web.config` connection strings, GPP `cpassword` in SYSVOL, Windows and legacy LAPS |
| 10. Security features | BitLocker per volume, Secure Boot, AppLocker and WDAC, PowerShell language mode and execution policy, Windows Script Host, SmartScreen |

### macOS: 17 sections

| Section | Checks |
|---------|--------|
| System information | Version, hardware, support status |
| System Integrity Protection | SIP, Authenticated Root |
| Gatekeeper and malware protection | Gatekeeper, XProtect and XProtect Remediator versions |
| FileVault | Encryption status, encryption in progress, personal and institutional recovery keys |
| User accounts | Admin users, guest account, auto-login, root account, password policy, screen lock |
| Login window | Name and password fields, password hints, login banner, console access |
| Firewall | Application firewall, stealth mode, block-all, logging, allowed apps |
| Network | Interfaces, listening services, sharing services (SSH, Screen, File, Remote Apple Events, Internet Sharing), Bluetooth |
| Remote management and MDM | MDM enrolment, configuration profiles, Apple Remote Desktop |
| Application security | Third-party kernel and system extensions, non-Apple launch daemons and agents, unsigned applications |
| Privacy and TCC | Full Disk Access, Accessibility and Screen Recording grants, Location Services, Siri and analytics |
| Security software | EDR and AV detection (CrowdStrike, SentinelOne, Defender, Jamf Protect and others) |
| Firmware and hardware | Startup security (Apple Silicon), Secure Boot (T2), firmware password (Intel) |
| Logging and auditing | Unified logging, `audit_control`, install log, network time sync |
| Privilege escalation | SUID/SGID binaries in non-system locations, sudoers NOPASSWD, sudo CVE ranges, launch items writable by non-root users, world-writable directories |
| Credential exposure | Unencrypted SSH keys, cloud credentials, secrets in shell history |
| Software updates | Pending updates, automatic update and security response settings |

---

## After the assessment

- Move the reports off the host. They contain sensitive configuration detail, and the scripts create them with owner-only permissions for that reason.
- Remove the scripts and reports from the target:

```bash
rm -f linux-build-review.sh macos_security_audit.sh linux-review-*.* macos_audit_*.*
```

```powershell
Remove-Item .\Windows-Build-Review.ps1, .\Run-Windows-Build-Review.bat, .\Windows-Review-*.* -Force
```

- Tell the system owner if the run may have set off EDR or SIEM alerts, for example from SUID enumeration or the credential file search.

---

## Contributing

Pull requests are welcome. For larger changes, open an issue first.

1. **No dependencies.** Use tools that ship with the OS.
2. **Compatibility.** Linux scripts target bash 4+, the macOS script must run on bash 3.2 (no `${var,,}`, associative arrays or `mapfile`), and PowerShell must run on 5.1 (no `??`, ternaries or `-Parallel`).
3. **Record findings properly.** Use the script's finding helper (`finding`, `result_*` or `Write-Finding`) so every result gets an ID and appears in the exports.
4. **Report what couldn't be checked.** When data can't be collected, record a `CHECK` finding instead of failing silently or reporting a false `PASS`.
5. **Run the linters** before you submit:
   ```bash
   shellcheck linux-build-review.sh macos_security_audit.sh
   pwsh -c "Invoke-ScriptAnalyzer ./Windows-Build-Review.ps1"
   ```
6. **Keep the docs current.** Update the coverage tables in this README when you add checks.

---

## Disclaimer

These scripts are for **authorised security testing and assessment only**.

- Get **written authorisation** before running them on any system.
- The authors are not responsible for misuse or damage.
- The scripts read system configuration and change nothing, but they may trigger security alerts. Coordinate with the system owner.
- The filesystem scans can be I/O-heavy on large hosts. Use `--quick` or run them outside peak hours.
- Automated results can include false positives and negatives. Verify findings manually before reporting.

---

## License

MIT. See [LICENSE](LICENSE).

## Acknowledgements

- [CIS Benchmarks](https://www.cisecurity.org/cis-benchmarks/)
- [DISA STIGs](https://public.cyber.mil/stigs/)
- [NCSC guidance](https://www.ncsc.gov.uk/)
- [GTFOBins](https://gtfobins.github.io/) and [LOLBAS](https://lolbas-project.github.io/)
- [HackTricks](https://book.hacktricks.wiki/)
- [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings)
- [Objective-See](https://objective-see.org/tools.html)
