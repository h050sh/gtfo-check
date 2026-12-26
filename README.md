# GTFOBins Auto-Checker + Extended Linux Privilege Escalation Scanner

Self-contained shell script that scans a Linux system for privilege escalation vectors — cross-referenced against all **435 GTFOBins** entries, plus extended system misconfiguration checks. No dependencies, no internet needed on target.

> **Note:** This tool is read-only — it never exploits anything automatically. It only suggests commands you can run manually.

## Usage

```bash
chmod +x gtfo-check.sh
./gtfo-check.sh
```

Options: `-v` adds recon context, `--no-color` disables colors, `--watch [MIN]` only watches for new processes for MIN minutes (default 5, pspy-style) and reports a command root repeats as CRITICAL, `--scan-watch[=N]` watches the process list for N seconds during the normal scan. `LHOST` / `LPORT` set the address used in suggested commands.

## What it scans

### GTFOBins checks

| Check | Command | Description |
|-------|---------|-------------|
| SUID | `find / -perm -4000` | Binaries that run as owner (usually root) |
| SGID | `find / -perm -2000` | Binaries that run as group |
| Capabilities | `getcap -r /` | Binaries with Linux capabilities |
| Sudo | `sudo -n -l` | Sudo-allowed binaries (needs NOPASSWD or cached creds) |
| Writable files | `find / -writable` | Files owned by other users that you can write to |

### Extended privilege escalation checks

| Area | What it looks for |
|------|-------------------|
| What root runs | Everything root executes (systemd units, cron, hooks, apt, logrotate, D-Bus, sshd, PAM, snmpd, running processes, sudo rules) and the files and directories those scripts use, tested for write access including replace-by-rename, missing paths and symlinks |
| Search paths | `PATH`, `PYTHONPATH`, `PERL5LIB`, `LD_*` used by root jobs; writable module directories of Python and Perl; loader config including `include` directives |
| sudo and alternatives | GTFOBins rules with the rule's own arguments, shells, wildcards, `SETENV`/`env_keep`, custom scripts behind sudo, readable sudoers of all accounts; `doas.conf`, polkit rules, PAM lines that skip the password, where sshd takes authorized keys from |
| SUID / SGID / capabilities | Renamed copies recognised by content, custom binaries inspected for RPATH, libraries and commands without a path, version checks for known local-root CVEs |
| Sockets and services | Writable Unix sockets (container runtimes, root tmux/screen, databases, FastCGI), loopback listeners with owner and process, database servers running as root |
| Credentials | Config files in many formats (key=value, PHP, YAML, XML, URLs with userinfo), process arguments and environments, shell history, logs, mail spools, editor leftovers, cloud-init data, git history, application archives (jar/war) |
| Databases and hashes | Login tables in readable SQLite databases, password hashes in dumps and exports, password managers, keyrings and keystores |
| Keys | Private keys in and outside `~/.ssh`, which account accepts them, SSH certificate authorities |
| Accounts and groups | Accounts with a login shell and their groups, docker/lxd/disk/shadow and non-default groups with what they give access to, extra uid-0 accounts |
| Files and disks | `/etc/passwd`, `/etc/shadow` and copies, writable directories, block devices and device nodes outside `/dev`, fstab user mounts, NFS exports |
| Cron and schedules | Non-default cron jobs, the user's own crontab, root-owned files in directories you own, opt-in process watch (`--watch [MIN]`, `--scan-watch[=N]`) |
| Context | Custom services and programs not from packages, web server sites, containers and Kubernetes tokens, anomalies under `/`, port knocking |
| Known products | Credentials and risky settings in the config of common software: Passbolt, Cacti, Drupal, Joomla, MediaWiki, Mosquitto, Logstash, kubelet, Vault, MongoDB, Redis, rsync, Tomcat, Grafana, Zabbix, LDAP clients, IPsec, OpenVPN, Ansible, Docker, PostgreSQL, MySQL, Samba, FTP, Jenkins, git servers, docker-compose |
| Group access | Files you can read although they are not world-readable, files guarded by groups you are not in, D-Bus policies added by hand, writable name-resolution files |

## Output

For each finding, the tool shows:
- **What was found** (binary, file, misconfiguration)
- **Why it matters** (context and risk)
- **Suggested command** (copy-paste ready, but never executed automatically)

### Example

```
━━━ CRITICAL — instant root

  ✗ [1] Files that root runs or loads, and that you can change
    /opt/acme/etc/backup.conf
        why:  /opt/acme/etc is writable by you, so /opt/acme/etc/backup.conf can be replaced
        used: /opt/acme/bin/acme-backup.sh (sudo rule: (root) NOPASSWD: /opt/acme/bin/acme-backup.sh): CONF=/opt/acme/etc/backup.conf
      $ ls -ld /opt/acme/etc/backup.conf

━━━ HIGH — likely root with one more step

  ✗ [2] Credentials in /var/www/html/wordpress/wp-config.php
      23:define( 'DB_PASSWORD', '...' );
    Passwords get reused. Try it for your own account and for the accounts with a login shell: root webadmin

━━━ COPY-PASTE ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# [CRIT] Files that root runs or loads, and that you can change
ls -ld /opt/acme/etc/backup.conf
```

Findings are ranked CRITICAL, HIGH, MEDIUM, INFO, followed by a block with only the commands.

## Data source

All 435 entries from [GTFOBins](https://gtfobins.github.io/) are embedded in the script — no network access or external files required.
