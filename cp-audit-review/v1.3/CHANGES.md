# CP Audit 1.3: fixes to 1.2

**Practice only.** The CyberPatriot 19 rules ban scripts made in whole or in part with AI during competition rounds (3010.4.A.2, 3010.4.D). They also ban posting CyberPatriot scripts publicly (3011.5; 3009.3 item 14). Keep this somewhere private and run it only on practice images.

## How to run (same as 1.2)

- Linux Mint, Ubuntu or Debian: `sudo sh cp-audit.sh --all`
- FreeBSD, as root: `sh cp-audit.sh --all`

It only reports. Nothing changes unless you add `--apply`.

On Linux, `--core-only` skips the slower playbook pass, and `sudo sh cp-audit.sh --playbook -n` runs only the playbook, with its info lines (SSH logins, Firefox downloads).

## What changed on Linux

| Problem in 1.2 | Fix in 1.3 |
|---|---|
| Refused Ubuntu with "Expected Linux Mint, Debian or FreeBSD", exit 2 | Ubuntu accepted, plus any system whose `ID_LIKE` names ubuntu or debian |
| README reader failed on real READMEs: 0 of 6 practice READMEs fully right | 6 of 6 give the right users, admins and services. Fixes: Aeacus `<head>` with no `</head>`, "(you)" notes, "- note" after a name, "Points" sections, "the following services must remain functional" |
| All playbook results flattened to REVIEW (live BotForge: 10 HIGH, 247 REVIEW) | The playbook's own severity is kept: `[!!]` becomes HIGH, `[??]` stays REVIEW (live BotForge: 106 HIGH, 169 REVIEW) |
| Lists under a finding (files, accounts) were dropped, so "World-writable files:" showed no files | The first 6 items appear with the finding, then "+N more" |
| README lists were not given to the playbook, so its unauthorized-user, admin and database-account checks never ran | Lists are passed when the README reader is confident. An unclear roster is still withheld |
| One program failing its hash check (for example a replaced PAM module) skipped the whole playbook | Only a tampered shell or loader skips it. Other flagged programs are named in a HIGH row, and optional checks that need them are skipped. A few basic tools are still called directly, so that row warns that their output may be false |
| Playbook cut off after 30 minutes | 60 minutes (20 with `-f`) |
| Placeholders instead of the actual line: "(command omitted)", "(entry 1)", "(value omitted)", "(ExecStart omitted)" (17 messages in the live BotForge report) | The line is shown: control characters removed, common password forms masked, length capped |
| Removed checks | Restored: live `ufw status`; pending updates, counted with `apt list --upgradable` against the package lists on disk (writes nothing; if apt fails or runs past 5 minutes, the report says so instead of showing a wrong count); Mint automatic updates (flag file, timer and blacklist); MariaDB/MySQL accounts (root allowed from other hosts, empty passwords, anonymous accounts, database accounts named after unauthorized users); recent SSH logins and Firefox download history. These two are forensics leads printed as info lines, so they appear in the playbook's own report (`sudo sh cp-audit.sh --playbook -n`), not in the merged report |

New checks in the main engine, which also run offline with `--root`:

- Hidden or malformed account names, such as `..`
- Passwordless sudo rules (HIGH for `NOPASSWD: ALL`). Rules shipped by packages, such as Mint's own update tools, are skipped
- SSH listening on ports other than 22
- Unpackaged MOTD scripts that run at login, especially ones that use the network
- Hidden files in cron folders
- `tmpfiles.d` rules that recreate `/tmp` or `/var/tmp` without the sticky bit
- Unpackaged systemd units that run programs from odd places or with IP addresses
- nginx: `server_tokens` not off, and alias path traversal
- Exposed files in the web root: `.env` with credentials, plus `.bak`, `.old`, `.sql` and similar
- Passwords typed on command lines in shell or MySQL history (values hidden)
- Stored registry logins and password files (`.docker/config.json`, `.my.cnf`, `.pgpass`, `.netrc`)
- UFW off at boot or not denying incoming by default, and allow rules limited to one source network. The text says whether that network is local (check the README) or outside (attackers often allow their own)
- `net.ipv4.ip_forward=1` (reported, never changed automatically)

Noise removed: netcat-openbsd (Ubuntu's default `nc`), default file capabilities (ping, mtr-packet), the PHP CLI ini, and MariaDB's own `debian.cnf` maintenance login.

Restoring the playbook's severity made four old false alarms HIGH, so these were fixed too:

- Stock Mint's lightdm line `pam_succeed_if.so user ingroup nopasswdlogin` was flagged. It is now flagged only when that group has members. Any other `sufficient` pam_succeed_if rule in an auth stack (`user =`, `user in`, `user notin`, `user !=`, `uid >= 1000`) is flagged; the old check missed `notin`, `!=` and `uid` rules
- The scoring engine's own sound files (`/opt/aeacus`, `/opt/CyberPatriot*`, `/opt/engine`) were listed as prohibited media
- `.git`, `.github` and `node_modules` folders were called hidden directories
- php-fpm said "remove if README doesn't need it" even when the README's web server needs it to run PHP. It now says to keep it unless the site is static

## What changed on FreeBSD

- `passwd_format` other than sha512 or blf in the default login class (1.2 missed md5)
- No `passwordtime` in the default login class
- `net.inet.ip.forwarding=1` (1.2 missed it; reported, never changed automatically)
- syslogd holding UDP 514. The wording follows the running flags: `-s` already drops remote messages, `-ss` closes the socket
- `kern.securelevel` at -1 or 0
- `pkg audit` results, when pkg and its vulnerability database are present (not tested, see below)

## Test results

All tests used practice material only: the BotForge practice image (Linux Mint 22), the official FreeBSD 14.5 BASIC-CI image with 22 planted problems, six practice READMEs, and an Ubuntu 24.04 container.

| Test | 1.2 | 1.3 |
|---|---|---|
| Ubuntu 24.04, `sudo sh cp-audit.sh --all` | Refused, exit 2 | Exit 0, about 1 minute; read-only (only `/root`'s timestamp changed, from the private temp folder) |
| README reader on 6 practice READMEs | 0 of 6 fully right | Users and admins 6 of 6; services 6 of 6 |
| BotForge offline (`--root`), 55 writeup items | 33 | 50 |
| BotForge live, your exact command | 47 | 54 (the only miss is item 49, see below) |
| BotForge scoring report before and after the audit | 0 of 256, no penalties, both times | 0 of 256, no penalties, both times |
| FreeBSD 14.5, 22 planted problems | 20 (missed md5 and forwarding) | 22; every 1.2 row still present, 6 rows added |
| FreeBSD default run changes nothing | Only `/root`'s timestamp (the test saved its report there) | The same. Two runs also showed FreeBSD's own activity: the entropy saver, and cron mailing the planted job's error |
| FreeBSD `--apply --kernel`, then `--undo` | (tested with `--apply` only: 2 modes, undone) | 2 modes and 3 sysctls changed and verified, forwarding left alone; all 5 undone |
| Repo tests: test_audit.py, test_scenario.sh, test_freebsd.sh | Pass | Pass: 15 and 14 on Linux; 15 and 14 on FreeBSD |
| Speed, back to back in the same boot (BotForge VM, caches dropped before each run) | 28 min 10 s | 26 min 10 s (build before the four false-alarm fixes, which only changed patterns; the final build took 27 min 40 s in its own boot) |
| Speed, back to back on one machine (Linux playbook on the Ubuntu container; FreeBSD in the emulated VM) | Linux 52 to 53 s; FreeBSD 16.4 s | Linux 56 to 59 s; FreeBSD 16.6 to 17.7 s |

About the BotForge scores:
- The grader counts a writeup item when a HIGH, FIX or REVIEW row names it. Five 1.3 rows have new names, so the grader also accepts those names. Each was checked by hand, and the change does not alter the 1.2 scores.
- Item 49 ("srv.log in /tmp") cannot be found on our copy of the disk: the file is not there. So 54 is the most any version could score on this copy.
- Offline mode cannot see the running database or the package state, so items 24 to 26 (MariaDB) and 54 (updates) need a live run.

## Not tested, and known limits

- `pkg audit` on FreeBSD: pkg was not installed in the test VM, and the check needs pkg's vulnerability database (`pkg audit -F` downloads it). The row stays silent when the database is missing.
- 1.3 was not run on a Debian image. Debian uses the same code paths as Ubuntu and Mint, apart from the journal fallback for SSH logins (Debian 12 has no auth.log). That fallback ran without errors on the Ubuntu container, but there were no SSH logins there to list.
- Pending updates are counted from the package lists already on the disk. If those are old, run `sudo apt update` first for a current count.
- The BotForge and FreeBSD VMs ran under emulation (QEMU without hardware acceleration), which is far slower than a normal VM and varies from hour to hour. Times are compared only within the same boot.

## Files

- `cp-audit.sh`, `cp-freebsd.sh`: version 1.3 (hashes in `SHA256SUMS`)
- `v1.2-to-v1.3-cp-audit.diff`, `v1.2-to-v1.3-cp-freebsd.diff`: every change, line by line
- `build/apply_fixes.py`: rebuilds 1.3 from 1.2 plus `../readme-reader-fix.patch`. Each of its 151 edits must match an exact number of times, or the build stops. Checked: a clean rebuild gives byte-identical files.
