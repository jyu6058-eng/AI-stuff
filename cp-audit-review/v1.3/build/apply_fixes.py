"""Build CP Audit 1.3 from 1.2 (+ the tested README-reader patch).
usage: python3 -I apply_fixes.py SRC_DIR OUT_DIR
Every edit must match exactly the expected number of times, or the build stops."""
import sys
from pathlib import Path

SRC, OUT = Path(sys.argv[1]), Path(sys.argv[2])
files = {name: (SRC / name).read_text(encoding="utf-8") for name in ("cp-audit.sh", "cp-freebsd.sh")}
AUDIT, BSD, BOTH = ("cp-audit.sh",), ("cp-freebsd.sh",), ("cp-audit.sh", "cp-freebsd.sh")
log = []


def edit(targets, old, new, count=1, label=""):
    for t in targets:
        n = files[t].count(old)
        if n != count:
            raise SystemExit(f"EDIT FAILED [{label}] in {t}: expected {count}, found {n}\n--- old ---\n{old}")
        files[t] = files[t].replace(old, new)
    log.append(label)


# --------------------------------------------------------------------------- version
edit(AUDIT, "# CP Audit 1.2.", "# CP Audit 1.3.", count=2, label="version header (launcher + bsd)")
edit(BSD, "# CP Audit 1.2.", "# CP Audit 1.3.", label="version header (standalone)")
edit(AUDIT, 'VERSION = "1.2"', 'VERSION = "1.3"', label="python version")
for old, new in [
    ("CP Audit 1.2   |   native FreeBSD", "CP Audit 1.3   |   native FreeBSD"),
    ("echo '1.2 (native FreeBSD)'", "echo '1.3 (native FreeBSD)'"),
    ("printf '1.2 %s %s %s %s %s\\n'", "printf '1.3 %s %s %s %s %s\\n'"),
    ('print "\\"version\\":\\"1.2\\","', 'print "\\"version\\":\\"1.3\\","'),
    ('/^"version":"1.2",$/', '/^"version":"1.3",$/'),
    ("printf 'CP AUDIT  1.2   |", "printf 'CP AUDIT  1.3   |"),
]:
    edit(BOTH, old, new, label="bsd version " + old[:20])

# --------------------------------------------------------------------------- A. Python engine core
edit(AUDIT,
'''        if self.os not in ("debian", "linuxmint", "freebsd"):
            raise ValueError("Expected Linux Mint, Debian or FreeBSD. Check the image root.")''',
'''        if self.os not in ("debian", "ubuntu", "linuxmint", "freebsd"):
            like = self.release.get("ID_LIKE", "").lower().split()
            if "ubuntu" in like:
                self.os = "ubuntu"
            elif "debian" in like:
                self.os = "debian"
            else:
                raise ValueError("Expected Linux Mint, Ubuntu, Debian or FreeBSD. Check the image root.")''',
label="A1 accept Ubuntu")

edit(AUDIT,
'''    if audit.bad_programs or not os.access("/bin/bash",os.X_OK) or not os.path.isdir("/dev/fd"):
        audit.note("SKIP", "PLAYBOOK", "Linux", "Bash or /dev/fd unavailable, or an integrity check failed")
        return''',
'''    # Only a tampered shell or loader blocks the whole pass. Other flagged programs are simply not run.
    core = sorted(b for b in audit.bad_programs if b in ("bash", "sh", "dash") or b.startswith(("ld-linux", "libc.so")))
    if core or not os.access("/bin/bash",os.X_OK) or not os.path.isdir("/dev/fd"):
        audit.note("SKIP", "PLAYBOOK", "Linux", "Bash or /dev/fd unavailable, or the shell or loader failed its integrity check")
        return''',
label="A2 tamper handling")

edit(AUDIT,
'''            print("Running the expanded Linux playbook. Use --core-only for the main audit alone.",file=sys.stderr,flush=True)
            bounded_child(command,tmp,600 if audit.a.fast else 1800,extra={"CP_MERGED":"1"})''',
'''            # Give the playbook the same account lists, so its README, admin and database-account checks run too.
            if audit.a.admins is not None:
                admins = Path(tmp, "admins.txt")
                admins.write_text("".join(n + "\\n" for n in sorted(audit.a.admins)), encoding="utf-8")
                if audit.a.users is not None:
                    users = Path(tmp, "users.txt")
                    users.write_text("".join(n + "\\n" for n in sorted(audit.a.users | audit.a.admins)), encoding="utf-8")
                    command.extend(["-u", str(users)])
                command.extend(["-a", str(admins)])
            print("Running the expanded Linux playbook. Use --core-only for the main audit alone.",file=sys.stderr,flush=True)
            bounded_child(command,tmp,1200 if audit.a.fast else 3600,
                          extra={"CP_MERGED":"1","CP_UNTRUSTED":" ".join(sorted(audit.bad_programs))})''',
label="A3 pass lists, raise cap")

edit(AUDIT, '''            sections, found = 0, 0''', '''            sections, found, likely = 0, 0, 0''', label="A4a")
edit(AUDIT,
'''                elif line.startswith(("[!!] ", "[??] ")):
                    # Preserve review prompts, never import suggested commands as fixes.
                    audit.note("REVIEW", "PLAYBOOK", section, line[5:])
                    found+=1''',
'''                elif line.startswith(("[!!] ", "[??] ")):
                    # Keep the playbook's own severity. Suggested commands are never imported as fixes.
                    bad = line.startswith("[!!]")
                    audit.note("HIGH" if bad else "REVIEW", "PLAYBOOK", section, line[5:])
                    found+=1
                    likely+=bad''',
label="A4b keep severity")
edit(AUDIT,
'''            complete = False
            for line in report.read_text(encoding="utf-8",errors="replace").splitlines():
                if line.startswith("=== ") and line.endswith(" ==="):''',
'''            complete = False
            pending = None
            for line in report.read_text(encoding="utf-8",errors="replace").splitlines():
                # Indented lines under a finding are its list (files, accounts): keep the first few with it.
                if line.startswith("       ") and pending is not None:
                    if line.strip():
                        pending[3].append(line.strip())
                    continue
                if pending is not None:
                    level, sec, text, extra = pending
                    if extra:
                        text += " " + "; ".join(extra[:6]) + ("; +%d more" % (len(extra) - 6) if len(extra) > 6 else "")
                    audit.note(level, "PLAYBOOK", sec, text)
                    pending = None
                if line.startswith("=== ") and line.endswith(" ==="):''',
label="A4d keep finding lists")
edit(AUDIT,
'''                    bad = line.startswith("[!!]")
                    audit.note("HIGH" if bad else "REVIEW", "PLAYBOOK", section, line[5:])
                    found+=1''',
'''                    bad = line.startswith("[!!]")
                    pending = ["HIGH" if bad else "REVIEW", section, line[5:], []]
                    found+=1''',
label="A4e pending finding")
edit(AUDIT,
'''"%d sections, %d review prompts. Use --all to see all findings" % (sections,found)''',
'''"%d sections, %d findings (%d likely problems). Use --all to see all findings" % (sections,found,likely)''',
label="A4c summary")

edit(AUDIT,
'''    "net.ipv4.tcp_syncookies": "1",''',
'''    "net.ipv4.tcp_syncookies": "1",
    "net.ipv4.ip_forward": "0",''',
label="A5 ip_forward")
edit(AUDIT,
'''    "net.inet.ip.redirect": "0",''',
'''    "net.inet.ip.redirect": "0",
    "net.inet.ip.forwarding": "0",''',
label="A6 bsd forwarding (python)")

# --------------------------------------------------------------------------- B. Linux playbook (embedded Bash)
def pb(old, new, label, count=1):
    edit(AUDIT, old, new, count=count, label="B " + label)


pb('''have() { command -v "$1" >/dev/null 2>&1; }''',
'''have() { case " ${CP_UNTRUSTED:-} " in *" ${1##*/} "*) return 1 ;; esac; command -v "$1" >/dev/null 2>&1; }
# One line of untrusted text for the report: control characters removed, common password forms masked, length capped.
clip() { local s="${1//[[:cntrl:]]/ }"
  s=$(sed -E "s/( -p)[^[:space:]]+/\\1*****/g; s/(--password[= ])[^[:space:]]+/\\1*****/g; s/(-u [^:[:space:]]+:)[^[:space:]]+/\\1*****/g; s/(IDENTIFIED BY ')[^']+/\\1*****/g; s/(PASSWORD[[:space:]]*=[[:space:]]*)[^[:space:]]+/\\1*****/g; s/(sshpass -p[[:space:]]*)[^[:space:]]+/\\1*****/g" <<<"$s")
  printf '%s' "${s:0:${2:-140}}"; }''', "have/clip")
pb('''info "OS: $OSNAME   mode: live Linux practice playbook"''',
'''info "OS: $OSNAME   mode: live Linux practice playbook"
[[ -n ${CP_UNTRUSTED:-} ]] && bad "Not running these programs because they differ from their package (trojaned?): $CP_UNTRUSTED - reinstall each one (dpkg -S /path/to/program shows the package)"''', "untrusted note")

# accounts: restore the likely-problem severity for README mismatches
pb('''[[ -n ${x// } ]] && { rev "Review accounts missing from the authorized list: $x"; } || ok "Every human account is in the README"''',
   '''[[ -n ${x// } ]] && { bad "NOT in README (unauthorized?): $(clip "$x" 300)"; fix "deluser NAME   (check forensics first; don't delete a user that is just misnamed)"; } || ok "Every human account is in the README"''', "unauthorized users")
pb('''[[ -n ${x// } ]] && { rev "Review additional administrators against the README: $x"; } || ok "Admin group membership matches README"''',
   '''[[ -n ${x// } ]] && { bad "Administrators NOT allowed by README: $(clip "$x" 300)"; fix "gpasswd -d NAME sudo   (also check admin/wheel and sudoers files)"; } || ok "Admin group membership matches README"''', "extra admins")
pb('''      else rev "Server '$p' installed. Verify its role and dependencies in the README"; fi
    else rev "Server software installed: $p. Verify the required role"; fi''',
   '''      elif [[ $p == cups || $p == avahi-daemon ]]; then rev "Desktop default '$p' installed, not critical - disable/remove if the README allows"
      else bad "Server '$p' installed but not listed as critical - remove if README doesn't need it"; fi
    else rev "Server software installed: $p  (required by README? if not: purge it)"; fi''', "servers severity")
# sudoers: show the rule
pb('''    bad "$r: no password needed (entry ${l%%:*})"; done''', '''    bad "$r: no password needed -> $(clip "$l")"; done''', "sudo nopasswd")
pb('''while read -r l; do bad "$r: weakening Defaults (entry ${l%%:*})"; done''', '''while read -r l; do bad "$r: weakening Defaults -> $(clip "$l")"; done''', "sudo defaults")
pb('''while read -r l; do rev "$r: rule for an individual user (entry ${l%%:*})"; done''', '''while read -r l; do rev "$r: rule for an individual user -> $(clip "$l")"; done''', "sudo user rule")
pb('''while read -r l; do rev "$r: rule for a non-admin group (entry ${l%%:*})"; done''', '''while read -r l; do rev "$r: rule for a non-admin group -> $(clip "$l")"; done''', "sudo group rule")
# login screens
pb('''while read -r l; do ldm "Automatic login: $r"; done''', '''while read -r l; do ldm "Automatic login: $r -> $(clip "$l")"; done''', "lightdm autologin")
pb('''while read -r l; do rev "Autologin happens instantly: $r"; done''', '''while read -r l; do rev "Autologin happens instantly: $r -> $(clip "$l")"; done''', "lightdm timeout")
pb('''while read -r l; do bad "GDM automatic login: ${f#"$R"}"; done''', '''while read -r l; do bad "GDM automatic login: ${f#"$R"} -> $(clip "$l")"; done''', "gdm autologin")
# PAM: show the line
for msg in ["common-auth: pam_permit BEFORE pam_unix (anyone gets in)", "common-auth: suspicious 'sufficient' module",
            "common-auth: pam_unix failure is ignored/skipped", "common-auth: pam_exec runs a program at login",
            "$r: 'sufficient pam_permit' = no password needed", "$r: pam_rootok (unexpected here)", "$r: lets a specific user skip auth"]:
    pb('while read -r l; do bad "%s"; done' % msg, 'while read -r l; do bad "%s -> $(clip "$l")"; done' % msg, "pam " + msg[:24])
pb('''while read -r l; do rev "$r: pam_exec"; done''', '''while read -r l; do rev "$r: pam_exec -> $(clip "$l")"; done''', "pam_exec any file")
# APT
pb('''bad "APT source from a hacking distro (Kali/Parrot) - violates 'official packages only' (entry omitted)"''',
   '''bad "APT source from a hacking distro (Kali/Parrot) - violates 'official packages only': $(clip "$l")"''', "apt kali")
pb('''grep -qiE 'trusted=yes' <<<"$srcs" && bad "APT source with [trusted=yes] (no signature check)"''',
   '''grep -qiE 'trusted=yes' <<<"$srcs" && bad "APT source with [trusted=yes] (no signature check): $(clip "$(grep -iE 'trusted=yes' <<<"$srcs" | head -3 | tr '\\n' ' ')" 220)"''', "apt trusted")
pb('''rev "APT stanza switched off with 'Enabled: no' (entry omitted) (if it is the security or main repo, delete that line)"''',
   '''rev "APT stanza switched off with 'Enabled: no': $(clip "$l") (if it is the security or main repo, delete that line)"''', "apt enabled-no")
pb('''  if grep -qi '^ID=linuxmint' "$(P /etc/os-release)" 2>/dev/null; then [[ -e $(P /var/lib/linuxmint/mintupdate-automatic-upgrades-enabled) ]] && ok "Mint Update Manager: automatic upgrades on" || bad "Mint Update Manager automatic upgrades are off (Update Manager > Edit > Preferences > Automation, or the flag file /var/lib/linuxmint/mintupdate-automatic-upgrades-enabled)"; fi''',
'''  if grep -qi '^ID=linuxmint' "$(P /etc/os-release)" 2>/dev/null; then
    # The Update Manager switch sets a flag file AND enables a daily timer; the flag alone runs nothing (mintupdate 5.8.8.1, Mint 21 and 22).
    if [[ ! -e $(P /var/lib/linuxmint/mintupdate-automatic-upgrades-enabled) ]]; then bad "Mint Update Manager automatic upgrades are off (Update Manager > Edit > Preferences > Automation, or: sudo mintupdate-automation upgrade enable)"
    elif have systemctl && [[ $(systemctl is-enabled mintupdate-automation-upgrade.timer 2>/dev/null) != enabled ]]; then bad "Mint automatic-upgrade flag is set but its daily timer is not enabled, so nothing runs (sudo mintupdate-automation upgrade enable)"
    else ok "Mint Update Manager: automatic upgrades on"; fi
    [[ -s $(P /etc/mintupdate.blacklist) ]] && rev "Mint automatic upgrades skip the packages listed in /etc/mintupdate.blacklist: $(clip "$(tr '\\n' ' ' < "$(P /etc/mintupdate.blacklist)")")"
  fi''', "mint updates timer")
pb('''  # Do not run APT. Inspect local metadata only.
  la=$(find /var/lib/apt/lists -maxdepth 1 -name '*Release' -printf '%TY-%Tm-%Td\\n' 2>/dev/null | sort | tail -1)
  info "Newest local APT release metadata: ${la:-unknown}. Review pending updates manually."''',
'''  la=$(find /var/lib/apt/lists -maxdepth 1 -name '*Release' -printf '%TY-%Tm-%Td\\n' 2>/dev/null | sort | tail -1)
  # Read-only: simulate an upgrade against the package lists already on disk (no download, no lock, no cache files written).
  if have apt-get && have timeout; then
    nup=$(timeout 120 apt-get -s -o Debug::NoLocking=1 -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= dist-upgrade 2>/dev/null | grep -c '^Inst ')
    if [[ $nup =~ ^[0-9]+$ && $nup -gt 0 ]]; then rev "$nup package update(s) waiting according to the package lists from ${la:-an unknown date} (sudo apt update && sudo apt full-upgrade; start it early, it is slow)"
    else info "No updates waiting according to the package lists from ${la:-an unknown date} (sudo apt update refreshes them)"; fi
  else info "Newest local APT release metadata: ${la:-unknown}. Review pending updates manually."; fi''', "apt pending updates")
pb('''while read -r l; do bad "APT allows unsigned packages (entry omitted)"; done''', '''while read -r l; do bad "APT allows unsigned packages: $(clip "$l")"; done''', "apt unsigned")
pb('''bad "APT hook (runs as root on every apt run) in non-package file $r (entry ${l%%:*})"; else rev "APT hook in non-package file $r (entry ${l%%:*})"; fi''',
   '''bad "APT hook (runs as root on every apt run) in non-package file $r -> $(clip "$l")"; else rev "APT hook in non-package file $r -> $(clip "$l")"; fi''', "apt hooks")
# processes and services
pb('''ps -eo pid,uid,args 2>/dev/null | grep -E "$SUSP" | grep -v grep | awk '$1 ~ /^[0-9]+$/ && $2 ~ /^[0-9]+$/ {print "PID " $1 ", UID " $2}' | lim 10 | while read -r l; do bad "Suspicious process: $l"; done''',
   '''ps -eo pid,user,args 2>/dev/null | grep -E "$SUSP" | grep -v grep | lim 10 | while read -r l; do bad "Suspicious process: $(clip "$l" 160)"; done''', "processes")
pb('''then bad "Service runs a backdoor/listener: $u (ExecStart omitted)"; continue; fi''', '''then bad "Service runs a backdoor/listener: $u -> ExecStart=$(clip "$ex")"; continue; fi''', "unit backdoor")
pb('''(C2 agent?): $u (ExecStart omitted)"; continue; fi; fi''', '''(C2 agent?): $u -> ExecStart=$(clip "$ex")"; continue; fi; fi''', "unit c2")
pb('''  if grep -qE "$SUSP" "$R$u" 2>/dev/null; then bad "Unit file not from any package, suspicious: $u"
  else rev "Unit file not from any package: $u"; fi''',
'''  ex=$(grep -hE '^[[:space:]]*Exec(Start|StartPre|StartPost|Stop)=' "$R$u" 2>/dev/null | head -2 | tr '\\n' ' ')
  if grep -qE "$SUSP" "$R$u" 2>/dev/null; then bad "Unit file not from any package, suspicious: $u  $(clip "$ex")"
  else rev "Unit file not from any package: $u  $(clip "$ex")"; fi''', "unpackaged unit")
pb('''do rev "Per-user systemd unit: ${f#"$R"}"; done; done''', '''do rev "Per-user systemd unit: ${f#"$R"}  $(clip "$(grep -hE '^[[:space:]]*ExecStart=' "$f" | head -1)")"; done; done''', "user units")
# firewall: read the live status again (ufw is skipped automatically if it failed its hash check)
pb('''  grep -qiE '^ENABLED=yes' /etc/ufw/ufw.conf && info "UFW configured on. Verify live status separately." || rev "UFW disabled or unspecified in ufw.conf"''',
'''  if have ufw && have timeout; then st=$(timeout 20 ufw status verbose 2>/dev/null | head -1)
    if [[ $st == *inactive* ]]; then bad "UFW firewall is INACTIVE"; fix "ufw enable  (first: ufw allow each critical service port, e.g. ufw allow OpenSSH)"
    elif [[ $st == *active* ]]; then ok "UFW: $(clip "$st")"
    else bad "'ufw status' gave no usable answer - the ufw program may be tampered (dpkg -V ufw); ufw.conf says $(clip "$(grep -i '^ENABLED' /etc/ufw/ufw.conf 2>/dev/null)")"; fi
  else grep -qiE '^ENABLED=yes' /etc/ufw/ufw.conf && info "UFW enabled in ufw.conf (live status not read)" || bad "UFW firewall not enabled (ufw.conf ENABLED=no)"; fi''', "ufw live status")
# SSH
pb('''      else rev "sshd -t failed. Inspect SSH configuration syntax locally before restarting."; fi''',
   '''      else bad "sshd config has ERRORS (service will not restart!): $(clip "$(grep -vE '^@+$|^@ |UNPROTECTED|are too open|NOT accessible by others|will be ignored|Unable to load host key|bad permissions' "$TMP/sshdt" | head -2 | tr '\\n' ' ')" 220)"; fi''', "sshd -t text")
pb('''while read -r l; do bad "SSH config includes obsolete Protocol 1 (obsolete; scoring engines look for it)"; done''',
   '''while read -r l; do bad "SSH config still says '$(clip "$l")' (obsolete; scoring engines look for it)"; done''', "ssh protocol")
pb('''[[ -n $v && $v != none ]] && rev "SSH $k is set (command omitted)"; done''', '''[[ -n $v && $v != none ]] && rev "SSH $k $(clip "$v")"; done''', "ssh forcecommand")
pb('''while read -r l; do rev "Commented-out ForceCommand in sshd config - if the README says SFTP only, it should be active"; done''',
   '''while read -r l; do rev "Commented-out ForceCommand in sshd config ($(clip "$l")) - if the README says SFTP only, it should be active"; done''', "ssh commented forcecommand")
pb('''&& rev "SSH AuthorizedKeysFile is non-default"''', '''&& rev "SSH AuthorizedKeysFile is non-default: $(clip "$v")"''', "ssh akf")
pb('''while read -r l; do bad "SSH access list uses commas: names must be SPACE-separated (comma list matches nobody)"; done''',
   '''while read -r l; do bad "SSH '$(clip "$l")' uses commas: names must be SPACE-separated (comma list matches nobody)"; done''', "ssh commas")
pb('''while read -r k vals; do bad "SSH setting '$k' appears more than once - sshd uses the FIRST, some checks inspect every line. Confirm effective settings"; done''',
   '''while read -r k vals; do bad "SSH setting '$k' appears more than once ($(clip "${vals//|/ ; }")) - sshd uses the FIRST, scoring engines read every line: keep exactly one, the secure value"; done''', "ssh duplicates")
pb('''grep -q '__MATCH__' "$TMP/sshF" && rev "sshd_config contains Match blocks. Review conditional access rules."''',
   '''grep -q '__MATCH__' "$TMP/sshF" && rev "sshd_config contains Match blocks - read them: $(clip "$(grep -hn '^[[:space:]]*Match' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null | tr '\\n' ' ')" 200)"''', "ssh match")
pb('''for f in /etc/ssh/sshd_config.d/*.conf; do info "SSH drop-in: $f"; done''',
   '''for f in /etc/ssh/sshd_config.d/*.conf; do [[ -f $f ]] && info "sshd drop-in (read BEFORE sshd_config, first value wins): $f: $(clip "$(nocomment "$f" | tr '\\n' ';')" 120)"; done''', "ssh dropins")
pb('''[[ -n $v ]] && bad "/etc/default/ssh has SSHD_OPTS (command-line options override sshd_config)"''', '''[[ -n $v ]] && bad "/etc/default/ssh SSHD_OPTS=$(clip "$v") (command-line options override sshd_config)"''', "sshd_opts")
pb('''|| rev "${f#"$R"}: $n key(s)"''', '''|| rev "${f#"$R"}: $n key(s) - $(clip "$(awk '{print $NF}' "$f" | tr '\\n' ' ')" 80)"''', "authorized_keys comments")
# hosts / inetd / exports
pb('''while read -r l; do bad "inetd service enabled (entry omitted)"; done''', '''while read -r l; do bad "inetd service enabled: $(clip "$l")"; done''', "inetd")
pb('''&& bad "NFS export with no_root_squash (entry omitted)" || rev "NFS export (entry omitted)"; done''', '''&& bad "NFS export with no_root_squash: $(clip "$l")" || rev "NFS export: $(clip "$l")"; done''', "nfs")
pb('''while read -r l; do bad "/etc/hosts.equiv trusts (entry omitted)"; done''', '''while read -r l; do bad "/etc/hosts.equiv trusts: $(clip "$l")"; done''', "hosts.equiv")
# persistence
pb('''grep -qE "$SUSP" <<<"$l" && bad "/etc/crontab: suspicious job (command omitted)" || rev "/etc/crontab extra job (command omitted)"; done''',
   '''grep -qE "$SUSP" <<<"$l" && bad "/etc/crontab: $(clip "$l")" || rev "/etc/crontab extra job: $(clip "$l")"; done''', "crontab")
pb('''grep -qE "$SUSP" "$R$f" && bad "Cron file not from any package, suspicious: $f" || rev "Cron file not from any package: $f"; done''',
   '''grep -qE "$SUSP" "$R$f" && bad "Cron file not from any package, SUSPICIOUS: $f -> $(clip "$(nocomment "$R$f" | grep -E "$SUSP" | head -1)" 120)" || rev "Cron file not from any package: $f -> $(clip "$(nocomment "$R$f" | head -2 | tr '\\n' ' ')" 120)"; done''', "cron files")
pb('''bad "User crontab $(basename "$f"): suspicious job (command omitted)" || rev "User crontab $(basename "$f"): scheduled job (command omitted)"; done; done''',
   '''bad "User crontab $(basename "$f"): $(clip "$l")" || rev "User crontab $(basename "$f"): $(clip "$l")"; done; done''', "user crontabs")
pb('''then bad "Cron runs a backdoor/sabotage program $t"''', '''then bad "Cron runs a backdoor/sabotage program $t -> $(clip "$(grep -aoE "$SUSP|$BD" "$R$t" | sort -u | head -4 | tr '\\n' ';')")"''', "cron program")
pb('''|| rev "Pending 'at' job: ${f#"$R"}"; done''', '''|| rev "Pending 'at' job: ${f#"$R"} -> $(clip "$(tail -3 "$f" | tr '\\n' ' ')" 100)"; done''', "at jobs")
pb('''while read -r l; do rev "/etc/anacrontab extra (entry omitted)"; done''', '''while read -r l; do rev "/etc/anacrontab extra: $(clip "$l")"; done''', "anacron")
pb('''while read -r l; do bad "/etc/rc.local runs at boot (entry omitted)"; done''', '''while read -r l; do bad "/etc/rc.local runs at boot: $(clip "$l")"; done''', "rc.local")
pb('''while read -r f; do rev "MOTD script not from any package (runs as ROOT at every SSH login): $f"; done''',
   '''while read -r f; do rev "MOTD script not from any package (runs as ROOT at every SSH login): $f -> $(clip "$(nocomment "$R$f" | head -3 | tr '\\n' ' ')" 120)"; done''', "motd")
pb('''[[ -s $f ]] && bad "/etc/ld.so.preload is not empty (loads a library into EVERY program)"''', '''[[ -s $f ]] && bad "/etc/ld.so.preload is not empty (loads a library into EVERY program): $(clip "$(tr '\\n' ' ' < "$f")")"''', "preload")
pb('''while read -r f; do rev "ld.so.conf.d file not from any package: $f"; done''', '''while read -r f; do rev "ld.so.conf.d file not from any package: $f -> $(clip "$(tr '\\n' ' ' < "$R$f")")"; done''', "ld.so.conf.d")
pb('''while read -r l; do bad "/etc/environment (entry omitted)"; done''', '''while read -r l; do bad "/etc/environment: $(clip "$l")"; done''', "environment")
pb('''while read -r l; do bad "Suspicious line in system shell startup file: ${l%%:*}"; done''', '''while read -r l; do bad "Suspicious line in system shell startup file: $(clip "$l")"; done''', "shell startup")
pb('''while read -r l; do bad "$h/$rc: ${l%%:*}"; done''', '''while read -r l; do bad "$h/$rc: $(clip "$l")"; done''', "home rc")
pb('''while read -r l; do bad "$h/$rc: alias runs extra commands (entry ${l%%:*})"; done''', '''while read -r l; do bad "$h/$rc: alias runs extra commands -> $(clip "$l")"; done''', "alias")
pb('''while read -r l; do rev "$h/$rc differs from /etc/skel (entry omitted)"; done''', '''while read -r l; do rev "$h/$rc differs from /etc/skel: $(clip "$l")"; done''', "skel diff")
pb('''for f in "$(P "$h")"/.config/autostart/*.desktop; do rev "Autostart entry: ${f#"$R"}"; done''', '''for f in "$(P "$h")"/.config/autostart/*.desktop; do rev "Autostart entry: ${f#"$R"} -> $(clip "$(grep -m1 '^Exec=' "$f")")"; done''', "autostart")
pb('''while read -r f; do rev "System autostart entry not from any package: $f"; done''', '''while read -r f; do rev "System autostart entry not from any package: $f -> $(clip "$(grep -m1 '^Exec=' "$R$f")")"; done''', "xdg autostart")
pb('''while read -r l; do rev "udev rule runs a program: ${f#"$R"}: ${l%%:*}"; done; done''', '''while read -r l; do rev "udev rule runs a program: ${f#"$R"}: $(clip "$l")"; done; done''', "udev")
pb('''then bad "Network hook script runs a backdoor (fires when an interface comes up): $f"''', '''then bad "Network hook script runs a backdoor (fires when an interface comes up): $f -> $(clip "$(grep -m1 -E "$SUSP" "$R$f")" 100)"''', "net hook")
pb('''while read -r l; do info "Kernel module loaded at boot: ${l%%[[:space:]]*}"; done''', '''while read -r l; do info "Kernel module loaded at boot: $(clip "$l")"; done''', "modules")
pb('''while read -r l; do rev "modprobe 'install' runs a command ($f) (entry omitted)"; done; done''', '''while read -r l; do rev "modprobe 'install' runs a command ($f): $(clip "$l")"; done; done''', "modprobe")
# forensics leads
pb('''                    if a.startswith("user."):
                        print(p, "(user attribute)")
''',
'''                    if a.startswith("user."):
                        v = os.getxattr(p, a, follow_symlinks=False)[:100].decode("utf-8", "replace")
                        print(p, a, "=", v.replace(chr(10), " "))
''', "xattr values")
pb('''while read -r l; do rev "Hidden extended attribute: $l"; done''', '''while read -r l; do rev "Hidden extended attribute: $(clip "$l" 200)"; done''', "xattr clip")
pb('''    cut -d: -f1 | while read -r l; do [[ $l =~ ^[0-9]+$ ]] && bad "Potential command-line password saved in $h/$hf at line $l (value omitted)"; done''',
   '''    while IFS= read -r l; do bad "Password typed on a command line, saved in $h/$hf -> $(clip "$l" 160)"; done''', "history passwords")
pb('''recent=$(zcat -f /var/log/auth.log* 2>/dev/null | grep -ac 'sshd.*Accepted ')
info "Accepted SSH logins in available /var/log/auth.log* files: $recent"''',
'''zcat -f /var/log/auth.log* 2>/dev/null | grep -a 'sshd.*Accepted ' | tail -n 8 | while read -r l; do info "SSH login (auth.log): $(clip "$l" 150)"; done
# Debian 12 has no rsyslog by default, so no auth.log: read the journal instead
if [[ ! -e /var/log/auth.log ]] && have journalctl && have timeout; then
  timeout 30 journalctl -q --no-pager _COMM=sshd 2>/dev/null | grep -a 'Accepted ' | tail -n 8 | while read -r l; do info "SSH login (journal): $(clip "$l" 150)"; done
fi''', "ssh logins")
pb('''# Count download records without collecting URLs, credentials or filenames.
if have python3 && have timeout; then
  while IFS= read -r -d '' db; do
    count=$(timeout 8 python3 -ISB -c 'import sqlite3,sys,pathlib
u=pathlib.Path(sys.argv[1]).as_uri()
c=sqlite3.connect(u+"?mode=ro&immutable=1", uri=True)
c.execute("pragma trusted_schema=off")
print(c.execute("select count(*) from moz_annos where content like \\"file://%\\"").fetchone()[0])' "$db" 2>/dev/null)
    [[ $count =~ ^[1-9][0-9]*$ ]] && info "Firefox profile has $count local download records. Review $db locally."
  done < <(find /home /root -xdev -type f -name places.sqlite -print0 2>/dev/null)
fi''',
'''# Firefox downloads (where did a file come from?), read-only from the profile database
if have python3 && have timeout; then
  while IFS= read -r -d '' db; do
    timeout 8 python3 -ISB -c 'import sqlite3,sys,pathlib
u=pathlib.Path(sys.argv[1]).as_uri()
c=sqlite3.connect(u+"?mode=ro&immutable=1", uri=True)
c.execute("pragma trusted_schema=off")
for url,dst in c.execute("select p.url,a.content from moz_annos a join moz_places p on p.id=a.place_id where a.content like \\"file://%\\" limit 15"):
    print(url[:110], " -> ", dst[7:][:90])' "$db" 2>/dev/null | while read -r l; do info "Firefox download: $(clip "$l" 220)"; done
  done < <(find /home /root -xdev -type f -name places.sqlite -print0 2>/dev/null)
fi''', "firefox downloads")
# files and services configuration
pb('''while read -r l; do bad "tmpfiles.d recreates a temp dir without the sticky bit at every boot (use 1777)"; done''', '''while read -r l; do bad "tmpfiles.d recreates a temp dir without the sticky bit at every boot: $(clip "$l") (use 1777)"; done''', "tmpfiles")
pb('''while read -r l; do rev "iptables rule outside UFW (can block critical services)"; done''', '''while read -r l; do rev "iptables rule outside UFW: $(clip "$l") (can block critical services)"; done''', "iptables")
pb('''while read -r l; do rev "Apache directory listing enabled"; done''', '''while read -r l; do rev "Apache directory listing enabled: $(clip "$l")"; done''', "apache indexes")
pb('''while read -r l; do bad "nginx: alias path traversal (location has no trailing slash, alias has one)"; done''', '''while read -r l; do bad "nginx: alias path traversal (location has no trailing slash, alias has one): $(clip "$l")"; done''', "nginx alias")
pb('''&& bad "Docker trusts insecure (unverified) registries in /etc/docker/daemon.json"''', '''&& bad "Docker trusts insecure (unverified) registries: $(clip "$(tr -d '\\n ' < "$dj" | grep -oE '"insecure-registries":\\[[^]]*\\]')")"''', "docker insecure")
for msg in ["Container runs privileged (full host access)", "Docker socket mounted into a container (= root on the host)",
            "Dangerous capability added to a container", "Container shares a host namespace", "Host root filesystem mounted into a container"]:
    pb('bad "%s: $r:${l%%%%:*}"; done' % msg, 'bad "%s: $r:$(clip "$l")"; done' % msg, "compose " + msg[:20])
pb('''while read -r i; do rev "Container image from an unusual registry: review $r"; done''', '''while read -r i; do rev "Container image from an unusual registry: $(clip "$i") ($r)"; done''', "compose registry")
pb('''&& rev "MySQL: bind-address absent or wildcard (127.0.0.1 unless remote access is required)"''', '''&& rev "MySQL: bind-address $(clip "${b:-unset}") (127.0.0.1 unless remote access is required)"''', "mysql bind")
pb('''  info "MySQL: review accounts locally for anonymous access, empty authentication or remote root. No database connection attempted."
''',
'''  # Read-only: one SELECT over the local root socket. Never prompts for a password, never changes data.
  dbu=""; if have mysql && have timeout; then
    dbu=$(timeout 15 mysql --protocol=socket -N -B -e "SELECT user,host,plugin,IF(authentication_string='' AND plugin IN ('','mysql_native_password'),'EMPTY','-') FROM mysql.user" </dev/null 2>/dev/null); fi
  if [[ -n $dbu ]]; then
    info "MySQL accounts: $(clip "$(awk -F'\\t' '{printf "%s@%s ", $1, $2}' <<<"$dbu")" 300)"
    awk -F'\\t' '$1=="root" && $2!="localhost" && $2!="127.0.0.1" && $2!="::1" {print $2}' <<<"$dbu" | while read -r h; do bad "MySQL/MariaDB: root can log in from host '$(clip "$h")' (remote root: DROP USER 'root'@'$(clip "$h")')"; done
    awk -F'\\t' '$4=="EMPTY" && $1!="mariadb.sys" {print $1"@"$2}' <<<"$dbu" | while read -r u; do bad "MySQL/MariaDB account with NO password: $(clip "$u")"; done   # mariadb.sys is a locked system account
    awk -F'\\t' '$1=="" {print "(anonymous)@"$2}' <<<"$dbu" | while read -r u; do bad "MySQL/MariaDB anonymous account: $(clip "$u") (DROP USER)"; done
    for u in ${UNAUTH:-}; do awk -F'\\t' -v u="$u" '$1==u {print $1"@"$2}' <<<"$dbu" | while read -r a; do bad "MySQL/MariaDB account for an unauthorized user: $(clip "$a") (REVOKE ALL / DROP USER)"; done; done
  else info "MySQL: accounts not read (no local socket access). Check: sudo mysql -e \\"SELECT user,host,plugin FROM mysql.user;\\" (no anonymous '' users, no root@'%')"; fi
''', "mysql accounts")
pb('''while read -r l; do bad "PostgreSQL trust (no password) in ${f#"$R"} (entry omitted)"; done; done''', '''while read -r l; do bad "PostgreSQL trust (no password) in ${f#"$R"}: $(clip "$l")"; done; done''', "pg trust")
pb('''&& rev "vsftpd: users EXEMPT from chroot in /etc/vsftpd.chroot_list (review the list)"''', '''&& rev "vsftpd: users EXEMPT from chroot in /etc/vsftpd.chroot_list: $(clip "$(tr '\\n' ' ' < "$(P /etc/vsftpd.chroot_list)")")"''', "vsftpd chroot list")
pb('''&& rev "vsftpd: passive port range is wide, invalid or absent (e.g. 50000-50100)"''', '''&& rev "vsftpd: passive port range $(clip "${mn:-unset}-${mx:-unset}") is wide, invalid or absent (e.g. 50000-50100)"''', "vsftpd pasv")
pb('''&& rev "Roundcube: imap_host is not encrypted (use ssl://localhost:993 or tls://localhost:143)"''', '''&& rev "Roundcube: imap_host '$(clip "$h")' is not encrypted (use ssl://localhost:993 or tls://localhost:143)"''', "roundcube imap")

# --------------------------------------------------------------------------- R. README reader (shared by both files)
edit(BOTH,
'''        if(v~/^(the )?following services (are|are considered) (critical|required)$/)return "services"''',
'''        if(v~/^(the )?following services (are|are considered) (critical|required)$/)return "services"
        if(v~/^(the )?following (critical |required )?services (must|should|need to) (remain|stay|be|keep)( running| functional| available| operational| up| on| enabled)?$/)return "services"''',
label="R1 'following services must remain' lead-in")
edit(BOTH, '''        if(t~/^(note[s]?|important|warning|scenario|''', '''        if(t~/^(note[s]?|points?|important|warning|scenario|''', label="R2 'Points ...' ends a section")

# --------------------------------------------------------------------------- C. Python engine: missing checks and noise
edit(AUDIT,
'''            name, uid, gid, shell = f[0], int(f[2]), int(f[3]), f[6]''',
'''            name, uid, gid, shell = f[0], int(f[2]), int(f[3]), f[6]
            if name.startswith(".") or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*\\$?", name):
                self.note("HIGH", "ODD_ACCOUNT_NAME", "/etc/passwd:" + str(n), "Hidden or malformed account name %r" % name)''',
label="C1 odd account names")
edit(AUDIT,
'''            for n, row in lines(self.read(p)):
                loc = p + ":" + str(n)
                if re.search(r"\\b(NOPASSWD\\s*:|nopass\\b|!authenticate\\b)", row, re.I):
                    self.note("REVIEW", "PASSWORDLESS_RULE", loc, "Check whether the rule is authorized")''',
'''            packaged = p.startswith("/etc/sudoers.d/") and p in self.owned_files()
            for n, row in lines(self.read(p)):
                loc = p + ":" + str(n)
                if re.search(r"\\b(NOPASSWD\\s*:|nopass\\b|!authenticate\\b)", row, re.I):
                    every = re.search(r"(?i)NOPASSWD\\s*:\\s*ALL\\s*$|!authenticate|\\bnopass\\b", row) is not None
                    if packaged and not every:
                        continue  # a package's own helper rule, such as Linux Mint's mintupdate and mintdrivers
                    who = clean(row.split()[0])[:64] if row.split() else "?"
                    self.note("HIGH" if every else "REVIEW", "PASSWORDLESS_RULE", loc,
                              ("No password for any command: " + who) if every else ("Passwordless rule for %s (specific commands)" % who))''',
label="C2 sudo rules: severity, package noise, show rule")
edit(AUDIT,
'''    def identities(self):''',
'''    def owned_files(self):
        """Paths listed by installed dpkg packages (empty on FreeBSD or without dpkg data)."""
        if not hasattr(self, "_owned"):
            self._owned = set()
            if not self.bsd:
                for f in self.children("/var/lib/dpkg/info", "*.list"):
                    for row in self.read(f, 16 * MiB).splitlines():
                        if row.startswith("/"):
                            self._owned.add(row)
                            if row.startswith(("/bin/", "/sbin/", "/lib/", "/lib64/")):
                                self._owned.add("/usr" + row)
        return self._owned

    def identities(self):''',
label="C3 owned files")
edit(AUDIT,
'''        def examine(k, v, loc, effective):''',
'''        ports = set()

        def examine(k, v, loc, effective):''',
label="C4a ssh ports set")
edit(AUDIT,
'''            if k == "port" and v.isdigit():
                self.note("INFO", "SSH_PORT", loc, v)''',
'''            if k == "port" and v.isdigit():
                self.note("INFO", "SSH_PORT", loc, v)
                ports.add(v)''',
label="C4b ssh ports collect")
edit(AUDIT,
'''                for _, row in lines(output):
                    k, _, v = row.partition(" ")
                    examine(k, v, "sshd -T", True)
''',
'''                for _, row in lines(output):
                    k, _, v = row.partition(" ")
                    examine(k, v, "sshd -T", True)
        if ports - {"22"}:
            self.note("REVIEW", "SSH_PORTS", base, "Port(s) %s. READMEs normally expect 22 only; an extra Port line is a classic backdoor listener"
                      % ", ".join(sorted(ports, key=int)))
''',
label="C4c ssh ports review")
edit(AUDIT,
'''            r"\\b(?:ba)?sh\\s+-i\\b|(?:base64\\s+(-d|--decode)|/dev/shm/))"''',
'''            r"\\b(?:ba)?sh\\s+-i\\b|(?:base64\\s+(-d|--decode)|/dev/shm/)|"
            r"\\b(?:python[0-9.]*|perl)\\s+-[ce]\\s.{0,300}\\bsocket\\b)"''',
label="C5 python/perl socket one-liners")
edit(AUDIT,
'''            "/etc/xdg/autostart",
            "/usr/local/etc/cron.d",
        ]''',
'''            "/etc/xdg/autostart",
            "/usr/local/etc/cron.d",
            "/etc/update-motd.d",
        ]''',
label="C6 motd in startup roots")
edit(AUDIT,
'''        self.count["startup_targets"] = len(refs)''',
'''        self.count["startup_targets"] = len(refs)
        owned = self.owned_files()
        for p in self.children("/etc/update-motd.d"):
            m = self.info(p)
            if m and stat.S_ISREG(m.mode) and owned and p not in owned:
                risky = re.search(r"(?i)\\b(curl|wget|nc|ncat|socat)\\b|/dev/tcp/", self.read(p, MiB))
                self.note("HIGH" if risky else "REVIEW", "MOTD_SCRIPT", p,
                          "Not from any package. Runs as root at every SSH login" + (" and contacts the network" if risky else ""))
        for d in ("/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly",
                  "/var/spool/cron/crontabs", "/var/cron/tabs"):
            for p in self.children(d, ".*"):
                if p.rsplit("/", 1)[-1] != ".placeholder":
                    self.note("REVIEW", "HIDDEN_CRON", p, "Hidden file in a cron directory. Read it before deleting")
        for p in self.children("/etc/tmpfiles.d", "*.conf"):
            for n, row in lines(self.read(p)):
                f = row.split()
                if (len(f) >= 3 and f[0].rstrip("!+-=~^") in ("d", "D", "v", "q", "Q") and f[1] in ("/tmp", "/var/tmp")
                        and re.fullmatch(r"[0-7]{3,4}", f[2]) and not int(f[2], 8) & 0o1000):
                    self.note("HIGH", "TMPFILES_STICKY", p + ":" + str(n), "Recreates %s without the sticky bit at every boot (use 1777)" % f[1])
        for p in self.children("/etc/systemd/system"):
            m = self.info(p)
            if not m or not stat.S_ISREG(m.mode) or not p.endswith((".service", ".socket", ".timer")) or not owned or p in owned:
                continue
            text = self.read(p, MiB)
            if re.search(r"(?i)CyberPatriot|CSSClient|aeacus|/opt/engine|scoring", text):
                continue
            ex = " ".join(row for _, row in lines(text) if re.match(r"Exec(Start|StartPre)=", row))[:200]
            prog = re.sub(r"^Exec\\w+=[-@+!:]*", "", ex).split(" ")[0] if ex else ""
            odd = prog.startswith("/") and prog not in owned and not prog.startswith(("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/"))
            odd = odd or re.search(r"\\b\\d{1,3}(\\.\\d{1,3}){3}\\b", ex) is not None
            self.note("HIGH" if odd else "REVIEW", "UNPACKAGED_UNIT", p,
                      ("Runs an unpackaged program from an odd place or with an IP address: " if odd else "Unit file not from any package: ") + clean(ex)[:160])''',
label="C7 motd, hidden cron, tmpfiles, unpackaged units")
edit(AUDIT,
'''        for p in sorted(files):
            for n, row in lines(self.read(p)):
                for name, pat in patterns:
                    if pat.match(row[:3000]):
                        self.note(
                            "REVIEW",
                            name,
                            p + ":" + str(n),
                            "Verify active configuration against service requirements",
                        )''',
'''        nginx_seen = tokens_off = False
        for p in sorted(files):
            location = None
            for n, row in lines(self.read(p)):
                for name, pat in patterns:
                    if pat.match(row[:3000]):
                        if name == "PHP_DEBUG" and "/cli/" in p:
                            continue
                        self.note(
                            "REVIEW",
                            name,
                            p + ":" + str(n),
                            "Verify against service requirements: " + clean(row)[:120],
                        )
                if "/nginx/" in p:
                    nginx_seen = True
                    if re.match(r"(?i)server_tokens\\s+off\\s*;", row):
                        tokens_off = True
                    m = re.match(r"location\\s+(?:\\^~\\s+|=\\s+)?(/[^\\s{]*)\\s*\\{", row)
                    if m:
                        location = m[1]
                    elif location is not None:
                        a = re.match(r"alias\\s+(\\S+?)\\s*;", row)
                        if a and not location.endswith("/") and a[1].endswith("/"):
                            self.note("HIGH", "WEB_ALIAS_TRAVERSAL", p + ":" + str(n),
                                      "location %s has no trailing slash but alias %s has one, so %s../ reaches the parent folder"
                                      % (clean(location), clean(a[1]), clean(location)))
                        if row.startswith("}"):
                            location = None
        if nginx_seen and not tokens_off:
            self.note("REVIEW", "WEB_VERSION", "/etc/nginx", "server_tokens off is not set, so nginx shows its version")''',
label="C8 nginx tokens/alias, php cli, show config line")
edit(AUDIT,
'''            for d in self.children(home + "/.mozilla/firefox"):''',
'''            for d in self.children(home + "/.mozilla/firefox") + self.children(home + "/snap/firefox/common/.mozilla/firefox"):''',
label="C9 snap firefox")
edit(AUDIT,
'''            for p, m in self.walk(d, 7, 12000):
                if (
                    not stat.S_ISREG(m.mode)
                    or not p.lower().endswith((".php", ".phtml", ".php5"))''',
'''            for p, m in self.walk(d, 7, 12000):
                leaf = p.rsplit("/", 1)[-1]
                if stat.S_ISREG(m.mode) and (leaf == ".env" or leaf.endswith((".bak", ".old", ".orig", ".save", ".swp", "~", ".sql", ".sqlite"))):
                    secret = leaf == ".env" and m.size < MiB and re.search(r"(?im)^\\s*[A-Z0-9_]*(PASS|SECRET|TOKEN|KEY)[A-Z0-9_]*\\s*=\\s*\\S", self.read(p))
                    self.note("HIGH" if secret else "REVIEW", "WEB_EXPOSED_FILE", p,
                              "Credentials in a web-root .env file (move it out of the web root and rotate the secrets)" if secret
                              else "Backup, environment or database file inside the web root")
                if (
                    not stat.S_ISREG(m.mode)
                    or not p.lower().endswith((".php", ".phtml", ".php5"))''',
label="C10 web root exposed files")
edit(AUDIT,
'''            if flagged.search(name):
                self.note("REVIEW", "PACKAGE", "dpkg", name)''',
'''            if flagged.search(name) and name != "netcat-openbsd":
                self.note("REVIEW", "PACKAGE", "dpkg", name)''',
label="C11 netcat-openbsd noise")
edit(AUDIT,
'''                    if "security.capability" in attrs:''',
'''                    if "security.capability" in attrs and leaf not in (
                        "ping", "mtr-packet", "gst-ptp-helper", "arping", "clockdiff", "rlogin", "fping", "traceroute6.iputils"):''',
label="C12 default capabilities noise")
edit(AUDIT,
'''    def runtime(self):
        policy = BSD_SYS if self.bsd else LINUX_SYS''',
'''    def secrets(self):
        masks = [(r"(\\s-p)\\S+", r"\\1*****"), (r"(--password[= ])\\S+", r"\\1*****"), (r"(-u [^:\\s]+:)\\S+", r"\\1*****"),
                 (r"(IDENTIFIED BY ')[^']+", r"\\1*****"), (r"(PASSWORD\\s*=\\s*)\\S+", r"\\1*****"), (r"(sshpass -p\\s*)\\S+", r"\\1*****")]
        typed = re.compile(r"(?:mysql|mariadb|mysqldump)[^|;]* -p\\S|sshpass -p|--password[= ]\\S|curl[^|;]* -u \\S+:\\S"
                           r"|IDENTIFIED BY '[^']+'|PASSWORD\\s*=\\s*\\S")
        for home in sorted(self.home):
            for f in (".bash_history", ".zsh_history", ".mysql_history", ".psql_history", ".python_history"):
                p = home + "/" + f
                m = self.info(p)
                if not m or not stat.S_ISREG(m.mode):
                    continue
                shown = 0
                for n, row in enumerate(self.read(p, 8 * MiB).splitlines(), 1):
                    if typed.search(row) and shown < 5:
                        for a, b in masks:
                            row = re.sub(a, b, row)
                        self.note("HIGH", "HISTORY_PASSWORD", p + ":" + str(n), "Password typed on a command line (value hidden): " + clean(row)[:140])
                        shown += 1
            p = home + "/.docker/config.json"
            if self.info(p) and re.search(r'"auth"\\s*:', self.read(p, MiB)):
                self.note("REVIEW", "REGISTRY_LOGIN", p, "Container registry login stored (base64, not encrypted). docker logout")
            for f in (".my.cnf", ".pgpass", ".netrc"):
                p = home + "/" + f
                if self.info(p) and re.search(r"(?im)^\\s*password\\s*=|^[^#\\s][^:]*:[^:]*:[^:]*:[^:]*:\\S|\\bpassword\\s+\\S", self.read(p, MiB)):
                    self.note("REVIEW", "STORED_PASSWORD", p, "Plain-text password file. Remove it unless the README needs it")

    def runtime(self):
        policy = BSD_SYS if self.bsd else LINUX_SYS
        if not self.bsd:
            conf = self.read("/etc/ufw/ufw.conf")
            if conf and not re.search(r"(?im)^\\s*ENABLED\\s*=\\s*yes", conf):
                self.note("REVIEW", "UFW_CONFIG", "/etc/ufw/ufw.conf", "ENABLED is not yes, so the firewall is off at boot")
            default = self.read("/etc/default/ufw")
            if default and not re.search(r'(?m)^\\s*DEFAULT_INPUT_POLICY\\s*=\\s*"?(DROP|REJECT)', default):
                self.note("REVIEW", "UFW_CONFIG", "/etc/default/ufw", "Default incoming policy is not deny")
            for p in ("/etc/ufw/user.rules", "/etc/ufw/user6.rules"):
                for n, row in enumerate(self.read(p).splitlines(), 1):
                    if row.startswith("### tuple ### allow"):
                        t = row[len("### tuple ### "):].split()
                        if len(t) >= 6 and t[5] not in ("0.0.0.0/0", "::/0", "any"):
                            self.note("REVIEW", "UFW_SOURCE", p + ":" + str(n), "Allow rule for one network only: %s (attackers allow their own subnet)" % clean(t[5]))''',
label="C13 secrets and ufw config")
edit(AUDIT,
'''            self.applications,
            self.extra_files,''',
'''            self.applications,
            self.secrets,
            self.extra_files,''',
label="C14 run secrets")
edit(AUDIT,
'''                    and not k.startswith("security.bsd.see_other")''',
'''                    and not k.startswith("security.bsd.see_other")
                    and k not in ("net.ipv4.ip_forward", "net.inet.ip.forwarding")''',
label="C15 never auto-change forwarding")
edit(AUDIT,
'''            if "pam_group" not in allpam["su"]:
                self.note("REVIEW", "SU_CONTROL", pam + "su", "Review restrictions on su")''',
'''            if "pam_group" not in allpam["su"]:
                self.note("REVIEW", "SU_CONTROL", pam + "su", "Review restrictions on su")
            block = re.search(r"(?ms)^default:.*?(?:[^\\\\]\\n|\\Z)", self.read("/etc/login.conf"))
            block = block.group(0) if block else ""
            fmt = re.search(r":passwd_format=([^:]*):", block)
            if fmt and fmt[1].lower() not in ("sha512", "blf"):
                self.note("REVIEW", "PASSWORD_HASH", "/etc/login.conf", "Default class uses passwd_format=" + clean(fmt[1]) + " (use sha512, then cap_mkdb)")
            if block and ":passwordtime=" not in block:
                self.note("REVIEW", "PASSWORD_EXPIRY", "/etc/login.conf", "No passwordtime in the default class (e.g. :passwordtime=90d:, then cap_mkdb)")''',
label="C16 python bsd login.conf")

# --------------------------------------------------------------------------- D. FreeBSD sh engine (both files)
edit(BOTH,
'''net.inet6.ip6.redirect 0 eligible
kern.sugid_coredump 0 eligible
BASELINE''',
'''net.inet6.ip6.redirect 0 eligible
kern.sugid_coredump 0 eligible
net.inet.ip.forwarding 0 review
BASELINE''',
label="D1 forwarding policy")
edit(BOTH,
'''    if safe_file /etc/login.conf; then record /etc/login.conf; fi''',
'''    if safe_file /etc/login.conf; then record /etc/login.conf; fi
    if safe_file /etc/login.conf && [ -r "$ROOT/etc/login.conf" ]; then
        # Only the default class: weak hash format and missing password expiry
        awk 'BEGIN{OFS="\\t"}
             /^default:/ {inblk=1}
             inblk {line=line $0; if ($0 !~ /\\\\$/) {inblk=0; got=1}}
             END{
               if (!got) exit
               fmt=""; if (match(line, /:passwd_format=[^:]*:/)) fmt=substr(line, RSTART+15, RLENGTH-16)
               if (fmt!="" && fmt!="sha512" && fmt!="blf") print "REVIEW","PASSWORD_HASH","/etc/login.conf","Default class uses passwd_format=" fmt " (use sha512, run cap_mkdb /etc/login.conf, then reset passwords)"
               if (line !~ /:passwordtime=/) print "REVIEW","PASSWORD_EXPIRY","/etc/login.conf","No passwordtime in the default class (e.g. :passwordtime=90d:, then cap_mkdb /etc/login.conf)"
             }' "$ROOT/etc/login.conf" | rows
    fi''',
label="D2 login.conf hash and expiry")
edit(BOTH,
'''    local p f d key want have pf fw svc process status enabled level''',
'''    local p f d key want have pf fw svc process status enabled level lvl''',
label="D3a local")
edit(BOTH,
'''            awk 'BEGIN{OFS="\\t"} $1!="USER" && NF>=6 {print "INFO","LISTENER",$2,$5 " " $6}' "$TMP/sockets" | rows''',
'''            awk 'BEGIN{OFS="\\t"} $1!="USER" && NF>=6 {print "INFO","LISTENER",$2,$5 " " $6}' "$TMP/sockets" | rows
            if awk '$2=="syslogd" && $6 ~ /:514$/ {f=1} END{exit !f}' "$TMP/sockets"; then
                note REVIEW SYSLOG_REMOTE syslogd 'syslogd listens on UDP 514. Set syslogd_flags="-ss" unless this host collects remote logs'
            fi''',
label="D3b syslogd listener")
edit(BOTH,
'''        pf=$(timeout 8 pfctl -si 2>/dev/null || :)''',
'''        lvl=$(sysctl -n kern.securelevel 2>/dev/null || :)
        case "$lvl" in -1|0) note REVIEW SECURELEVEL kern.securelevel "Level $lvl. kern_securelevel_enable=YES and kern_securelevel=1 block kernel modules and freebsd-update installs: set it last, only if the README allows" ;; esac
        pf=$(timeout 8 pfctl -si 2>/dev/null || :)''',
label="D3c securelevel")
edit(BOTH,
'''                if [ "$FAST" = 0 ]; then
                    timeout 180 /usr/local/sbin/pkg -o REPO_AUTOUPDATE=false check -s -a >/dev/null 2>&1 ||''',
'''                # Needs the vulnerability database (pkg audit -F downloads it). Silent when it is missing.
                timeout 60 /usr/local/sbin/pkg -o REPO_AUTOUPDATE=false audit -q > "$TMP/pkgaudit" 2>/dev/null
                awk 'BEGIN{OFS="\\t"} NF {print "REVIEW","PKG_VULNERABLE","pkg audit",$0 " has a known vulnerability"}' "$TMP/pkgaudit" | rows
                if [ "$FAST" = 0 ]; then
                    timeout 180 /usr/local/sbin/pkg -o REPO_AUTOUPDATE=false check -s -a >/dev/null 2>&1 ||''',
label="D4 pkg audit")

# --------------------------------------------------------------------------- E. post-test cleanups (BotForge offline review)
edit(AUDIT,
"""            odd = odd or re.search(r"\\b\\d{1,3}(\\.\\d{1,3}){3}\\b", ex) is not None
            self.note("HIGH" if odd else "REVIEW", "UNPACKAGED_UNIT", p,""",
"""            odd = odd or re.search(r"\\b\\d{1,3}(\\.\\d{1,3}){3}\\b", ex) is not None
            if not ex:
                ex = " ".join(row for _, row in lines(text) if re.match(r"(Listen\\w+|On\\w+|Unit)=", row))[:200] or "(no Exec or Listen line)"
            self.note("HIGH" if odd else "REVIEW", "UNPACKAGED_UNIT", p,""",
label="E1 socket/timer unit detail")
edit(AUDIT,
"""                        if name == "PHP_DEBUG" and "/cli/" in p:
                            continue
""",
"""                        if name == "PHP_DEBUG" and "/cli/" in p:
                            continue
                        if name == "WEB_ROOT" and p.endswith("/mysql/debian.cnf"):
                            continue  # MariaDB maintenance login: "user = root" names the database account
""",
label="E2 skip debian.cnf for WEB_ROOT")

edit(BOTH,
"""    local p f d key want have pf fw svc process status enabled level lvl
""",
"""    local p f d key want have pf fw svc process status enabled level lvl sf
""",
label="E3a local sf")
edit(BOTH,
"""                note REVIEW SYSLOG_REMOTE syslogd 'syslogd listens on UDP 514. Set syslogd_flags="-ss" unless this host collects remote logs'
""",
"""                sf=$(ps -axww -o command= 2>/dev/null | awk '$1 ~ /(^|\\/)syslogd$/ {for (i = 2; i <= NF; i++) if ($i ~ /^-[A-Za-z]*s/) s = 1; print (s ? "secure" : "open"); exit}') || sf=
                if [ "$sf" = secure ]; then
                    note REVIEW SYSLOG_REMOTE syslogd 'syslogd keeps UDP 514 open but drops remote messages (-s). syslogd_flags="-ss" closes the socket'
                else
                    note REVIEW SYSLOG_REMOTE syslogd 'syslogd has UDP 514 open and may accept remote log messages. Set syslogd_flags="-ss" unless this host collects remote logs'
                fi
""",
label="E3b syslogd wording follows the running flags")

edit(AUDIT,
""" + clean(fmt[1]) + " (use sha512, then cap_mkdb)")""",
""" + clean(fmt[1]) + " (use sha512, run cap_mkdb /etc/login.conf, then reset passwords)")""",
label="E4a login.conf hash text matches the sh engine")
edit(AUDIT,
""""No passwordtime in the default class (e.g. :passwordtime=90d:, then cap_mkdb)")""",
""""No passwordtime in the default class (e.g. :passwordtime=90d:, then cap_mkdb /etc/login.conf)")""",
label="E4b login.conf expiry text matches the sh engine")

edit(AUDIT, "import hashlib\nimport json\n", "import hashlib\nimport ipaddress\nimport json\n", label="E5a import ipaddress")
edit(AUDIT,
"""                        if len(t) >= 6 and t[5] not in ("0.0.0.0/0", "::/0", "any"):
                            self.note("REVIEW", "UFW_SOURCE", p + ":" + str(n), "Allow rule for one network only: %s (attackers allow their own subnet)" % clean(t[5]))""",
"""                        if len(t) >= 6 and t[5] not in ("0.0.0.0/0", "::/0", "any"):
                            # Explicit list: Python's is_private also counts documentation ranges such as 203.0.113.0/24.
                            try:
                                net = ipaddress.ip_network(t[5], strict=False)
                                local = any(net.version == x.version and net.subnet_of(x) for x in map(ipaddress.ip_network, (
                                    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "fc00::/7", "fe80::/10", "::1/128")))
                            except ValueError:
                                local = False
                            self.note("REVIEW", "UFW_SOURCE", p + ":" + str(n),
                                      ("Allow rule only for local network %s. Check that the README wants it" if local else
                                       "Allow rule only for outside network %s. Attackers often allow their own network") % clean(t[5]))""",
label="E5b ufw source wording: local vs outside network")

pb(r'''  # Read-only: simulate an upgrade against the package lists already on disk (no download, no lock, no cache files written).
  if have apt-get && have timeout; then
    nup=$(timeout 120 apt-get -s -o Debug::NoLocking=1 -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= dist-upgrade 2>/dev/null | grep -c '^Inst ')
    if [[ $nup =~ ^[0-9]+$ && $nup -gt 0 ]]; then rev "$nup package update(s) waiting according to the package lists from ${la:-an unknown date} (sudo apt update && sudo apt full-upgrade; start it early, it is slow)"
    else info "No updates waiting according to the package lists from ${la:-an unknown date} (sudo apt update refreshes them)"; fi''',
r'''  # Read-only: compare installed versions with the package lists already on disk (no download, no lock, no cache file written).
  # A failed or cut-off run must not read as "no updates", so the exit status decides first.
  if have apt && have timeout; then
    out=$(timeout 300 apt list --upgradable -o Debug::NoLocking=1 -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= 2>/dev/null); st=$?
    nup=$(grep -c 'upgradable from' <<<"$out")
    if [[ $st != 0 ]]; then rev "Could not finish the pending-update check (apt list exit $st$([[ $st == 124 ]] && printf ', stopped after 300 s')). Check by hand: apt list --upgradable"
    elif [[ $nup -gt 0 ]]; then rev "$nup package update(s) waiting according to the package lists from ${la:-an unknown date} (sudo apt update && sudo apt full-upgrade; start it early, it is slow)"
    else info "No updates waiting according to the package lists from ${la:-an unknown date} (sudo apt update refreshes them)"; fi''',
"apt pending updates: apt list, exit status checked")

# sed runs only when a password marker is present (same output: tested on 1476 cases)
pb('clip() { local s="${1//[[:cntrl:]]/ }"\n  s=$(sed -E "s/( -p)[^[:space:]]+/\\1*****/g; s/(--password[= ])[^[:space:]]+/\\1*****/g; s/(-u [^:[:space:]]+:)[^[:space:]]+/\\1*****/g; s/(IDENTIFIED BY \')[^\']+/\\1*****/g; s/(PASSWORD[[:space:]]*=[[:space:]]*)[^[:space:]]+/\\1*****/g; s/(sshpass -p[[:space:]]*)[^[:space:]]+/\\1*****/g" <<<"$s")\n  printf \'%s\' "${s:0:${2:-140}}"; }\n',
'clip() { local s="${1//[[:cntrl:]]/ }"\n  case $s in *" -p"*|*--password*|*"-u "*|*IDENTIFIED*|*PASSWORD*|*sshpass*)\n    s=$(sed -E "s/( -p)[^[:space:]]+/\\1*****/g; s/(--password[= ])[^[:space:]]+/\\1*****/g; s/(-u [^:[:space:]]+:)[^[:space:]]+/\\1*****/g; s/(IDENTIFIED BY \')[^\']+/\\1*****/g; s/(PASSWORD[[:space:]]*=[[:space:]]*)[^[:space:]]+/\\1*****/g; s/(sshpass -p[[:space:]]*)[^[:space:]]+/\\1*****/g" <<<"$s") ;;\n  esac\n  printf \'%s\' "${s:0:${2:-140}}"; }\n',
"clip: skip sed without a password marker")

# accurate wording: only checks guarded by have() skip a flagged program
pb('[[ -n ${CP_UNTRUSTED:-} ]] && bad "Not running these programs because they differ from their package (trojaned?): $CP_UNTRUSTED - reinstall each one (dpkg -S /path/to/program shows the package)"',
'[[ -n ${CP_UNTRUSTED:-} ]] && bad "Programs that differ from their package (trojaned?): $CP_UNTRUSTED - optional checks that need them are skipped, and output from any that still run may be false. Reinstall each one (dpkg -S /path/to/program shows the package)"',
"untrusted note wording")

# false alarms that restored severity made HIGH (found in the final BotForge review)
pb('  nocomment "$f" | grep -nE \'pam_succeed_if\\.so.*user[[:space:]]*(=|in)\' | grep -E \'sufficient|success=\' | while read -r l; do bad "$r: lets a specific user skip auth -> $(clip "$l")"; done\n',
'  nocomment "$f" | grep -nE \'pam_succeed_if\\.so.*user[[:space:]]*(=|in[[:space:]])\' | grep -E \'sufficient|success=\' | while read -r l; do bad "$r: lets a specific user skip auth -> $(clip "$l")"; done\n  # "user ingroup G" (stock Mint lightdm: nopasswdlogin) only matters when group G has members\n  nocomment "$f" | grep -E \'sufficient|success=\' | sed -nE \'s/.*pam_succeed_if\\.so.*user[[:space:]]+ingroup[[:space:]]+([A-Za-z0-9_.-]+).*/\\1/p\' | sort -u | while read -r g; do\n    m=$(awk -F: -v g="$g" \'$1==g {print $4}\' "$GR"); [[ -n $m ]] && bad "$r: members of group \'$g\' log in with no password: $(clip "$m")"; done\n',
"pam_succeed_if: ingroup is not a user rule; check the group's members")
pb('-o -path "*/.cargo" -o -path "*/.rustup" \\) -prune -o -type f -regextype posix-extended -iregex ".*$MEDIA" -print',
'-o -path "*/.cargo" -o -path "*/.rustup" -o -path "$R/opt/aeacus" -o -path "$R/opt/CyberPatriot*" -o -path "$R/opt/engine" \\) -prune -o -type f -regextype posix-extended -iregex ".*$MEDIA" -print',
'media scan skips scoring engine folders')
pb('|irb_history|netrwhist)$|/etc/\\.(pwd\\.lock|etckeeper|git)$|',
'|irb_history|netrwhist|git|github)$|/node_modules/|/etc/\\.(pwd\\.lock|etckeeper|git)$|',
'hidden dirs: ignore .git, .github and node_modules')
pb('      else bad "Server \'$p\' installed but not listed as critical - remove if README doesn\'t need it"; fi\n',
'      elif [[ $p == php*-fpm ]] && case ",${CRIT,,}," in *nginx*|*apache*|*httpd*) true ;; *) false ;; esac; then rev "Server \'$p\' installed, not listed as critical, but the README\'s web server probably needs it to run PHP: keep it unless the site is static"\n      else bad "Server \'$p\' installed but not listed as critical - remove if README doesn\'t need it"; fi\n',
'php-fpm under a critical web server is review, not remove')

# any sufficient pam_succeed_if in an auth stack is a bypass, except 'user ingroup G' (judged by G's members)
pb('  nocomment "$f" | grep -nE \'pam_succeed_if\\.so.*user[[:space:]]*(=|in[[:space:]])\' | grep -E \'sufficient|success=\' | while read -r l; do bad "$r: lets a specific user skip auth -> $(clip "$l")"; done\n  # "user ingroup G" (stock Mint lightdm: nopasswdlogin) only matters when group G has members\n  nocomment "$f" | grep -E \'sufficient|success=\' | sed -nE \'s/.*pam_succeed_if\\.so.*user[[:space:]]+ingroup[[:space:]]+([A-Za-z0-9_.-]+).*/\\1/p\' | sort -u | while read -r g; do\n    m=$(awk -F: -v g="$g" \'$1==g {print $4}\' "$GR"); [[ -n $m ]] && bad "$r: members of group \'$g\' log in with no password: $(clip "$m")"; done\n',
'  nocomment "$f" | grep -nE \'^[[:space:]]*-?auth[[:space:]].*pam_succeed_if\\.so\' | grep -E \'sufficient|success=\' | grep -vE \'user[[:space:]]+ingroup[[:space:]]\' | while read -r l; do bad "$r: pam_succeed_if lets matching users skip the password -> $(clip "$l")"; done\n  # "user ingroup G" (stock Mint lightdm: nopasswdlogin) only matters when group G has members\n  nocomment "$f" | grep -E \'^[[:space:]]*-?auth[[:space:]]\' | grep -E \'sufficient|success=\' | sed -nE \'s/.*pam_succeed_if\\.so.*user[[:space:]]+ingroup[[:space:]]+([A-Za-z0-9_.-]+).*/\\1/p\' | sort -u | while read -r g; do\n    m=$(awk -F: -v g="$g" \'$1==g {print $4}\' "$GR"); [[ -n $m ]] && bad "$r: members of group \'$g\' log in with no password: $(clip "$m")"; done\n',
'pam_succeed_if: all sufficient auth conditions')

# write
OUT.mkdir(parents=True, exist_ok=True)
for name, text in files.items():
    (OUT / name).write_text(text, encoding="utf-8")
print("applied %d edits" % len(log))
