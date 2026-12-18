#!/usr/bin/env bash
# Runs INSIDE the rehearsal container, as its root (see run.sh). Never on a real machine:
# it installs, enforces, hardens and removes, and it suspends the policy service on purpose.
set -uo pipefail
[ -f /run/.containerenv ] && [ "$(hostname)" = rehearsal ] \
    || { echo "this script is for the rehearsal container only" >&2; exit 2; }
PHASE=${1:?phase}; STEP=${2:-prepare}
cd /opt/privacy-os || exit 2
export PYTHONPATH=/opt/privacy-os/lib:/opt/privacy-os/backend PYTHONDONTWRITEBYTECODE=1
SERVICE=privacy-os-netpolicy.service
fail=0
pass()  { echo "PASS  $1"; }
flunk() { echo "FAIL  $1"; [ $# -gt 1 ] && printf '      %s\n' "${@:2}"; fail=1; }
check() { local name=$1; shift; if "$@" >/dev/null 2>&1; then pass "$name"; else flunk "$name"; fi; }
field() { privacy-os-netctl status 2>/dev/null | awk -v k="$1" '$1==k {print $2; exit}'; }
mode()  { field mode; }
is()    { [ "$($1)" = "$2" ]; }
wait_for() { local n=$1; shift; local i; for i in $(seq "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
no_traceback() { ! journalctl -u "$SERVICE" --no-pager 2>/dev/null | grep -q "Traceback"; }
table_mode() { nft list table inet privacyos 2>/dev/null | grep -o 'Privacy OS network policy: [a-z]*' | awk '{print $NF}'; }
dirs() { find /usr /etc -xdev -type d -printf '%m %u:%g %p\n' 2>/dev/null | sort -k3; }
same_dirs() {       # every directory of the first listing is in the second, unchanged
    [ -z "$(comm -23 "$1" "$2")" ]
}
activity_has() {    # activity_has PORT -> is a dropped packet to that port on record?
    python3 -P - "$1" <<'PY'
import sys, gi
gi.require_version("Gio", "2.0")
from gi.repository import Gio, GLib
bus = Gio.bus_get_sync(Gio.BusType.SYSTEM, None)
name = "org.privacyos.NetPolicy1"
reply = bus.call_sync(name, "/org/privacyos/NetPolicy1", name, "GetActivity", GLib.Variant("(u)", (500,)),
                      GLib.VariantType("(aa{sv})"), 0, 5000, None).unpack()[0]
sys.exit(0 if any(int(e.get("dport", 0)) == int(sys.argv[1]) for e in reply) else 1)
PY
}
lookup_recorded() { # is a question put to the resolver on this computer, and refused, on record?
    python3 -P -c 'import sys, gi; gi.require_version("Gio", "2.0"); from gi.repository import Gio, GLib; n = "org.privacyos.NetPolicy1"; r = Gio.bus_get_sync(Gio.BusType.SYSTEM, None).call_sync(n, "/org/privacyos/NetPolicy1", n, "GetActivity", GLib.Variant("(u)", (500,)), GLib.VariantType("(aa{sv})"), 0, 5000, None).unpack()[0]; sys.exit(0 if any(e.get("dst") == "127.0.0.53" and int(e.get("dport", 0)) == 53 and e.get("direction") == "out" for e in r) else 1)'
}
send_from() {       # send_from UNIT PORT [DELAY] -> one TCP attempt to a documentation address from that unit
    systemctl reset-failed "$1" 2>/dev/null
    systemd-run --quiet --collect --unit "$1" sh -c "sleep ${3:-0}; exec python3 -I /run/pos-sender.py tcp 192.0.2.1 $2"
}

development() {
    mkdir -p /etc/privacy-os
    printf 'network:\n  rollback:\n    confirm_timeout_seconds: 8\n  permissions_persist_across_reboot: true\n' > /etc/privacy-os/local.yaml
    # As an earlier installation would have left them: its administrator's configuration asks
    # for keeping permissions, and a file with what it kept is still there (an older version's
    # removal does not know that file).
    mkdir -p /var/lib/privacy-os
    printf '{"version": 1, "profile": "development", "permissions": {"unit:systemd-journald.service": "internet"}}\n' > /var/lib/privacy-os/permissions.json
    chmod 600 /var/lib/privacy-os/permissions.json

    ./install.sh --network --yes >/root/install.log 2>&1
    check "the installer finishes" test $? -eq 0
    check "a first installation does not begin with the permissions an earlier one had kept" sh -c '
        grep -q "earlier installation had kept" /root/install.log \
            && ! privacy-os-netctl apps | grep -Eq "^(internet|local|vpn) +unit:systemd-journald.service" \
            && privacy-os-netctl status | grep -Eq "permissions on record +0 "'
    check "a first installation says that it will load no rule, and closes with nothing enforced" sh -c 'grep -q "It loads NO firewall rule" /root/install.log && grep -q "enforces NOTHING yet" /root/install.log'
    check "it gives the length of the trial that is configured here (8 seconds), not a fixed one" sh -c 'grep -q "on trial for 8 seconds" /root/install.log && ! grep -q "60 seconds" /root/install.log'
    check "asking the service left no cache files next to the installed modules" sh -c '[ -z "$(find /usr/lib/privacy-os -name __pycache__ 2>/dev/null)" ]'
    check "the service is running under its unit" systemctl is-active --quiet "$SERVICE"
    check "it was not restarted on the way" is "systemctl show $SERVICE -p NRestarts --value" 0
    check "the unit's sandbox is in force" sh -c "[ \"\$(systemctl show $SERVICE -p ProtectSystem --value)\" = strict ] && [ \"\$(systemctl show $SERVICE -p ProtectHome --value)\" = yes ] && [ \"\$(systemctl show $SERVICE -p MemoryDenyWriteExecute --value)\" = yes ]"
    check "nothing is enforced after installing" is mode none
    check "no firewall table was loaded" sh -c '! nft list tables | grep -q privacyos'
    check "the boot-time default deny is not enabled in the development profile" sh -c '! systemctl is-enabled --quiet privacy-os-firewall.service'
    check "the record of blocked connections is private" sh -c '[ "$(stat -c %a /var/lib/privacy-os/activity.db)" = 600 ]'

    # ── a change on trial, left alone: the service undoes it ──
    privacy-os-netctl mode controlled >/dev/null 2>&1
    check "Controlled Internet is switched on and verified" sh -c '[ "$(privacy-os-netctl status | awk "\$1==\"enforced\"{print \$2}")" = yes ]'
    check "the kernel has the ruleset" is table_mode controlled
    check "the independent timer is armed" systemctl is-active --quiet privacy-os-rollback.timer
    check "its record is private" sh -c '[ "$(stat -c %a /run/privacy-os/restore.json)" = 600 ]'
    check "left alone, the change is undone" wait_for 14 is mode none
    check "and the rules are gone" sh -c '! nft list tables | grep -q privacyos'
    check "the timer is stopped and its record removed" sh -c '! systemctl is-active --quiet privacy-os-rollback.timer && [ ! -e /run/privacy-os/restore.json ]'

    # ── kept ──
    privacy-os-netctl mode controlled >/dev/null 2>&1
    privacy-os-netctl confirm >/dev/null 2>&1
    sleep 11
    check "a confirmed change stays" is mode controlled
    check "no timer is left running" sh -c '! systemctl is-active --quiet privacy-os-rollback.timer'

    # ── who may do what: the real polkit, asked by the real service ──
    as_tester() { timeout 25 su tester -s /bin/bash -c "$1" 2>&1; }
    check "another account may read the bare status" sh -c 'timeout 25 su tester -s /bin/bash -c "privacy-os-netctl status" | grep -q CONTROLLED'
    check "but not the application permissions" sh -c '! timeout 25 su tester -s /bin/bash -c "privacy-os-netctl apps" >/dev/null 2>&1'
    check "nor switch the firewall off" sh -c '! timeout 25 su tester -s /bin/bash -c "privacy-os-netctl off" >/dev/null 2>&1'
    check "nor change the mode from outside a local session" sh -c '! timeout 25 su tester -s /bin/bash -c "privacy-os-netctl mode silent" >/dev/null 2>&1'
    check "the mode is what it was" is mode controlled

    # ── enforcement, on evidence ──
    python3 -P -m privacyos.check --network --probe >/root/check.log 2>&1
    check "the validator's probe: an unauthorised process is blocked (IPv4)" grep -q "PASS  *IPv4 enforcement" /root/check.log
    check "the validator's probe: DNS to an outside resolver is blocked" grep -q "PASS  *DNS enforcement" /root/check.log
    check "the validator's probe: the record names the probe's own scope" grep -q "PASS  *Application enforcement" /root/check.log
    check "the validator's probe: a question to the resolver on this computer is refused" grep -q "PASS  *Name-lookup enforcement" /root/check.log
    python3 -P -c 'from privacyos.probe import enforcement; print(enforcement.SENDER)' > /run/pos-sender.py
    send_from pos-denied 40001
    check "a unit without permission is in the record of blocked connections" wait_for 6 activity_has 40001
    send_from pos-allowed 40002 5
    privacy-os-netctl grant unit:pos-allowed.service internet >/dev/null 2>&1
    sleep 9
    check "a unit that was given permission is not" sh -c '! activity_has 40002'
    privacy-os-netctl block unit:pos-allowed.service >/dev/null 2>&1
    send_from pos-allowed 40003
    check "and is again once the permission is taken back" wait_for 6 activity_has 40003

    # ── who may have a name looked up ──
    # The resolver answers on this computer itself; a question put there leaves the computer.
    # (systemd-resolved runs in this container and answers "localhost" by itself.)
    ASK=/opt/privacy-os/tests/container/ask.py
    check "the resolver is running here" systemctl is-active --quiet systemd-resolved
    check "the rules send what is put to it past the permissions first" sh -c 'nft list chain inet privacyos output | grep -q "127.0.0.53.*jump resolver" && nft list chain inet privacyos resolver | grep -q drop'
    systemd-run --quiet --wait --collect --unit pos-asks-denied sh -c "python3 -I $ASK; echo \"asked: \$?\" > /run/pos-asked-denied"
    check "a unit without a permission is refused at once (not left waiting)" grep -q "asked: 3" /run/pos-asked-denied
    python3 -I "$ASK"; own=$?
    check "so is this script itself, which holds none" test "$own" -eq 3
    privacy-os-netctl grant unit:pos-asks-allowed.service internet >/dev/null 2>&1
    # One second after it started, not later: a unit that has only just started is not in
    # the rules yet, and the service looks for such four times a second (an independent
    # read found the first lookup of a permitted application refused; this check slept 4 s
    # then and could not have seen it).
    systemd-run --quiet --collect --unit pos-asks-allowed sh -c "sleep 1; python3 -I $ASK; echo \"asked: \$?\" > /run/pos-asked; sleep 4"
    sleep 4
    check "a unit that holds one gets its answer, one second after it started" grep -q "asked: 0" /run/pos-asked
    check "the service says the same about the two when asked what the rules give them" sh -c '
        busctl call org.privacyos.NetPolicy1 /org/privacyos/NetPolicy1 org.privacyos.NetPolicy1 Reach as 2 \
            system.slice/pos-asks-allowed.service system.slice/avahi-daemon.service | grep -q "as 2 \"internet\" \"blocked\""'
    privacy-os-netctl block unit:pos-asks-allowed.service >/dev/null 2>&1
    check "the refused question is in the record of blocked attempts" wait_for 6 lookup_recorded
    check "the rules are still what the service loaded" is "field enforced" yes

    # ── the service restarts: decisions survive ──
    privacy-os-netctl grant unit:pos-keeper.service internet >/dev/null 2>&1
    systemctl restart "$SERVICE"
    check "after a restart the mode is resumed" wait_for 8 is mode controlled
    check "and the permission is still on record" sh -c 'privacy-os-netctl apps | grep -q "internet .*pos-keeper"'

    # ── a tunnel, and Radio Silence around it ──
    key=$(wg genkey); peer=$(wg genkey | wg pubkey)
    printf '[Interface]\nPrivateKey = %s\nAddress = 10.200.0.2/24\nPostUp = touch /root/hook-ran\n[Peer]\nPublicKey = %s\nEndpoint = 192.0.2.7:51820\nAllowedIPs = 10.200.0.0/24\n' "$key" "$peer" > /root/t.conf
    privacy-os-netctl vpn import rehearse /root/t.conf >/root/vpn.log 2>&1
    check "a tunnel is imported and its hook reported as not taken over" grep -q PostUp /root/vpn.log
    check "its key is stored where only root can read" sh -c '[ "$(stat -c %a /var/lib/privacy-os/vpn)" = 700 ] && [ "$(stat -c %a /var/lib/privacy-os/vpn/rehearse.conf)" = 600 ]'
    privacy-os-netctl vpn connect rehearse >/dev/null 2>&1
    check "the service brings the tunnel up under its real unit" sh -c 'ip -d link show rehearse | grep -q wireguard'
    check "the hook from the file never ran" test ! -e /root/hook-ran
    routes=$(ip route show dev rehearse)
    check "the tunnel has its route" test -n "$routes"
    check "the list says that nothing has come back from the other side" sh -c 'privacy-os-netctl vpn list | grep -q "nothing has come back"'
    privacy-os-netctl emergency >/dev/null 2>&1
    check "the emergency disconnect ends in Radio Silence" is mode silent
    check "the tunnel's routes survive it" sh -c "[ \"\$(ip route show dev rehearse)\" = \"$routes\" ]"
    check "unconfirmed, the mode comes back" wait_for 14 is mode controlled
    check "and the tunnel is as it was" sh -c "[ \"\$(ip route show dev rehearse)\" = \"$routes\" ] && privacy-os-netctl status | grep -q rehearse"
    privacy-os-netctl vpn disconnect >/dev/null 2>&1
    privacy-os-netctl vpn remove rehearse >/dev/null 2>&1
    check "disconnected and removed, nothing of it is left" sh -c '! ip link show rehearse 2>/dev/null && [ -z "$(ls /var/lib/privacy-os/vpn 2>/dev/null)" ]'

    # ── the independent timer has to act: the service is suspended during a trial ──
    old_pid=$(systemctl show "$SERVICE" -p MainPID --value)
    privacy-os-netctl mode local >/dev/null 2>&1
    kill -STOP "$old_pid"
    check "with the service suspended the timer fires and the tool runs" wait_for 50 sh -c 'journalctl -u privacy-os-rollback.service --no-pager 2>/dev/null | grep -q "firewall tables removed"'
    check "the service comes back as a new process" wait_for 30 sh -c "[ \"\$(systemctl show $SERVICE -p MainPID --value)\" != \"$old_pid\" ] && systemctl is-active --quiet $SERVICE"
    check "and resumes what was in force before the unconfirmed change, not nothing" wait_for 10 is mode controlled
    check "verified in the kernel" is table_mode controlled

    # ── hardening ──
    ./install.sh --privacy --only motd-news,crash-reporting --yes >/root/harden.log 2>&1
    check "two hardening components apply" test $? -eq 0
    check "their units are masked" sh -c '[ "$(systemctl is-enabled motd-news.timer 2>/dev/null)" = masked ] && [ "$(systemctl is-enabled apport.service 2>/dev/null)" = masked ]'
    ./install.sh --privacy --revert --only motd-news,crash-reporting --yes >>/root/harden.log 2>&1
    check "reverting them works" test $? -eq 0
    check "and they are no longer masked" sh -c '[ "$(systemctl is-enabled motd-news.timer 2>/dev/null)" != masked ] && [ "$(systemctl is-enabled apport.service 2>/dev/null)" != masked ]'
    # The switch of the Privacy Services page: one program, run through pkexec under a rule of
    # its own. Here a real polkit decides: root may; an account that cannot answer for an
    # administrator gets nothing done.
    HELPER=/usr/lib/privacy-os/privacy-os-harden
    check "the helper and its rule are installed, and polkit knows the action" sh -c "[ -x $HELPER ] && pkaction --action-id org.privacyos.harden.manage"
    pkexec "$HELPER" apply motd-news >/root/helper.log 2>&1
    check "through pkexec it restricts the component it is given" sh -c '[ "$(systemctl is-enabled motd-news.timer 2>/dev/null)" = masked ]'
    RECORD=/var/lib/privacy-os/privacy
    on_record() { python3 -P -c 'import sys; from privacyos import config, harden; sys.exit(0 if sys.argv[1] in harden.Hardener(config.load_services()).applied() else 1)' "$1"; }
    check "what it restricted is on record" on_record motd-news
    check "the record of it is for everyone to read and for root alone to write; the copies of what was there stay root's" sh -c "
        [ \"\$(stat -c '%a %U' $RECORD)\" = '755 root' ] && [ \"\$(stat -c '%a %U' $RECORD/manifest.json)\" = '644 root' ] \
        && [ \"\$(stat -c %a $RECORD/backups)\" = 700 ] \
        && su tester -s /bin/bash -c 'grep -q motd-news $RECORD/manifest.json' \
        && ! su tester -s /bin/bash -c 'echo x >> $RECORD/manifest.json' \
        && ! su tester -s /bin/bash -c 'ls $RECORD/backups'"
    check "so an ordinary account plans what root would: restricted, and nothing left to do" su tester -s /bin/bash -c "python3 -P -c '
import sys
sys.path.insert(0, \"/usr/lib/privacy-os/lib\")
from privacyos import config, restrict
state = restrict.Restrictor(config.load_services()).state(\"motd-news\")
sys.exit(0 if state.system and state.left_system == 0 else 1)'"
    check "the policy service cannot see that record: it is not its own" sh -c "
        systemctl show $SERVICE -p InaccessiblePaths --value | grep -q $RECORD \
        && ! nsenter -t \"\$(systemctl show $SERVICE -p MainPID --value)\" -m -- cat $RECORD/manifest.json \
        && nsenter -t \"\$(systemctl show $SERVICE -p MainPID --value)\" -m -- test -d /var/lib/privacy-os"
    pkexec "$HELPER" revert motd-news >>/root/helper.log 2>&1
    check "and puts it back" sh -c '[ "$(systemctl is-enabled motd-news.timer 2>/dev/null)" != masked ]'
    if on_record motd-news; then flunk "nothing of it is on record any more"; else pass "nothing of it is on record any more"; fi
    # pkexec keeps the file-creation mask of whoever starts it (an independent read: with a
    # mask of 0 the helper made directories below /etc that everyone could write to).
    touch /root/mask.marker; sleep 1
    sh -c "umask 000; exec pkexec $HELPER apply resolved-multicast" >>/root/helper.log 2>&1
    check "started with a mask of 0 it still creates nothing that others can write" sh -c '
        [ -d /etc/systemd/resolved.conf.d ] \
        && [ -z "$(find /etc /var/lib/privacy-os -xdev -newer /root/mask.marker ! -type l -perm /022 2>/dev/null)" ]'
    pkexec "$HELPER" revert resolved-multicast >>/root/helper.log 2>&1
    refused=0
    for bad in "apply --root=/tmp motd-news" "apply ../etc" "plan motd-news" "apply motd-news --catalog /tmp/x" "revert --all"; do
        # shellcheck disable=SC2086
        pkexec "$HELPER" $bad >/dev/null 2>&1
        [ $? -eq 2 ] && [ "$(systemctl is-enabled motd-news.timer 2>/dev/null)" != masked ] && refused=$((refused + 1))
    done
    check "it takes a component's name and nothing else: no option, no other tree, no catalogue, no 'everything'" test "$refused" -eq 5
    timeout 20 su tester -s /bin/bash -c "pkexec $HELPER apply motd-news" >/root/helper-tester.log 2>&1 </dev/null
    check "an account that cannot answer for an administrator gets nothing done through it" sh -c "[ $? -ne 0 ] && [ \"\$(systemctl is-enabled motd-news.timer 2>/dev/null)\" != masked ]"
    timeout 20 su tester -s /bin/bash -c "$HELPER apply motd-news" >/dev/null 2>&1
    check "run directly by an ordinary account it refuses" test $? -eq 5
    ./install.sh --privacy --level standard --yes >/root/harden-standard.log 2>&1
    check "the whole standard level applies on a real systemd" test $? -eq 0
    if on_record motd-news && on_record crash-reporting; then pass "what the installer restricted is on the same record"
    else flunk "what the installer restricted is on the same record"; fi
    ./install.sh --audit >/root/audit.log 2>&1
    check "the audit runs as root and exits 0" test $? -eq 0

    # ── updating an installation in place ──
    ./update.sh --yes >/root/update.log 2>&1
    check "updating the system installation finishes" test $? -eq 0
    check "it said beforehand that a mode is in force, and afterwards which one was taken up" sh -c 'grep -q "A mode is in force now: controlled" /root/update.log && grep -q "mode controlled, enforced: yes" /root/update.log && ! grep -q "NOTHING" /root/update.log'
    check "the service is running again and the mode was kept" wait_for 10 is mode controlled
    python3 -P -m privacyos.check >/root/check-all.log 2>&1
    check "the complete validator runs and reports no failure in the network section" sh -c 'grep -q "Network backend" /root/check-all.log && ! grep -E "^  FAIL .*(Network backend|Firewall|Operating mode|kill switch)" /root/check-all.log'

    check "the service never logged a traceback" no_traceback

    # ── a way back that fails at its first step: the firewall cannot be removed ──
    mkdir -p /root/shim
    printf '#!/bin/sh\ncase "$*" in "-f -") cat >/dev/null; exit 1 ;; esac\nexec /usr/sbin/nft "$@"\n' > /root/shim/nft
    chmod +x /root/shim/nft
    PATH="/root/shim:$PATH" SUDO_USER=tester SUDO_UID=$(id -u tester) SUDO_GID=$(id -g tester) \
        ./install.sh --rollback --yes >/root/rollback-failing.log 2>&1
    check "a rollback that cannot remove the firewall fails and says so" sh -c "[ $? -ne 0 ] && grep -q 'could not be removed' /root/rollback-failing.log"
    check "it leaves the rules, the files and the recovery tool" sh -c 'nft list tables | grep -q privacyos && [ -x /usr/lib/privacy-os/privacy-os-rollback ] && [ -e /usr/bin/privacy-os-netctl ]'
    check "it says that the service was stopped, not that nothing was done" grep -q "was stopped and disabled" /root/rollback-failing.log
    check "and still goes on to the desktop of the user behind sudo" grep -q "Rolling back the desktop of tester" /root/rollback-failing.log
    systemctl enable --now "$SERVICE" >/dev/null 2>&1
    check "the service can be started again and resumes the mode" wait_for 10 is mode controlled

    # ── the way back ──
    ./install.sh --rollback --yes >/root/rollback.log 2>&1
    check "rollback finishes" test $? -eq 0
    check "the firewall is gone" sh -c '! nft list tables | grep -q privacyos'
    check "the service is gone" sh -c '! systemctl is-active --quiet privacy-os-netpolicy.service && [ ! -e /usr/lib/systemd/system/privacy-os-netpolicy.service ]'
    check "its files are gone" sh -c '[ ! -e /usr/lib/privacy-os/lib ] && [ ! -e /usr/bin/privacy-os-netctl ] && [ ! -e /run/privacy-os/state.json ]'
    check "the hardening is reverted" sh -c '[ "$(systemctl is-enabled motd-news.timer 2>/dev/null)" != masked ] && ! grep -q "\"actions\"" /var/lib/privacy-os/harden/manifest.json 2>/dev/null'
    ./install.sh --network --yes >/root/reinstall.log 2>&1
    check "installing again in the same boot starts with nothing enforced" is mode none
    ./uninstall.sh --yes >/root/uninstall.log 2>&1
    check "the uninstaller finishes and leaves no service" sh -c '! systemctl is-active --quiet privacy-os-netpolicy.service'
}

production_prepare() {
    dirs > /root/dirs.before
    printf 'PRODUCTION\n' | ./install.sh --production >/root/production.log 2>&1
    check "the production installer finishes" test $? -eq 0
    check "the profile is production" is "cat /etc/privacy-os/profile" production
    check "Local Network Only is enforced from the moment it is installed" sh -c '[ "$(privacy-os-netctl status | awk "\$1==\"mode\"{print \$2}")" = local ] && [ "$(privacy-os-netctl status | awk "\$1==\"enforced\"{print \$2}")" = yes ]'
    check "the change is final: nothing is on trial" sh -c '! systemctl is-active --quiet privacy-os-rollback.timer && ! privacy-os-netctl status | grep -q UNCONFIRMED'
    check "the default deny is enabled for the next boot" systemctl is-enabled --quiet privacy-os-firewall.service
    check "hardening was applied" sh -c '[ "$(systemctl is-enabled motd-news.timer 2>/dev/null)" = masked ]'
    check "the installer said that the desktop part was left out here" grep -q "desktop part was left out" /root/production.log
    dirs > /root/dirs.after
    check "no directory that existed before has other permissions or owners now" same_dirs /root/dirs.before /root/dirs.after

    # ── permissions across a restart of the computer: none by default, the lasting ones when switched on ──
    check "by default the service says that every permission ends with a restart" sh -c 'privacy-os-netctl status | grep -Eq "permissions after restart +all end"'
    privacy-os-netctl grant unit:systemd-journald.service local >/dev/null 2>&1
    check "and a permission that is given leaves nothing on disk" sh -c 'privacy-os-netctl apps | grep -Eq "^local +unit:systemd-journald.service" && [ ! -e /var/lib/privacy-os/permissions.json ]'
    printf 'network:\n  permissions_persist_across_reboot: true\n' > /etc/privacy-os/local.yaml
    systemctl restart "$SERVICE"
    check "switched on in /etc/privacy-os/local.yaml, the restarted service says that it keeps them" wait_for 15 sh -c 'privacy-os-netctl status | grep -Eq "permissions after restart +kept"'
    check "the mode it enforced is enforced as before" sh -c '[ "$(privacy-os-netctl status | awk "\$1==\"mode\"{print \$2}")" = local ] && [ "$(privacy-os-netctl status | awk "\$1==\"enforced\"{print \$2}")" = yes ]'
    privacy-os-netctl grant unit:dbus.service local --until restart >/dev/null 2>&1
    privacy-os-netctl grant unit:systemd-logind.service local --minutes 30 >/dev/null 2>&1
    check "the lasting permission is on disk, for root only; the one until the restart and the timed one are not" sh -c '
        f=/var/lib/privacy-os/permissions.json
        [ "$(stat -c "%a %U" $f)" = "600 root" ] && grep -q systemd-journald.service $f \
            && ! grep -q dbus.service $f && ! grep -q systemd-logind.service $f'
    check "the list marks exactly that one as kept" sh -c '
        privacy-os-netctl apps | grep systemd-journald.service | grep -q "kept across restarts" \
            && ! privacy-os-netctl apps | grep -E "dbus.service|systemd-logind.service" | grep -q kept'
    # The file may hold more than is in force (a save can fail). After a restart of the
    # service — not of the computer — what the service resumed is what counts.
    python3 -P - <<'PY'
import json
path = "/var/lib/privacy-os/permissions.json"
saved = json.load(open(path))
saved["permissions"]["unit:polkit.service"] = "local"
open(path, "w").write(json.dumps(saved))
PY
    systemctl restart "$SERVICE"
    check "after a restart of the service its own state counts: what only the file held is not taken up, and is gone from it" wait_for 15 sh -c '
        privacy-os-netctl status | grep -Eq "permissions after restart +kept" \
            && privacy-os-netctl apps | grep -Eq "^local +unit:systemd-journald.service" \
            && ! privacy-os-netctl apps | grep -Eq "^local +unit:polkit.service" \
            && ! grep -q polkit.service /var/lib/privacy-os/permissions.json \
            && grep -q systemd-journald.service /var/lib/privacy-os/permissions.json'
    check "the service never logged a traceback" no_traceback
}

production_after_boot() {
    check "after a real boot the default deny was loaded" sh -c '[ "$(systemctl show privacy-os-firewall.service -p Result --value)" = success ] && systemctl is-active --quiet privacy-os-firewall.service'
    check "it was loaded before the network came up" sh -c '
        f=$(systemctl show privacy-os-firewall.service -p ExecMainExitTimestampMonotonic --value)
        n=$(systemctl show NetworkManager.service -p ExecMainStartTimestampMonotonic --value)
        [ -n "$f" ] && [ "$f" -gt 0 ] && [ "$f" -lt "$n" ]'
    check "the service starts by itself" wait_for 20 systemctl is-active --quiet "$SERVICE"
    check "and enforces Local Network Only without anyone asking" wait_for 10 is mode local
    check "verified in the kernel" is table_mode local
    check "the permission kept from before the restart is on record again, and no other" sh -c '
        privacy-os-netctl apps | grep -Eq "^local +unit:systemd-journald.service" \
            && ! privacy-os-netctl apps | grep -E "dbus.service|systemd-logind.service" | grep -q "^local"'
    check "it was taken up before the mode was enforced" sh -c "
        journalctl -u $SERVICE -b --no-pager | awk '/kept from before the restart/ {k=NR} /enforcing: local/ {e=NR} END {exit !(k && e && k < e)}'"
    check "and it is in the rules the kernel holds" sh -c 'nft list table inet privacyos | grep -q "systemd-journald.service"'
    python3 -P -m privacyos.check --network --probe >/root/check.log 2>&1
    check "the probe passes after the boot" grep -q "PASS  *IPv4 enforcement" /root/check.log
    ./install.sh --rollback --yes >/root/rollback.log 2>&1
    check "rollback of the production profile finishes" test $? -eq 0
    check "nothing is enforced and nothing is installed afterwards" sh -c '! nft list tables | grep -q privacyos && [ ! -e /usr/lib/privacy-os/lib ] && [ ! -e /etc/privacy-os/profile ]'
    check "the permissions it kept are gone with it" sh -c '[ -z "$(ls /var/lib/privacy-os/permissions.json* 2>/dev/null)" ]'
    check "the default deny is not left enabled" sh -c '! systemctl is-enabled --quiet privacy-os-firewall.service 2>/dev/null'
    check "hardening is reverted" sh -c '[ "$(systemctl is-enabled motd-news.timer 2>/dev/null)" != masked ]'
    dirs > /root/dirs.end
    check "every directory from before the installation is still there, unchanged" same_dirs /root/dirs.before /root/dirs.end
}

# The development profile made to come up with everything blocked: what its owner asked for
# on the machine this is developed on ("on restart everything should be blocked until
# explicitly given permission"). One command: sudo ./install.sh --enforce-from-boot.
enforcing_prepare() {
    ./install.sh --network --yes >/root/install.log 2>&1
    check "the development profile is installed and enforces nothing, as that machine is now" sh -c '[ "$(cat /etc/privacy-os/profile)" = development ] && [ "$(privacy-os-netctl status | awk "\$1==\"mode\"{print \$2}")" = none ]'
    check "the default deny before the network is not enabled" sh -c '! systemctl is-enabled --quiet privacy-os-firewall.service'
    # The administrator's own file, with a comment: nothing of this may touch it.
    printf '# mine\nmonitoring:\n  retention_days: 7\n' > /etc/privacy-os/local.yaml
    chmod 600 /etc/privacy-os/local.yaml
    cp -p /etc/privacy-os/local.yaml /root/local.yaml.mine
    systemctl restart "$SERVICE"

    ./install.sh --enforce-from-boot --dry-run >/root/dry.log 2>&1
    check "the dry run says what would be kept online and what would be enforced, and changes nothing" sh -c '
        grep -q "pos-rehearsal-prepare.service" /root/dry.log && grep -q "enable privacy-os-firewall.service" /root/dry.log \
            && grep -q "then enforces Controlled Internet at once" /root/dry.log \
            && [ ! -e /etc/privacy-os/installer.yaml ] && [ "$(privacy-os-netctl status | awk "\$1==\"mode\"{print \$2}")" = none ] \
            && privacy-os-netctl status | grep -Eq "permissions on record +0 "'
    privacy-os-netctl mode local >/dev/null 2>&1
    ./install.sh --enforce-from-boot --yes >/root/refused.log 2>&1
    check "with another mode in force it stops before changing anything" sh -c "[ $? -ne 0 ]"' && grep -q "Nothing was changed" /root/refused.log && [ ! -e /etc/privacy-os/installer.yaml ] && ! systemctl is-enabled --quiet privacy-os-firewall.service'
    privacy-os-netctl off >/dev/null 2>&1
    wait_for 5 is mode none

    ./install.sh --enforce-from-boot --yes >/root/enforce.log 2>&1
    check "the one command finishes" test $? -eq 0
    check "it gave what it was started from a permission before anything was enforced" grep -q "has internet access on record: unit:pos-rehearsal-prepare.service" /root/enforce.log
    check "it says what is enforced, and that what it was started from stays online" sh -c 'grep -q "enforces: mode controlled, enforced: yes" /root/enforce.log && grep -q "it stays online" /root/enforce.log && ! grep -q "NOT in the rules" /root/enforce.log'
    check "Controlled Internet is enforced from that moment" wait_for 10 sh -c '[ "$(privacy-os-netctl status | awk "\$1==\"mode\"{print \$2}")" = controlled ] && [ "$(privacy-os-netctl status | awk "\$1==\"enforced\"{print \$2}")" = yes ]'
    check "what it was started from is in the rules the kernel holds" sh -c 'nft list table inet privacyos | grep -q "pos-rehearsal-prepare.service"'
    check "the setting is in a file of the installer's own, and the administrator's is as it was" sh -c 'grep -q "boot_mode: controlled" /etc/privacy-os/installer.yaml && cmp -s /etc/privacy-os/local.yaml /root/local.yaml.mine && [ "$(stat -c %a /etc/privacy-os/local.yaml)" = 600 ]'
    check "the service was restarted once, and was enforcing from its first moment with the permission" sh -c '
        [ "$(grep -c "privacy-os-netpolicy.service is running" /root/enforce.log)" = 1 ] \
            && journalctl -u privacy-os-netpolicy.service -b --no-pager | tail -4 | grep -q "enforcing: controlled"'
    # 0.4.0-alpha.9: radios off at every start of the computer, and no network joined with
    # the adapter's own address — set up by the same command, and neither takes anything
    # away from the session it is run in.
    check "the setting has every radio off at the start of the computer" sh -c 'grep -q "radios_at_boot:" /etc/privacy-os/installer.yaml && grep -q "all: off" /etc/privacy-os/installer.yaml'
    check "the set-up itself touched no radio and holds none off: that is for the start of the computer" sh -c '! journalctl -u privacy-os-netpolicy.service -b --no-pager | grep -Eq "radios switched off at start|radios are left alone from here on|on again at start"'
    check "it says both before it asks" sh -c 'grep -q "every radio is switched off" /root/enforce.log && grep -q "unless a MAC address policy is set already, networks are joined with a randomised MAC" /root/enforce.log'
    check "the MAC address policy was set through the service, as the configuration has it" sh -c 'grep -q "randomised address from now on (Wi-Fi: per-connection, Ethernet: per-boot, scanning: on)" /root/enforce.log && python3 -P -c "
import sys
from privacyos import macpolicy
found = macpolicy.parse(open(\"/etc/NetworkManager/conf.d/99-privacy-os-mac.conf\").read())
sys.exit(0 if (found[\"wifi\"], found[\"ethernet\"], found[\"scan\"]) == (\"per-connection\", \"per-boot\", True) else 1)"'
    check "strict mode is enforced, and what was up at that moment is left as it is" sh -c 'privacy-os-netctl mac | grep -Eq "strict mode +on" && journalctl -u privacy-os-netpolicy.service -b --no-pager | grep -q "strict mode for MAC addresses.*what is up now is left as it is"'
    check "nothing is on trial: a mode enforced at start is final" sh -c '! privacy-os-netctl status | grep -q UNCONFIRMED'
    check "the default deny before the network is enabled for the next boot" systemctl is-enabled --quiet privacy-os-firewall.service
    python3 -P -m privacyos.check --network --probe >/root/check.log 2>&1
    check "what has no permission is blocked (the probe)" grep -q "PASS  *IPv4 enforcement" /root/check.log
    check "nothing about permissions was written to disk: keeping them is off" sh -c '[ -z "$(ls /var/lib/privacy-os/permissions.json* 2>/dev/null)" ] && privacy-os-netctl status | grep -Eq "permissions after restart +all end"'
    ./install.sh --enforce-from-boot --yes >/root/enforce-again.log 2>&1
    check "run again it finishes and leaves the mode enforced and the administrator's file alone" sh -c "[ $? -eq 0 ]"' && cmp -s /etc/privacy-os/local.yaml /root/local.yaml.mine && [ "$(privacy-os-netctl status | awk "\$1==\"mode\"{print \$2}")" = controlled ]'

    # ── "if nothing answers": the recovery tool, on a computer that enforces at every start ──
    # Found by an independent read before the first real run: it removed the rules and the
    # service, started again, enforced the start mode at once — without a single permission.
    /usr/lib/privacy-os/privacy-os-rollback >/root/recover.log 2>&1
    check "the recovery tool finishes and says what the service will do" sh -c "[ $? -eq 0 ]"' && grep -q "nothing is enforced until" /root/recover.log'
    check "the service is running again" wait_for 10 systemctl is-active --quiet "$SERVICE"
    check "and enforces nothing: the network is back" wait_for 10 is mode none
    check "no rule of ours is in the kernel" sh -c '! nft list tables | grep -q privacyos'
    check "with nothing enforced there is no table that could block or record anything" sh -c '[ "$(privacy-os-netctl status | awk "\$1==\"firewall\"{print \$2}")" = inactive ] && [ "$(privacy-os-netctl status | awk "\$1==\"enforced\"{print \$2}")" = no ]'
    check "the status says why, and until when" sh -c 'privacy-os-netctl status | grep -q "recovery tool" && privacy-os-netctl status | grep -q "restarts"'
    systemctl restart "$SERVICE"
    check "a restart of the service alone does not put the mode back" sh -c 'sleep 3; [ "$(privacy-os-netctl status | awk "\$1==\"mode\"{print \$2}")" = none ] && ! nft list tables | grep -q privacyos'
    check "the setting and the default deny before the network are as they were: the next start of the computer enforces" sh -c 'grep -q "boot_mode: controlled" /etc/privacy-os/installer.yaml && systemctl is-enabled --quiet privacy-os-firewall.service'
    privacy-os-netctl mode controlled >/dev/null 2>&1
    privacy-os-netctl confirm >/dev/null 2>&1
    check "a mode chosen afterwards is enforced, and the word the tool left is gone" sh -c '[ "$(privacy-os-netctl status | awk "\$1==\"enforced\"{print \$2}")" = yes ] && [ ! -e /run/privacy-os/recovered ] && ! privacy-os-netctl status | grep -q "recovery tool"'
    /usr/lib/privacy-os/privacy-os-rollback >/root/recover-again.log 2>&1
    check "used once more before the restart of the computer, it leaves its word again" sh -c 'sleep 2; [ -f /run/privacy-os/recovered ] && [ "$(stat -c "%a %U" /run/privacy-os/recovered)" = "600 root" ]'
    check "the service never logged a traceback" no_traceback
}

enforcing_after_boot() {
    # The start of the computer, as the real unit sees it: the rules loaded before the network
    # are what tells it from a restart of the service.
    check "at the start of the computer strict mode leaves nothing alone as being from before" wait_for 20 sh -c 'journalctl -u privacy-os-netpolicy.service -b --no-pager | grep "strict mode for MAC addresses" | grep -qv "left as it is"'
    # A container sees the machine's kill switches (sysfs) and cannot move them (no
    # /dev/rfkill): where the machine has a radio on, this is the hold failing as it should —
    # said once, never called switched off, and in the status. Elsewhere it just ends.
    check "the radio hold of the start ran and ended" wait_for 45 sh -c 'journalctl -u privacy-os-netpolicy.service -b --no-pager | grep -q "radios are left alone from here on"'
    if journalctl -u privacy-os-netpolicy.service -b --no-pager | grep -q "could not switch off"; then
        check "a radio it cannot switch off is said once for each, not every second" sh -c '
            [ "$(journalctl -u privacy-os-netpolicy.service -b --no-pager | grep "could not switch off" | sed "s/.*could not/could not/" | sort | uniq -d | wc -l)" = 0 ]'
        check "and is never called switched off" sh -c '! journalctl -u privacy-os-netpolicy.service -b --no-pager | grep -Eq "switched off again|switched off once more|radios switched off at start"'
        if journalctl -u privacy-os-netpolicy.service -b --no-pager | grep -q "still on at the end of the hold"; then
            check "the status says which radio is still on" sh -c 'privacy-os-netctl status | grep -q "could not be switched off when the computer started"'
        fi
    else
        check "nothing was said about a radio that is not there" sh -c '! journalctl -u privacy-os-netpolicy.service -b --no-pager | grep -Eq "radios switched off at start|on again at start"'
    fi
    check "the word the recovery tool left before the restart of the computer is gone with it" sh -c '[ ! -e /run/privacy-os/recovered ]'
    check "after a real boot the default deny was loaded" sh -c '[ "$(systemctl show privacy-os-firewall.service -p Result --value)" = success ] && systemctl is-active --quiet privacy-os-firewall.service'
    check "it was loaded before the network came up" sh -c '
        f=$(systemctl show privacy-os-firewall.service -p ExecMainExitTimestampMonotonic --value)
        n=$(systemctl show NetworkManager.service -p ExecMainStartTimestampMonotonic --value)
        [ -n "$f" ] && [ "$f" -gt 0 ] && [ "$f" -lt "$n" ]'
    check "the service starts by itself" wait_for 20 systemctl is-active --quiet "$SERVICE"
    check "and enforces Controlled Internet without anyone asking" wait_for 10 is mode controlled
    check "verified in the kernel" is table_mode controlled
    check "no permission came back with the restart: everything is blocked until one is given" sh -c '
        privacy-os-netctl status | grep -Eq "authorised applications +0" \
            && ! nft list table inet privacyos | grep -q "pos-rehearsal" \
            && ! privacy-os-netctl apps | grep -Eq "^(internet|local|vpn) " \
            && [ -z "$(ls /var/lib/privacy-os/permissions.json* 2>/dev/null)" ]'
    python3 -P -m privacyos.check --network --probe >/root/check.log 2>&1
    check "the probe passes after the boot" grep -q "PASS  *IPv4 enforcement" /root/check.log
    privacy-os-netctl grant unit:systemd-journald.service internet >/dev/null 2>&1
    check "a permission given now opens exactly that" sh -c 'privacy-os-netctl status | grep -Eq "authorised applications +1" && nft list table inet privacyos | grep -q systemd-journald.service'

    # What its owner does next on such a machine: an update, while the mode enforced from the
    # start is in force and a permission is held. It must take neither away, nor what makes
    # the next start enforce again — and it is not a start of the computer.
    cp /etc/privacy-os/installer.yaml /root/installer.yaml.before
    ./update.sh --yes >/root/update-enforcing.log 2>&1
    check "an update on a machine that enforces from its start finishes" test $? -eq 0
    check "the mode is still enforced after it, and the permission is still held" wait_for 12 sh -c '
        [ "$(privacy-os-netctl status | awk "\$1==\"mode\"{print \$2}")" = controlled ] \
            && [ "$(privacy-os-netctl status | awk "\$1==\"enforced\"{print \$2}")" = yes ] \
            && privacy-os-netctl status | grep -Eq "authorised applications +1" \
            && nft list table inet privacyos | grep -q systemd-journald.service'
    check "what makes the next start enforce again is as it was" sh -c 'cmp -s /etc/privacy-os/installer.yaml /root/installer.yaml.before && systemctl is-enabled --quiet privacy-os-firewall.service'
    check "the update switched no radio off: that is for the start of the computer" sh -c '[ "$(journalctl -u privacy-os-netpolicy.service -b --no-pager | grep -c "radios are left alone from here on")" = 1 ]'
    check "the rules guard the resolver, and the helper of the Restrict switch is installed" sh -c 'nft list chain inet privacyos resolver | grep -q drop && [ -x /usr/lib/privacy-os/privacy-os-harden ] && privacy-os-netctl status >/dev/null'
    # What matters to the session the update is run from: something that holds a permission
    # still gets its names looked up afterwards, and something that holds none does not.
    if systemctl is-active --quiet systemd-resolved; then
        privacy-os-netctl grant unit:pos-after-update.service internet >/dev/null 2>&1
        systemd-run --quiet --wait --collect --unit pos-after-update sh -c "sleep 1; python3 -I /opt/privacy-os/tests/container/ask.py; echo \"asked: \$?\" > /run/pos-asked-after"
        check "after the update, what holds a permission gets a name looked up" grep -q "asked: 0" /run/pos-asked-after
        systemd-run --quiet --wait --collect --unit pos-after-update-denied sh -c "python3 -I /opt/privacy-os/tests/container/ask.py; echo \"asked: \$?\" > /run/pos-asked-after-denied"
        check "and what holds none is refused" grep -q "asked: 3" /run/pos-asked-after-denied
        privacy-os-netctl block unit:pos-after-update.service >/dev/null 2>&1
    else
        flunk "the resolver is not running in this container: the lookups after the update were not tried"
    fi

    # The way back to starting with nothing enforced.
    restarts=$(systemctl show "$SERVICE" -p ExecMainStartTimestampMonotonic --value)
    ./install.sh --start-open --yes >/root/open.log 2>&1
    check "the way back finishes, and the mode in force stays until it is switched off" sh -c "[ $? -eq 0 ]"' && [ "$(privacy-os-netctl status | awk "\$1==\"mode\"{print \$2}")" = controlled ] && grep -q "privacy-os-netctl off" /root/open.log'
    check "it did not restart the service" sh -c "[ \"\$(systemctl show $SERVICE -p ExecMainStartTimestampMonotonic --value)\" = \"$restarts\" ]"
    check "the setting is gone and the default deny is no longer enabled for the next boot" sh -c '[ ! -e /etc/privacy-os/installer.yaml ] && ! systemctl is-enabled --quiet privacy-os-firewall.service'
    privacy-os-netctl off >/dev/null 2>&1
    check "and enforcement can be switched off" wait_for 5 is mode none
    ./install.sh --rollback --yes >/root/rollback.log 2>&1
    check "rollback finishes and leaves nothing enforced or installed" sh -c '! nft list tables | grep -q privacyos && [ ! -e /usr/lib/privacy-os/lib ] && [ ! -e /etc/privacy-os/profile ]'
    check "the administrator's own file is still there and as it was: nothing of ours touches it" cmp -s /etc/privacy-os/local.yaml /root/local.yaml.mine
    check "the service never logged a traceback" no_traceback
}

# ── MAC address randomisation through the service, against a real NetworkManager ──
# A pair of virtual Ethernet interfaces stands in for an adapter: NetworkManager's
# "type:ethernet" matches it (tried), so the Ethernet policy decides its address.
addresses() {
    local file=/etc/NetworkManager/conf.d/99-privacy-os-mac.conf own a1 a2 a3 active nm_pid
    address() { cat /sys/class/net/vm0/address; }
    active()  { busctl get-property org.freedesktop.NetworkManager "$(busctl call org.freedesktop.NetworkManager /org/freedesktop/NetworkManager org.freedesktop.NetworkManager GetDeviceByIpIface s vm0 | cut -d'"' -f2)" org.freedesktop.NetworkManager.Device ActiveConnection | cut -d'"' -f2; }
    connected() { nmcli -g GENERAL.STATE device show vm0 2>/dev/null | grep -q '^100'; }
    untouched() { [ "$(address)" = "$1" ] && [ "$(active)" = "$2" ] && connected; }     # ADDRESS ACTIVE-CONNECTION
    unchanged() { [ "$(active)" = "$1" ] && [ "$(token vm0)" = "$2" ]; }                # ACTIVE-CONNECTION TOKEN
    theirs_untouched() { sleep 2; [ "$(address)" = "$1" ] && [ "$(active)" = "$2" ] && [ "$(token vm0)" != "$3" ]; }
    local_unicast() { python3 -c 'import sys; first = int(sys.argv[1].split(":")[0], 16); sys.exit(0 if first & 2 and not first & 1 else 1)' "$1"; }
    policy() { python3 -P -c 'import sys
from privacyos import macpolicy
found = macpolicy.parse(open(sys.argv[1]).read())
print(found["wifi"], found["ethernet"], "scan" if found["scan"] else "noscan", ",".join(sorted(found["generations"])) or "-")' "$file"; }
    token() { python3 -P -c 'import sys
from privacyos import macpolicy
print(macpolicy.parse(open(sys.argv[1]).read())["generations"].get(sys.argv[2], ("", "none"))[1])' "$file" "$1"; }
    note() { privacy-os-netctl status 2>/dev/null | sed -n 's/^  note  *//p'; }

    ./install.sh --network --yes >/root/install.log 2>&1
    check "the installer finishes" test $? -eq 0
    check "the service offers MAC randomisation and starts without a policy of its own" sh -c 'privacy-os-netctl status | grep -Eq "MAC address policy +Wi-Fi off, Ethernet off, scanning not randomised"'
    check "the one place outside its own directories the unit may write is NetworkManager's" sh -c "systemctl show $SERVICE -p ReadWritePaths --value | grep -q '/etc/NetworkManager/conf.d' && [ \"\$(systemctl show $SERVICE -p ProtectSystem --value)\" = strict ]"

    ip link add vm0 type veth peer name vm1 && ip link set vm1 up
    # Getting NetworkManager in this image to manage the pair takes three things, in this
    # order (tried; none of it is about the product). It manages nothing but Wi-Fi until it
    # has read its configuration once more: the file that lifts that
    # (/run/NetworkManager/conf.d/10-globally-managed-devices.conf) may appear after it has
    # started. A virtual Ethernet pair is managed only on request. And the request takes
    # effect at a reading of the configuration that finds something changed — here a file
    # of the rehearsal's own that says nothing about addresses.
    nmcli general reload conf >/dev/null 2>&1
    nmcli device set vm0 managed yes >/dev/null 2>&1
    nmcli connection add type ethernet ifname vm0 con-name rehearse ipv4.method manual ipv4.addresses 10.9.9.1/24 ipv6.method disabled autoconnect no >/dev/null 2>&1
    printf '[connection-rehearsal]\nmatch-device=interface-name:no-such-interface\nconnection.mdns=0\n' > /etc/NetworkManager/conf.d/00-rehearsal.conf
    nmcli general reload conf >/dev/null 2>&1
    check "a managed Ethernet interface is connected by NetworkManager" wait_for 15 sh -c 'nmcli connection up rehearse >/dev/null 2>&1'
    own=$(address)
    nm_pid=$(systemctl show NetworkManager -p MainPID --value)
    active=$(active)

    # ── the policy ──
    privacy-os-netctl mac set --wifi per-connection --ethernet random --scan on >/root/mac-set.log 2>&1
    check "a policy set from the command line is accepted" test $? -eq 0
    check "it is the file NetworkManager reads: root's, readable by all, and nothing else new in that directory" sh -c "[ \"\$(stat -c '%a %U %G' $file)\" = '644 root root' ] && [ -z \"\$(ls -A /etc/NetworkManager/conf.d | grep -v -e '^99-privacy-os-mac.conf\$' -e '^default-wifi-powersave-on.conf\$' -e '^00-rehearsal.conf\$')\" ]"
    check "it reads back as what was asked for" is policy "per-connection random scan -"
    check "it is part of what NetworkManager's configuration comes to, and NetworkManager was not restarted" sh -c "NetworkManager --print-config | grep -q 'ethernet.cloned-mac-address=random' && [ \"\$(systemctl show NetworkManager -p MainPID --value)\" = $nm_pid ]"
    check "nothing was reconnected for it: the same active connection, the same address" untouched "$own" "$active"
    check "and the command said so" grep -q "nothing was reconnected" /root/mac-set.log
    check "the status carries the policy" sh -c 'privacy-os-netctl status | grep -Eq "MAC address policy +Wi-Fi per-connection, Ethernet random, scanning randomised"'

    # ── a new address, where addresses are drawn ──
    privacy-os-netctl mac new vm0 >/root/mac-new.log 2>&1
    check "a new address is asked for, and the answer says what was asked — not that it has one" sh -c "[ $? -eq 0 ]"' && grep -q "vm0 is being reconnected to take a new address" /root/mac-new.log && ! grep -q "has a new address" /root/mac-new.log'
    check "the interface has another address" wait_for 10 sh -c "[ \"\$(cat /sys/class/net/vm0/address)\" != $own ]"
    a1=$(address)
    check "a locally administered one, for one host" local_unicast "$a1"
    check "it is connected again, with the same saved connection and its address" wait_for 10 sh -c 'nmcli -g GENERAL.STATE,GENERAL.CONNECTION device show vm0 | tr "\n" " " | grep -q "^100.*rehearse" && ip -4 addr show vm0 | grep -q 10.9.9.1'
    check "no number was written for it: the policy draws addresses anyway" is policy "per-connection random scan -"

    # ── where addresses are derived: stable, until a new one is asked for ──
    privacy-os-netctl mac set --ethernet per-connection >/dev/null 2>&1
    nmcli connection up rehearse >/dev/null 2>&1; a1=$(address)
    nmcli connection up rehearse >/dev/null 2>&1
    check "under a stable policy the address stays the same from one connection to the next" sh -c "[ \"\$(cat /sys/class/net/vm0/address)\" = $a1 ] && [ $a1 != $own ]"
    privacy-os-netctl mac new vm0 >/dev/null 2>&1
    check "asked for, it changes" wait_for 10 sh -c "[ \"\$(cat /sys/class/net/vm0/address)\" != $a1 ]"
    a2=$(address)
    check "the interface has a token of its own in the file" is policy "per-connection per-connection scan vm0"
    t2=$(token vm0)
    wait_for 10 connected
    nmcli connection up rehearse >/dev/null 2>&1
    check "and the new address is the stable one from then on" sh -c "[ \"\$(cat /sys/class/net/vm0/address)\" = $a2 ]"
    privacy-os-netctl mac new vm0 >/dev/null 2>&1
    check "asked again, it is a third address, not the first one back" wait_for 10 sh -c "a=\$(cat /sys/class/net/vm0/address); [ \"\$a\" != $a2 ] && [ \"\$a\" != $a1 ]"
    a3=$(address)
    t3=$(token vm0)
    check "and another token, drawn anew: sixteen hexadecimal digits each" sh -c "[ $t3 != $t2 ] && echo $t2 $t3 | grep -Eq '^[0-9a-f]{16} [0-9a-f]{16}\$'"
    privacy-os-netctl mac set --ethernet per-boot >/dev/null 2>&1
    check "a change of policy keeps the token" sh -c "[ \"\$(python3 -P -c 'import sys; from privacyos import macpolicy; print(macpolicy.parse(open(sys.argv[1]).read())[\"generations\"][\"vm0\"][1])' $file)\" = $t3 ]"
    privacy-os-netctl mac set --ethernet random >/dev/null 2>&1
    privacy-os-netctl mac set --ethernet per-connection >/dev/null 2>&1
    wait_for 10 connected
    nmcli connection up rehearse >/dev/null 2>&1
    check "and back under the stable policy the address is the last one given, not an earlier one" sh -c "[ \"\$(cat /sys/class/net/vm0/address)\" = $a3 ]"

    # ── what it must leave alone ──
    nmcli connection modify rehearse ethernet.cloned-mac-address permanent >/dev/null 2>&1
    nmcli connection up rehearse >/dev/null 2>&1
    wait_for 10 connected
    active=$(active)
    privacy-os-netctl mac new vm0 >/root/mac-own.log 2>&1
    check "a saved connection that sets its own address is refused with that reason" sh -c "[ $? -eq 1 ]"' && grep -q "rehearse.*sets its own address (permanent)" /root/mac-own.log'
    check "and is not reconnected for nothing, nor given another token" unchanged "$active" "$t3"
    nmcli connection modify rehearse ethernet.cloned-mac-address "" >/dev/null 2>&1
    nmcli connection up rehearse >/dev/null 2>&1
    wait_for 10 connected
    nmcli device set vm0 managed no >/dev/null 2>&1
    a1=$(address)
    privacy-os-netctl mac new vm0 >/root/mac-unmanaged.log 2>&1
    check "an interface NetworkManager does not manage is refused and left exactly as it is" sh -c "[ $? -eq 1 ]"" && grep -q 'not managed by NetworkManager' /root/mac-unmanaged.log && [ \"\$(cat /sys/class/net/vm0/address)\" = $a1 ] && ip link show vm0 | grep -q 'state UP\\|LOWER_UP'"
    nmcli device set vm0 managed yes >/dev/null 2>&1
    wait_for 10 sh -c 'nmcli connection up rehearse >/dev/null 2>&1'
    privacy-os-netctl mac new lo >/root/mac-lo.log 2>&1
    check "the loopback interface is none this can be asked about" sh -c "[ $? -eq 1 ]"' && grep -q "No such network interface" /root/mac-lo.log'
    privacy-os-netctl mac set --ethernet off >/dev/null 2>&1
    privacy-os-netctl mac new vm0 >/root/mac-off.log 2>&1
    check "with the policy off for its kind a new address is refused" sh -c "[ $? -eq 1 ]"' && grep -q "off for Ethernet" /root/mac-off.log'
    wait_for 10 connected
    nmcli connection up rehearse >/dev/null 2>&1
    check "and connecting again gives the interface its own address back" sh -c "[ \"\$(cat /sys/class/net/vm0/address)\" = $own ]"

    # ── found by two independent reads ──
    privacy-os-netctl mac set --ethernet per-connection >/dev/null 2>&1
    wait_for 10 sh -c 'nmcli connection up rehearse >/dev/null 2>&1'
    wait_for 10 connected
    a1=$(address); t2=$(token vm0)
    # Nothing later by itself: a first rework looked again after 40 seconds and, if the
    # interface was not back, put the old address back and connected it once more — also
    # after its user had disconnected it. Here its other end is taken down right after
    # the request and it is disconnected by hand; a minute later nothing has been done.
    privacy-os-netctl mac new vm0 >/dev/null 2>&1
    t3=$(token vm0)
    ip link set vm1 down
    nmcli device disconnect vm0 >/dev/null 2>&1
    sleep 50
    check "a minute after a request the service has done nothing more: the token stays, nothing was connected" sh -c "[ \"\$(python3 -P -c 'import sys; from privacyos import macpolicy; print(macpolicy.parse(open(sys.argv[1]).read())[\"generations\"][\"vm0\"][1])' $file)\" = $t3 ] && [ $t3 != $t2 ] && nmcli -g GENERAL.STATE device show vm0 | grep -Eq '^(20|30) ' && [ -z \"\$(privacy-os-netctl status | sed -n 's/^  note  *//p')\" ]"
    ip link set vm1 up
    wait_for 15 sh -c 'nmcli connection up rehearse >/dev/null 2>&1'
    wait_for 10 connected
    a1=$(address)

    # A connection only its user can make is not for the service (root) to connect.
    nmcli connection modify rehearse connection.permissions user:tester >/dev/null 2>&1
    wait_for 10 connected
    active=$(active); t2=$(token vm0)
    privacy-os-netctl mac new vm0 >/root/mac-theirs.log 2>&1
    check "a connection of one user's alone gets its token, and the user is told to reconnect it" sh -c "[ $? -eq 0 ]"' && grep -q "can only be connected by its user" /root/mac-theirs.log && grep -qi "disconnect and connect it yourself" /root/mac-theirs.log'
    check "it is not reconnected by the service: same address, same active connection, another token" theirs_untouched "$a1" "$active" "$t2"
    nmcli connection modify rehearse connection.permissions "" >/dev/null 2>&1
    wait_for 15 sh -c 'nmcli connection up rehearse >/dev/null 2>&1'
    wait_for 10 connected
    a1=$(address)

    # An adapter NetworkManager's own configuration exempts from address changes: refused,
    # not reconnected for nothing.
    printf '[device-exempt]\nmatch-device=interface-name:vm0\nwifi.scan-rand-mac-address=no\n' > /etc/NetworkManager/conf.d/50-exempt.conf
    active=$(active)
    privacy-os-netctl mac new vm0 >/root/mac-exempt.log 2>&1
    check "an interface the configuration exempts from address changes is refused with that reason" sh -c "[ $? -eq 1 ]"' && grep -q "exempts vm0 from address changes" /root/mac-exempt.log'
    check "and is not reconnected" untouched "$a1" "$active"
    rm -f /etc/NetworkManager/conf.d/50-exempt.conf

    # (An interface that something else configured and NetworkManager merely lists — "connected
    # (externally)", as Docker's bridges are on a desktop — cannot be had here: this
    # NetworkManager, without udev, leaves such an interface unmanaged. That refusal is tested
    # in tests/test_mac_control.py and tests/test_mac_engine.py, with the flag as it was read
    # from a desktop's NetworkManager for docker0 and lo.)

    # ── a file somebody edited ──
    cp -p "$file" /root/mac.conf.ours
    printf '\n[connection-mine]\nipv6.ip6-privacy=2\n' >> "$file"
    cp -p "$file" /root/mac.conf.edited
    privacy-os-netctl mac set --wifi random --ethernet random --scan on >/root/mac-edited.log 2>&1
    check "a file changed by hand is not replaced, and the reason is given" sh -c "[ $? -eq 1 ]"' && grep -q "by hand" /root/mac-edited.log && cmp -s /etc/NetworkManager/conf.d/99-privacy-os-mac.conf /root/mac.conf.edited'
    check "its policy is shown as not known, never as on" sh -c 'privacy-os-netctl status | grep -Eq "MAC address policy +not known"'
    cp -p /root/mac.conf.ours "$file"

    # ── NetworkManager not running ──
    systemctl stop NetworkManager
    privacy-os-netctl mac set --ethernet random >/root/mac-stopped.log 2>&1
    check "with NetworkManager stopped the policy is written and that is said" sh -c "[ $? -eq 0 ]"' && grep -q "NetworkManager is not running" /root/mac-stopped.log'
    check "asking did not start it" sh -c '! systemctl is-active --quiet NetworkManager'
    systemctl start NetworkManager
    check "started, it has the policy" wait_for 15 sh -c 'NetworkManager --print-config | grep -q "ethernet.cloned-mac-address=random"'

    # ── the installer's own way writes the same file, and takes its own back ──
    privacy-os-netctl mac set --wifi per-connection --ethernet per-connection --scan on >/dev/null 2>&1
    token vm0 > /root/token.before
    ./install.sh --privacy --only mac-randomization --yes >/root/harden-mac.log 2>&1
    check "the hardening component applies over a policy set through the service" test $? -eq 0
    check "it writes the configured policy and keeps the token an interface was given" sh -c "[ \"\$(python3 -P -c 'import sys; from privacyos import macpolicy; found = macpolicy.parse(open(sys.argv[1]).read()); print(found[\"wifi\"], found[\"ethernet\"], found[\"generations\"][\"vm0\"][1])' $file)\" = \"per-connection per-boot \$(cat /root/token.before)\" ]"
    privacy-os-netctl mac set --ethernet random >/dev/null 2>&1
    ./install.sh --privacy --only mac-randomization --yes >/root/harden-mac-again.log 2>&1
    check "applied again after the policy was changed through the service, it leaves that policy and says so" sh -c 'grep -q "changed since" /root/harden-mac-again.log'" && [ \"\$(python3 -P -c 'import sys; from privacyos import macpolicy; print(macpolicy.parse(open(sys.argv[1]).read())[\"ethernet\"])' $file)\" = random ]"
    ./install.sh --privacy --revert --only mac-randomization --yes >>/root/harden-mac.log 2>&1
    check "reverting it does not take that policy away either" sh -c "grep -q 'changed since' /root/harden-mac.log && [ \"\$(python3 -P -c 'import sys; from privacyos import macpolicy; print(macpolicy.parse(open(sys.argv[1]).read())[\"ethernet\"])' $file)\" = random ]"

    # Strict mode (0.4.0-alpha.9), against a real NetworkManager: it is on, it has heard
    # every connection of this phase come up and looked at each — and disconnected none.
    # (A virtual adapter has no address of its own for NetworkManager to fall back to, so
    # the disconnecting itself cannot be staged here: that is in the unit tests, against a
    # stand-in.)
    check "strict mode is enforced by the running service" sh -c 'privacy-os-netctl mac | grep -Eq "strict mode +on"'
    check "it disconnected nothing here, and said nothing of the kind" sh -c '! journalctl -u privacy-os-netpolicy.service --no-pager | grep -Eq "was disconnected at|own address at" && ! privacy-os-netctl status | grep -q "was disconnected"'
    check "the service never logged a traceback" no_traceback

    # ── the way back ──
    ./install.sh --rollback --yes >/root/rollback.log 2>&1
    check "rollback finishes" test $? -eq 0
    check "the policy set through the service is gone, and NetworkManager no longer has it" sh -c "[ ! -e $file ]"' && ! NetworkManager --print-config | grep -q "privacy-os"'
    check "NetworkManager was not restarted by any of it" sh -c 'systemctl is-active --quiet NetworkManager'
}

desktop() {
    # No GNOME Shell in here: the installer's desktop branch refuses, rightly. What is
    # rehearsed is the part that writes under /usr and /etc on a real system tree.
    dirs > /root/dirs.before
    python3 -P tools/build.py --out /root/build >/root/build.log 2>&1
    check "the theme, icons, wallpapers and extension build as root" test $? -eq 0
    python3 -P -m privacyos.system_desktop stage --build /root/build >/root/stage.log 2>&1
    check "the system-wide desktop installs" test $? -eq 0
    check "dconf accepts the defaults" dconf update
    dirs > /root/dirs.after
    check "no directory that existed before has other permissions or owners now" same_dirs /root/dirs.before /root/dirs.after
    check "what it created is world-readable" sh -c '[ "$(stat -c %a /usr/lib/privacy-os-desktop)" = 755 ] && [ "$(stat -c %a /etc/dconf/db/privacy-os.d)" = 755 ]'
    check "a new user gets the defaults" sh -c 'su - tester -c "dbus-run-session gsettings get org.gnome.desktop.interface color-scheme" 2>/dev/null | grep -q prefer-dark'
    python3 -P -m privacyos.system_desktop remove >/root/remove.log 2>&1
    dconf update
    check "it is removed again" test ! -e /usr/lib/privacy-os-desktop
    dirs > /root/dirs.end
    check "and the directories are exactly as before: none changed, none left behind" sh -c 'cmp -s /root/dirs.before /root/dirs.end'
}

upgrade() {
    # The earlier revision as it was — with two accommodations for defects it had and the
    # current tree no longer has (it needed HOME and demanded GNOME Shell for the backend).
    printf '#!/bin/sh\necho "GNOME Shell 50.1"\n' > /usr/local/bin/gnome-shell
    chmod +x /usr/local/bin/gnome-shell
    ( cd /opt/privacy-os-old && HOME=/root ./install.sh --network --yes ) >/root/old-install.log 2>&1
    check "the earlier revision installs" test $? -eq 0
    rm -f /usr/local/bin/gnome-shell
    old_version=$(privacy-os-netctl status 2>/dev/null >/dev/null; python3 -I -c "
import sys; sys.path.insert(0, '/usr/lib/privacy-os/lib'); import privacyos; print(privacyos.__version__)")
    check "it is an earlier version ($old_version)" sh -c "[ -n '$old_version' ] && [ '$old_version' != '$(python3 -P -c 'import privacyos; print(privacyos.__version__)')' ]"
    systemd-run --quiet --collect --unit pos-term sleep 3600           # stands for the user's terminal
    privacy-os-netctl grant unit:pos-term.service internet >/dev/null 2>&1
    privacy-os-netctl mode controlled >/dev/null 2>&1
    privacy-os-netctl confirm >/dev/null 2>&1
    check "with it, Controlled Internet is on and kept, one unit authorised" sh -c 'privacy-os-netctl status | grep -q CONTROLLED && nft list table inet privacyos | grep -q pos-term'
    old_pid=$(systemctl show "$SERVICE" -p MainPID --value)
    cp /run/privacy-os/state.json /root/state.old 2>/dev/null

    # ── the upgrade itself: the current tree over the running service ──
    mkdir -p /etc/privacy-os
    printf 'network:\n  rollback:\n    confirm_timeout_seconds: 8\n' > /etc/privacy-os/local.yaml
    ./install.sh --network --yes >/root/upgrade.log 2>&1
    check "the current installer finishes over the running service" test $? -eq 0
    check "it said beforehand that a mode is in force and will be taken up" grep -q "A mode is in force now: controlled" /root/upgrade.log
    check "and afterwards that it was — not that nothing is enforced" sh -c 'grep -q "has taken up what was in force before" /root/upgrade.log && grep -q "mode controlled, enforced: yes" /root/upgrade.log && ! grep -q "NOTHING" /root/upgrade.log'
    check "the service was replaced by the new one" sh -c "systemctl is-active --quiet $SERVICE && [ \"\$(systemctl show $SERVICE -p MainPID --value)\" != '$old_pid' ]"
    check "it did not crash on the way" is "systemctl show $SERVICE -p NRestarts --value" 0
    check "it reports the new version" sh -c "python3 -P -m privacyos.check --network 2>/dev/null | grep -q 'Network backend: running, version $(python3 -P -c 'import privacyos; print(privacyos.__version__)')'"
    check "the mode the old service enforced is resumed" wait_for 8 is mode controlled
    check "and verified" sh -c '[ "$(privacy-os-netctl status | awk "\$1==\"enforced\"{print \$2}")" = yes ]'
    check "the authorised unit is still authorised in the kernel" sh -c 'nft list table inet privacyos | grep -q pos-term'
    check "the journal says the state was resumed" sh -c "journalctl -u $SERVICE --no-pager | grep -q 'resumed saved state: mode controlled'"
    check "no file of the old installation is left that the new one does not list" sh -c '
        find /usr/lib/privacy-os /usr/bin/privacy-os-* -type f 2>/dev/null | sort > /root/have
        sort /var/lib/privacy-os/system-files.list > /root/listed
        [ -z "$(comm -23 /root/have /root/listed)" ]'
    python3 -P -m privacyos.check --network --probe >/root/check.log 2>&1
    check "the probe passes on the upgraded service" grep -q "PASS  *IPv4 enforcement" /root/check.log
    privacy-os-netctl mode local >/dev/null 2>&1
    check "a change of mode is on trial with the new service" sh -c 'privacy-os-netctl status | grep -q UNCONFIRMED'
    check "and undoes itself" wait_for 14 is mode controlled
    check "the service never logged a traceback" no_traceback
    ./install.sh --rollback --yes >/root/rollback.log 2>&1
    check "rollback finishes and leaves nothing enforced" sh -c '! nft list tables | grep -q privacyos && [ ! -e /usr/lib/privacy-os/lib ]'
}

case "$PHASE/$STEP" in
    upgrade/prepare)     upgrade ;;
    development/prepare) development ;;
    production/prepare)  production_prepare ;;
    production/after-boot) production_after_boot ;;
    enforcing/prepare)   enforcing_prepare ;;
    enforcing/after-boot) enforcing_after_boot ;;
    desktop/prepare)     desktop ;;
    addresses/prepare)   addresses ;;
    *) echo "unknown phase/step: $PHASE/$STEP" >&2; exit 2 ;;
esac
[ "$fail" -eq 0 ] && echo "all checks passed" || echo "checks FAILED (logs under /root in the container)"
exit "$fail"
