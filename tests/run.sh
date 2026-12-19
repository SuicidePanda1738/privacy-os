#!/usr/bin/env bash
# Run the automated tests.
#
#   tests/run.sh              unit tests + shell syntax (fast, no display needed)
#   tests/run.sh --netns      additionally the firewall behaviour tests: real
#                             nftables rules and real packets inside a throw-away
#                             network namespace (about a minute)
#   tests/run.sh --desktop    additionally the install → verify → uninstall cycle
#                             in an isolated headless GNOME Shell (about a minute)
#   tests/run.sh --container  additionally the rehearsal of the root-run paths: the
#                             real installers and the real service on a real
#                             Ubuntu 26.04 with systemd, in a throw-away rootless
#                             container (about six minutes; the first run builds
#                             the image and downloads packages)
#   tests/run.sh --all        everything
#
# Nothing here changes the real desktop, network or system configuration.
set -uo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"
status=0
if [ "$(id -u)" -eq 0 ]; then
    # Nothing here needs root, and as root it would leave root-owned files in the checkout
    # and run the harnesses where their isolation is weakest.
    echo "tests/run.sh: run the tests as yourself, not as root." >&2
    exit 2
fi

echo "== shell syntax"
for script in install.sh uninstall.sh update.sh setup.sh modules/*.sh tests/*.sh tests/headless/*.sh tests/netns/*.sh \
              tests/container/*.sh; do
    bash -n "$script" || { echo "syntax error: $script"; status=1; }
done
if command -v shellcheck >/dev/null 2>&1; then
    shellcheck -x install.sh uninstall.sh update.sh setup.sh modules/*.sh || status=1
else
    echo "   shellcheck is not installed; only 'bash -n' was run"
fi

echo "== python byte-compilation"
python3 -m compileall -q lib frontend tools icons wallpapers tests >/dev/null || status=1

echo "== unit tests"
python3 -m unittest discover -s tests -t . || status=1

want() { [ "${1}" = "${ARG:-}" ] || [ "${ARG:-}" = "--all" ]; }
ARG=${1:-}

if want --netns; then
    echo "== firewall behaviour (throw-away network namespace)"
    tests/netns/run.sh 2>&1 | grep -E '^(Ran|OK|FAILED|ERROR|FAIL)' 
    case "${PIPESTATUS[0]}" in
        0)  ;;
        77) echo "   NOT TESTED: no namespace available here (rootless podman is needed)" ;;
        *)  status=1 ;;
    esac
fi

if want --desktop; then
    echo "== desktop install cycle (isolated headless session)"
    tests/headless/install-cycle.sh 2>/dev/null | grep -E '^(PASS|FAIL|all checks|[0-9]+ check)' || status=1
    [ "${PIPESTATUS[0]}" -eq 0 ] || status=1
    echo "== desktop on a session with a history: install, change, roll back, compare every setting"
    tests/headless/run.sh -- tests/headless/seeded-cycle.sh 2>/dev/null \
        | grep -E '^(PASS|FAIL|SKIP|all checks|[0-9]+ check|        )' || status=1
    [ "${PIPESTATUS[0]}" -eq 0 ] || status=1
    echo "== panel: a change on trial (isolated headless session, test double of the service)"
    panel_build=$(mktemp -d)
    python3 tools/build.py --out "$panel_build" >/dev/null 2>&1 || status=1
    panel_out=$(PRIVACY_OS_TEST_BUS=session tests/headless/run.sh \
        --extension "$panel_build/extension/privacy-os-panel@privacyos.local" \
        -- tests/headless/shoot-trial.sh "$panel_build/shots" 2>/dev/null)
    for expected in "panel label while on trial: CONTROLLED · CONFIRM" "Keep pressed: (true,)" \
                    "panel label after Keep: CONTROLLED" "ConfirmChange ()"; do
        if grep -qF -- "$expected" <<<"$panel_out"; then echo "PASS  $expected"
        else echo "FAIL  $expected"; status=1; fi
    done
    if grep -qE "JS ERROR|SyntaxError|TypeError|ReferenceError" <<<"$panel_out"; then
        echo "FAIL  the shell logged an error from the extension"; status=1
    fi
    echo "== panel: what it claims unenforced or without the list; radio rows can be clicked"
    panel_state=$(PRIVACY_OS_TEST_BUS=session tests/headless/run.sh \
        --extension "$panel_build/extension/privacy-os-panel@privacyos.local" \
        -- tests/headless/shoot-panel-state.sh 2>/dev/null)
    grep -E '^(PASS|FAIL|SKIP)' <<<"$panel_state" || status=1
    if grep -q '^FAIL' <<<"$panel_state" || ! grep -q '^PASS' <<<"$panel_state"; then status=1; fi
    if grep -qE "JS ERROR|SyntaxError|TypeError|ReferenceError" <<<"$panel_state"; then
        echo "FAIL  the shell logged an error from the extension"; status=1
    fi
    echo "== panel: VPN connect/disconnect, profile selection, current MAC addresses"
    panel_vpn=$(PRIVACY_OS_TEST_BUS=session tests/headless/run.sh \
        --extension "$panel_build/extension/privacy-os-panel@privacyos.local" \
        -- bash tests/headless/shoot-vpn-panel.sh 2>&1) || status=1
    grep -E '^(PASS|FAIL|SKIP|all checks)|Traceback|Error' <<<"$panel_vpn" || status=1
    echo "== panel: protection off/on, restore mode, authorization failure, unavailable service"
    panel_power=$(PRIVACY_OS_TEST_BUS=session tests/headless/run.sh \
        --extension "$panel_build/extension/privacy-os-panel@privacyos.local" \
        -- bash tests/headless/shoot-protection-panel.sh 2>&1) || status=1
    grep -E '^(PASS|FAIL|SKIP|all checks)|Traceback|Error' <<<"$panel_power" || status=1
    rm -rf "$panel_build"
    # A check that dies shows why: its last words are let through with the verdicts.
    VERDICTS='^(PASS|FAIL|SKIP|all checks|[0-9]+ check)|Traceback|[A-Za-z]+Error: '
    echo "== browsers: isolated public/private connections, profiles, downloads and TLS"
    tests/headless/run.sh -- python3 tests/headless/check-browsers.py 2>/dev/null \
        | grep -E "$VERDICTS" || status=1
    [ "${PIPESTATUS[0]}" -eq 0 ] || status=1
    echo "== IPv6 startup option: pending restart, restore, cancelled authentication"
    tests/headless/run.sh -- python3 tests/headless/check-boot.py 2>/dev/null \
        | grep -E "$VERDICTS" || status=1
    [ "${PIPESTATUS[0]}" -eq 0 ] || status=1
    tests/headless/run.sh -- python3 tests/headless/check-ipv6.py 2>/dev/null \
        | grep -E "$VERDICTS" || status=1
    [ "${PIPESTATUS[0]}" -eq 0 ] || status=1
    echo "== pages: what they claim unenforced, and when the service refuses a list"
    tests/headless/run.sh -- tests/headless/shoot-honesty.sh 2>/dev/null \
        | grep -E "$VERDICTS" || status=1
    [ "${PIPESTATUS[0]}" -eq 0 ] || status=1
    echo "== first-run assistant (isolated headless session, test double of the service)"
    tests/headless/run.sh -- tests/headless/shoot-firstrun.sh 2>/dev/null \
        | grep -E "$VERDICTS" || status=1
    [ "${PIPESTATUS[0]}" -eq 0 ] || status=1
    echo "== no control that can be pressed does nothing (every page, test double of the service)"
    tests/headless/run.sh -- tests/headless/shoot-controls.sh 2>/dev/null \
        | grep -E "$VERDICTS" || status=1
    [ "${PIPESTATUS[0]}" -eq 0 ] || status=1
    echo "== no page makes the toolkit complain, however long its texts (default and smallest window)"
    tests/headless/run.sh -- tests/headless/shoot-layout.sh 2>/dev/null \
        | grep -E "$VERDICTS|^        " || status=1
    [ "${PIPESTATUS[0]}" -eq 0 ] || status=1
    echo "== VPN page (isolated headless session, test double of the service)"
    tests/headless/run.sh -- tests/headless/shoot-vpn.sh 2>/dev/null \
        | grep -E "$VERDICTS" || status=1
    [ "${PIPESTATUS[0]}" -eq 0 ] || status=1
    echo "== MAC Randomization page (isolated headless session, test double of the service)"
    tests/headless/run.sh -- tests/headless/shoot-mac.sh 2>/dev/null \
        | grep -E "$VERDICTS" || status=1
    [ "${PIPESTATUS[0]}" -eq 0 ] || status=1
    echo "== Privacy Services page: what the firewall does to each component, and the Restrict switch"
    tests/headless/run.sh -- tests/headless/shoot-privacy.sh 2>/dev/null \
        | grep -E "$VERDICTS" || status=1
    [ "${PIPESTATUS[0]}" -eq 0 ] || status=1
    echo "== every drop-down of the window, opened and chosen from (isolated headless session)"
    tests/headless/run.sh -- tests/headless/shoot-dropdowns.sh 2>/dev/null \
        | grep -E "$VERDICTS" || status=1
    [ "${PIPESTATUS[0]}" -eq 0 ] || status=1
    echo "== permission controls (isolated headless session, test double of the service)"
    tests/headless/run.sh -- tests/headless/shoot-permissions.sh 2>/dev/null \
        | grep -E "$VERDICTS" || status=1
    [ "${PIPESTATUS[0]}" -eq 0 ] || status=1
fi

if want --container; then
    echo "== rehearsal of the root-run paths (throw-away container with a real systemd)"
    tests/container/run.sh 2>&1 | grep -E '^(==|FAIL|all checks|checks FAILED|REHEARSAL)'
    case "${PIPESTATUS[0]}" in
        0)  ;;
        77) echo "   NOT TESTED: podman is missing, the image could not be built, or the container did not start" ;;
        *)  status=1 ;;
    esac
fi

[ "$status" -eq 0 ] && echo "ALL TESTS PASSED" || echo "TESTS FAILED"
exit "$status"
