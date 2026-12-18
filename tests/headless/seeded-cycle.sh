#!/usr/bin/env bash
# The desktop on a session that has a history: install, change two things as a user
# would, roll back — and compare every setting with what was there before.
#
#   tests/headless/run.sh -- tests/headless/seeded-cycle.sh
#   POS_SEED_DCONF=FILE tests/headless/run.sh -- tests/headless/seeded-cycle.sh
#
# The install cycle starts from an empty session. Real sessions are not empty. Without
# POS_SEED_DCONF a small "used" state is made up (extensions switched off as a whole, a few
# values of the user's own, a gtk.css with Windows line endings). With it, the file — the
# output of `dconf dump /` on a real session — is loaded into the private session first,
# so that the rehearsal runs on a copy of those settings. Nothing of the real session is
# written either way: this runs under a temporary HOME with a private D-Bus session.
set -euo pipefail
# shellcheck source=tests/headless/guard.sh
. "$(dirname "${BASH_SOURCE[0]}")/guard.sh"
pos_require_private_session
failures=0
check() { local name=$1; shift; if "$@" >/dev/null 2>&1; then echo "PASS  $name"; else echo "FAIL  $name"; failures=$((failures + 1)); fi; }

if [ -n "${POS_SEED_DCONF:-}" ]; then
    dconf load / < "$POS_SEED_DCONF"
    echo "seeded from a dump of $(grep -c '^\[' "$POS_SEED_DCONF") settings paths"
else
    gsettings set org.gnome.shell disable-user-extensions true
    gsettings set org.gnome.shell enabled-extensions "['someone-elses@example.org']"
    gsettings set org.gnome.desktop.interface clock-format '12h'
    gsettings set org.gnome.desktop.wm.preferences button-layout 'close,minimize,maximize:'
    gsettings set org.gnome.desktop.wm.keybindings close "['<Alt>F4', '<Super>w']"
    gsettings set org.gnome.desktop.background picture-uri-dark 'file:///usr/share/backgrounds/mine.png'
fi
mkdir -p "$XDG_CONFIG_HOME/gtk-4.0"
printf 'window {\r\n  color: red;\r\n}\r\n' > "$XDG_CONFIG_HOME/gtk-4.0/gtk.css"
cp "$XDG_CONFIG_HOME/gtk-4.0/gtk.css" "$POS_TEST_DIR/gtk.css.before"
sleep 1
dconf dump / > "$POS_TEST_DIR/dconf.before"
switched_off=$(gsettings get org.gnome.shell disable-user-extensions)

"$POS_ROOT/install.sh" --desktop --yes > "$POS_TEST_DIR/seeded-install.log" 2>&1 || true
check "the installer finishes on a session with a history" grep -q "Desktop components are installed" "$POS_TEST_DIR/seeded-install.log"
if [ "$switched_off" = true ]; then
    check "it said that extensions are switched off and what installing does about it" grep -q "Extensions are switched off" "$POS_TEST_DIR/seeded-install.log"
fi
check "the panel's extension is enabled" bash -c "gsettings get org.gnome.shell enabled-extensions | grep -q privacy-os-panel"
check "extensions are switched on, or the panel could not load" bash -c "[ \"\$(gsettings get org.gnome.shell disable-user-extensions)\" = false ]"
check "the user's stylesheet got the import in front and kept its line endings" bash -c "head -n 1 '$XDG_CONFIG_HOME/gtk-4.0/gtk.css' | grep -q privacy-os.css && grep -q \$'\r' '$XDG_CONFIG_HOME/gtk-4.0/gtk.css'"

# What a user does afterwards: one setting the installer had set, one it never touched.
recorded=no
grep -q '"color-scheme"' "$XDG_STATE_HOME/privacy-os/desktop/manifest.json" 2>/dev/null && recorded=yes
gsettings set org.gnome.desktop.interface color-scheme 'prefer-light'
gsettings set org.gnome.desktop.interface show-battery-percentage true
sleep 1

"$POS_ROOT/install.sh" --rollback --yes > "$POS_TEST_DIR/seeded-rollback.log" 2>&1 || true
check "rollback finishes" bash -c "! grep -qi 'rollback failed' '$POS_TEST_DIR/seeded-rollback.log'"
if [ "$recorded" = yes ]; then
    check "it says that the changed setting was left as the user set it" grep -q "changed since it was installed" "$POS_TEST_DIR/seeded-rollback.log"
else
    echo "SKIP  the colour scheme already was what the installer wants: it was never recorded, so there is nothing to say about it"
fi
check "the user's stylesheet is back byte for byte" cmp -s "$POS_TEST_DIR/gtk.css.before" "$XDG_CONFIG_HOME/gtk-4.0/gtk.css"
sleep 1
dconf dump / > "$POS_TEST_DIR/dconf.after"

python3 - "$POS_TEST_DIR/dconf.before" "$POS_TEST_DIR/dconf.after" > "$POS_TEST_DIR/dconf.diff" <<'PY'
import configparser, sys

def load(path):
    parser = configparser.RawConfigParser(interpolation=None, strict=False, delimiters=("=",))
    parser.optionxform = str
    parser.read(path, encoding="utf-8")
    return {(section, key): value for section in parser.sections() for key, value in parser.items(section)}

before, after = load(sys.argv[1]), load(sys.argv[2])
# The two things the user did after installing are theirs, and expected to be there.
expected = {("org/gnome/desktop/interface", "color-scheme"), ("org/gnome/desktop/interface", "show-battery-percentage")}
problems = []
for key in sorted(set(before) | set(after)):
    if key in expected:
        continue
    if before.get(key) != after.get(key):
        problems.append(f"[{key[0]}] {key[1]}: was {before.get(key, '(no value of the user)')} — is {after.get(key, '(no value of the user)')}")
print("\n".join(problems))
sys.exit(1 if problems else 0)
PY
status=$?
if [ "$status" -eq 0 ]; then
    echo "PASS  every other setting is exactly as before the installation ($(grep -c = "$POS_TEST_DIR/dconf.before") values compared)"
else
    echo "FAIL  settings differ from before the installation:"; sed 's/^/        /' "$POS_TEST_DIR/dconf.diff" | head -20
    failures=$((failures + 1))
fi
check "the user's later choice is still theirs" bash -c "[ \"\$(gsettings get org.gnome.desktop.interface color-scheme)\" = \"'prefer-light'\" ]"

[ "$failures" -eq 0 ] && echo "all checks passed" || echo "$failures check(s) failed"
exit "$failures"
