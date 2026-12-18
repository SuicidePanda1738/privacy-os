# shellcheck shell=bash
# User-level desktop installation: the control application, the GNOME Shell
# extension, icons, theme and desktop settings. Never runs as root and never
# touches firewall, network interfaces or system services.

# Directories of the source tree that the installed copy needs.
DESKTOP_TREES=(lib frontend config themes icons wallpapers tools gnome-extension packaging backend)

# Where the built theme, icons and extension are. A dry run builds into a scratch
# directory instead (the settings preview needs the output): it writes nothing into
# the source tree either.
POS_BUILD="$POS_ROOT/build"

desktop_build() {
    POS_CURRENT_STEP='build'
    step "Building theme, icons, wallpaper and extension"
    if [ "$POS_DRY_RUN" = 1 ]; then
        POS_BUILD=$(mktemp -d "${TMPDIR:-/tmp}/privacy-os-build.XXXXXX")
        # shellcheck disable=SC2064
        trap "rm -rf '$POS_BUILD'" EXIT
    fi
    pos_python "$POS_ROOT/tools/build.py" --out "$POS_BUILD" | sed 's/^/    /'
}

# The menu entry, with the command quoted the way the Desktop Entry specification wants
# it: a home directory may contain spaces or an ampersand.
desktop_entry() {       # desktop_entry COMMAND APP_ID   -> the entry on standard output
    pos_python - "$1" "$2" "${3:-$POS_ROOT/frontend/data/control.desktop.in}" <<'PY'
import sys
command, app_id, template = sys.argv[1:4]
quoted = command.replace("\\", "\\\\\\\\")
for reserved in ('"', "`", "$"):
    quoted = quoted.replace(reserved, "\\\\" + reserved)
quoted = '"' + quoted.replace("%", "%%") + '"'
text = open(template, encoding="utf-8").read()
print(text.replace("@EXEC@", quoted).replace("@APP_ID@", app_id), end="")
PY
}

# What cannot be put into a menu entry so that GNOME accepts it.
desktop_entry_warning() {       # desktop_entry_warning COMMAND
    case "$1" in
        *%*) warn "the path $1 contains a % sign: GNOME does not show a menu entry for such a path (it looks for the program before it reads %% as %). The application works; start it with: $1" ;;
    esac
}

_branding() {
    pos_python -c 'import sys; from privacyos import config; print(config.load_config("preview")["branding"][sys.argv[1]])' "$1"
}

desktop_install_files() {
    POS_CURRENT_STEP='file installation'
    local uuid app_id
    uuid=$(_branding extension_uuid)
    app_id=$(_branding app_id)

    # The old copy is deleted before the new one is copied from this tree: a tree that
    # lives inside the installation directory would delete its own source.
    case "$POS_ROOT/" in
        "$POS_USER_DATA"/*) die "this source tree is inside $POS_USER_DATA, where it would be installed to; run the installer from a checkout somewhere else" ;;
    esac
    step "Installing application files to $POS_USER_DATA"
    if [ "$POS_DRY_RUN" != 1 ]; then
        mkdir -p "$POS_USER_DATA" "$POS_USER_BIN" "$POS_USER_STATE" "$POS_USER_CONFIG"
        chmod 700 "$POS_USER_STATE"
    fi
    track "$POS_USER_DATA"          # recorded before it is filled: an interrupted run can be removed
    local tree source
    for tree in "${DESKTOP_TREES[@]}" build; do
        source="$POS_ROOT/$tree"
        [ "$tree" = build ] && source="$POS_BUILD"
        if [ "$POS_DRY_RUN" = 1 ]; then
            info "[dry-run] copy $tree/ → $POS_USER_DATA/$tree/"
        else
            rm -rf "${POS_USER_DATA:?}/$tree"
            cp -r "$source" "$POS_USER_DATA/$tree"
            find "$POS_USER_DATA/$tree" -name __pycache__ -type d -prune -exec rm -rf {} +
        fi
    done

    # From here on as above: each thing is put on the list before it is created, so that a
    # run that stops anywhere has left nothing the uninstaller does not know about.
    step "Installing launcher, icon and commands"
    local name target
    for name in privacy-os-control privacy-os-check privacy-os-web privacy-os-private; do
        target="$POS_USER_BIN/$name"
        track "$target"
        if [ "$POS_DRY_RUN" = 1 ]; then
            info "[dry-run] link $target"
        else
            ln -sfn "$POS_USER_DATA/tools/$name" "$target"
        fi
    done

    local desktop_file="$POS_DATA_HOME/applications/$app_id.desktop"
    local icon_file="$POS_DATA_HOME/icons/hicolor/scalable/apps/$app_id.svg"
    track "$desktop_file"
    track "$icon_file"
    if [ "$POS_DRY_RUN" = 1 ]; then
        info "[dry-run] write $desktop_file"
        info "[dry-run] write $icon_file"
    else
        mkdir -p "$(dirname "$desktop_file")" "$(dirname "$icon_file")"
        desktop_entry "$POS_USER_DATA/tools/privacy-os-control" "$app_id" > "$desktop_file"
        desktop_entry_warning "$POS_USER_DATA/tools/privacy-os-control"
        desktop-file-validate "$desktop_file" 2>&1 | sed 's/^/    /' || true
        cp "$POS_BUILD/icons/$app_id.svg" "$icon_file"
        # A stale cache would hide the new icon; refresh it only if one exists.
        if [ -e "$POS_DATA_HOME/icons/hicolor/icon-theme.cache" ]; then
            gtk4-update-icon-cache -q -t -f "$POS_DATA_HOME/icons/hicolor" 2>/dev/null || true
        fi
    fi

    local browser browser_id
    for browser in web private; do
        if [ "$browser" = web ]; then browser_id=org.privacyos.WebBrowser; else browser_id=org.privacyos.PrivateBrowser; fi
        desktop_file="$POS_DATA_HOME/applications/$browser_id.desktop"
        track "$desktop_file"
        if [ "$POS_DRY_RUN" = 1 ]; then
            info "[dry-run] write $desktop_file"
        else
            desktop_entry "$POS_USER_DATA/tools/privacy-os-$browser" "$browser_id" \
                "$POS_ROOT/frontend/data/browser-$browser.desktop.in" > "$desktop_file"
            desktop-file-validate "$desktop_file"
        fi
    done

    step "Installing GNOME Shell extension $uuid"
    local ext_dir="$POS_DATA_HOME/gnome-shell/extensions/$uuid"
    track "$ext_dir"
    if [ "$POS_DRY_RUN" = 1 ]; then
        info "[dry-run] copy build/extension/$uuid → $ext_dir"
    else
        mkdir -p "$(dirname "$ext_dir")"
        rm -rf "$ext_dir"
        cp -r "$POS_BUILD/extension/$uuid" "$ext_dir"
    fi
}

# The panel is a GNOME Shell extension. Where extensions are switched off as a whole
# (org.gnome.shell disable-user-extensions), installing switches them back on — all that
# are in the user's enabled list, not only this one. Said and asked before anything changes.
desktop_check_extensions_switch() {
    if [ "$(gsettings get org.gnome.shell disable-user-extensions 2>/dev/null)" != true ]; then
        return 0
    fi
    warn "Extensions are switched off in this session (disable-user-extensions is true)."
    info "The panel is an extension. Installing switches extensions back on: every one in your"
    info "enabled list, not only this one. Rollback switches them off again."
    confirm "Switch extensions back on and continue?"
}

desktop_apply_settings() {
    POS_CURRENT_STEP='desktop settings'
    step "Applying desktop settings (recorded for rollback)"
    local args=(apply --build "$POS_BUILD") status=0
    [ "$POS_DRY_RUN" = 1 ] && args+=(--dry-run)
    python3 "$POS_ROOT/tools/desktop-apply.py" "${args[@]}" | sed 's/^/    /' || status=$?
    [ "$status" -eq 0 ] || die "applying desktop settings failed; run ./install.sh --rollback to undo the part that was applied"
}

desktop_set_profile() {
    local profile=$1 marker="$POS_USER_CONFIG/profile"
    # A system-wide profile (development/production) takes precedence; the
    # per-user marker is only written when none exists.
    if [ -e /etc/privacy-os/profile ]; then
        info "System profile '$(cat /etc/privacy-os/profile)' is installed; per-user marker not needed."
        return 0
    fi
    if [ "$POS_DRY_RUN" = 1 ]; then
        info "[dry-run] write $marker = $profile"
    else
        mkdir -p "$POS_USER_CONFIG"
        printf '%s\n' "$profile" > "$marker"
    fi
    track "$marker"
}

desktop_remove_files() {
    POS_CURRENT_STEP='file removal'
    step "Removing installed files"
    if [ ! -f "$POS_FILE_LIST" ]; then
        info "No installed-files list found; nothing to remove."
        return 0
    fi
    local path
    # Only paths below the user's own XDG directories are ever removed.
    while IFS= read -r path; do
        [ -n "$path" ] || continue
        case "$path" in
            "$POS_DATA_HOME"/*|"$POS_CONFIG_HOME"/*|"$POS_USER_BIN"/privacy-os-*) ;;
            *) warn "skipping unexpected path in file list: $path"; continue ;;
        esac
        if [ -e "$path" ] || [ -L "$path" ]; then
            if [ "$POS_DRY_RUN" = 1 ]; then
                info "[dry-run] remove $path"
            else
                rm -rf -- "$path"
                info "removed $path"
            fi
        fi
    done < "$POS_FILE_LIST"
    if [ "$POS_DRY_RUN" != 1 ]; then
        rm -f "$POS_FILE_LIST"
        rmdir "$POS_USER_CONFIG" 2>/dev/null || true
    fi
}

desktop_next_steps() {
    printf '\n%sDesktop components are installed.%s\n\n' "$_c_green" "$_c_off"
    printf '  %-22s%s\n' \
        "Control application" "privacy-os-control   (also in the application launcher)" \
        "Web browser" "privacy-os-web" \
        "VPN/local browser" "privacy-os-private" \
        "Validation" "privacy-os-check --desktop" \
        "Panel extension" "loads at your next login. GNOME Shell on Wayland discovers new" \
        "" "extensions only when the session starts, so log out and back in" \
        "" "when convenient. Nothing else needs it." \
        "Undo settings only" "./install.sh --rollback" \
        "Remove everything" "./uninstall.sh"
    printf '\nNo firewall rule, network interface, VPN, service or update setting was changed.\n'
}


# ── the desktop for every user (system-wide) ───────────────────────────────
# Files under /usr, defaults in a system dconf database, the stylesheet import
# in /etc/skel. The work is done by lib/privacyos/system_desktop.py, which
# records exactly what it creates or changes.

POS_SYSTEM_DESKTOP_MANIFEST=/var/lib/privacy-os/system-desktop.json

desktop_system_installed() { [ -f "$POS_SYSTEM_DESKTOP_MANIFEST" ]; }

desktop_system_install() {
    local build status
    POS_CURRENT_STEP='system-wide desktop'
    step "Installing the desktop for every user of this computer"
    if [ "$POS_DRY_RUN" = 1 ]; then
        info "[dry-run] build theme, icons, wallpapers and extension into a temporary directory"
        info "[dry-run] install application, extension, menu entry, icon and wallpapers under /usr"
        info "[dry-run] write desktop defaults to /etc/dconf/db/privacy-os.d and run dconf update"
        info "[dry-run] add the stylesheet import to /etc/skel for new accounts"
        return 0
    fi
    # Built into a directory of root's own, never into the (user-owned) source tree.
    build=$(mktemp -d /tmp/privacy-os-build.XXXXXX)
    if ! pos_python "$POS_ROOT/tools/build.py" --out "$build" >/dev/null; then
        rm -rf "$build"
        die "the desktop could not be built"
    fi
    status=0
    pos_python -m privacyos.system_desktop stage --build "$build" | sed 's/^/    /' || status=1
    [ "${PIPESTATUS[0]}" -eq 0 ] || status=1
    rm -rf "$build"
    [ "$status" -eq 0 ] || die "installing the system-wide desktop failed; undo with: sudo ./install.sh --rollback"
    run dconf update
    update-desktop-database -q /usr/share/applications 2>/dev/null || true
    gtk4-update-icon-cache -q -t -f /usr/share/icons/hicolor 2>/dev/null || true
    info "Whoever logs in from now on gets the desktop; each user's own settings take precedence."
    info "The panel appears at the next login."
}

desktop_system_remove() {
    POS_CURRENT_STEP='removing the system-wide desktop'
    step "Removing the system-wide desktop"
    if [ "$POS_DRY_RUN" = 1 ]; then
        info "[dry-run] remove what $POS_SYSTEM_DESKTOP_MANIFEST lists; restore what was changed"
        return 0
    fi
    local status=0
    pos_python -m privacyos.system_desktop remove | sed 's/^/    /' || status=$?
    run dconf update || status=$?
    return "$status"
}
