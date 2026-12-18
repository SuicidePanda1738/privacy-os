# shellcheck shell=bash
# Backups taken before anything is modified. They live outside the repository
# (in the user's state directory, mode 0700) and keep original ownership and
# permissions.
#
# The precise undo information is the desktop manifest written by
# tools/desktop-apply.py. These snapshots are the independent safety net:
# plain dconf dumps and file copies that can be restored by hand.

DCONF_PATHS=(
    /org/gnome/desktop/interface/
    /org/gnome/desktop/background/
    /org/gnome/desktop/screensaver/
    /org/gnome/desktop/wm/
    /org/gnome/desktop/notifications/
    /org/gnome/desktop/search-providers/
    /org/gnome/shell/
    /org/gnome/mutter/
    /org/gnome/nautilus/
    /org/gnome/terminal/
    /org/gnome/Ptyxis/
    /org/gnome/settings-daemon/plugins/media-keys/
    /org/gtk/gtk4/settings/file-chooser/
)

backup_desktop() {
    POS_CURRENT_STEP='backup'
    local dir="$POS_USER_STATE/backups/$(date +%Y%m%d-%H%M%S)"
    step "Backing up desktop configuration"
    if [ "$POS_DRY_RUN" = 1 ]; then
        info "[dry-run] would write $dir"
        return 0
    fi
    mkdir -p "$dir/dconf" "$dir/files"
    chmod 700 "$POS_USER_STATE" "$POS_USER_STATE/backups" "$dir"

    local path name
    for path in "${DCONF_PATHS[@]}"; do
        name=$(printf '%s' "$path" | tr '/' '_')
        dconf dump "$path" > "$dir/dconf/$name.ini" 2>/dev/null || true
        printf '%s\t%s\n' "$path" "$name.ini" >> "$dir/dconf/INDEX"
    done
    gnome-extensions list --enabled > "$dir/enabled-extensions.txt" 2>/dev/null || true

    local file
    for file in "$POS_CONFIG_HOME/gtk-4.0/gtk.css" "$POS_CONFIG_HOME/gtk-3.0/gtk.css" \
                "$POS_CONFIG_HOME/gtk-3.0/settings.ini" "$POS_CONFIG_HOME/gtk-4.0/settings.ini"; do
        if [ -e "$file" ]; then
            mkdir -p "$dir/files$(dirname "$file")"
            cp -p "$file" "$dir/files$file"
        fi
    done
    {
        echo "Privacy OS desktop backup — $(date -Is)"
        echo "version: $POS_VERSION"
        echo
        echo "Automatic restore:  ./install.sh --rollback   (or ./uninstall.sh)"
        echo "Manual restore of one dconf subtree, e.g.:"
        echo "    dconf load /org/gnome/desktop/interface/ < dconf/_org_gnome_desktop_interface_.ini"
        echo "Original files are under files/ with their full path."
    } > "$dir/README.txt"
    ln -sfn "$dir" "$POS_USER_STATE/backups/latest"
    # Later installs and updates take snapshots too; only the first one is of the desktop
    # as it was before Privacy OS. A successful rollback forgets the pointer again.
    # Not over a desktop that is installed already (a record of its changes exists) and
    # has no pointer — an installation by an earlier version: this snapshot is of the
    # desktop WITH Privacy OS, and must not be called the original.
    if [ ! -e "$POS_USER_STATE/backups/original" ] && [ ! -f "$POS_USER_STATE/desktop/manifest.json" ]; then
        ln -sfn "$dir" "$POS_USER_STATE/backups/original"
    fi
    info "Backup written to $dir"
}
