# shellcheck shell=bash
# Dependency verification against packaging/dependencies.yaml.

# Prints "package<TAB>purpose" for a section of the manifest.
_dependency_list() {
    pos_python - "$POS_ROOT/packaging/dependencies.yaml" "$1" <<'PY'
import sys, yaml
manifest = yaml.safe_load(open(sys.argv[1], encoding="utf-8"))
for name, purpose in (manifest.get(sys.argv[2]) or {}).items():
    print(f"{name}\t{purpose}")
PY
}

_installed() { dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q '^install ok installed'; }

check_dependencies() {
    local profile=$1 missing=() name purpose required optional
    POS_CURRENT_STEP='dependency check'
    step "Checking dependencies ($profile)"
    # Read into variables first: a list that cannot be read (no interpreter, no YAML module)
    # must not look like a list with nothing missing in it.
    if ! required=$(_dependency_list "$profile") || [ -z "$required" ]; then
        die "The list of required packages (packaging/dependencies.yaml, section '$profile') could not be read: python3 and python3-yaml are needed for that. Nothing was changed." "$POS_E_PREFLIGHT"
    fi
    optional=$(_dependency_list optional) || optional=''
    while IFS=$'\t' read -r name purpose; do
        [ -n "$name" ] || continue
        if _installed "$name"; then
            _log_raw "    ok $name"
        else
            missing+=("$name")
            warn "missing package: $name — $purpose"
        fi
    done <<< "$required"
    while IFS=$'\t' read -r name purpose; do
        [ -n "$name" ] || continue
        _installed "$name" || info "optional package not installed: $name — $purpose"
    done <<< "$optional"

    if [ ${#missing[@]} -gt 0 ]; then
        error "${#missing[@]} required package(s) are missing."
        info  "Install them from the Ubuntu archive, then re-run:"
        info  "  sudo apt install ${missing[*]}"
        exit "$POS_E_PREFLIGHT"
    fi
    info "All required packages are installed"
}
