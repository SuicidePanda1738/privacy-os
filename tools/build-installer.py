#!/usr/bin/env python3
"""Build a portable installer from this checkout, including uncommitted source.

Usage: python3 tools/build-installer.py --out /path/privacy-os.run
The payload contains source only, not ignored machine configuration or .git.
"""
from __future__ import annotations

import argparse
import hashlib
import io
from pathlib import Path
import re
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[1]
HEADER = '''#!/usr/bin/env bash
# Privacy OS @VERSION@ — embedded source and single-command desktop setup.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
case "${1:-}" in
    --help|-h)
        echo 'Privacy OS @VERSION@: bash privacy-os.run [--dry-run]'
        echo 'Run as your desktop user on Ubuntu 26.04 amd64 with GNOME Wayland.'
        echo 'Installs dependencies, the LibreWolf repository/browser, and Privacy OS.'
        echo 'Source is kept under ~/PrivacyOS. Protection is enabled for the next boot by default.'
        echo 'Setup asks about disabling IPv6, then offers to reboot after installation.'
        echo 'Existing explicit startup choices are preserved; optional prompts default to no.'
        exit 0 ;;
    --dry-run|'') ;;
    *) echo 'Usage: bash privacy-os.run [--dry-run]' >&2; exit 2 ;;
esac
[ "$#" -le 1 ] || { echo 'Too many arguments' >&2; exit 2; }
[ "$(id -u)" -ne 0 ] || { echo 'Run without sudo; setup requests administrator access when needed.' >&2; exit 1; }
umask 077
archive=$(mktemp /tmp/privacy-os-payload.XXXXXXXX)
temporary_source=''
cleanup() {
    rm -f -- "$archive"
    if [ -n "$temporary_source" ]; then rm -rf -- "$temporary_source"; fi
}
trap cleanup EXIT
payload_line=$(awk '/^__PRIVACY_OS_PAYLOAD__$/ {print NR + 1; exit}' "$0")
[ -n "$payload_line" ] || { echo 'Installer payload is missing.' >&2; exit 1; }
tail -n "+$payload_line" "$0" > "$archive"
actual=$(sha256sum "$archive" | cut -d' ' -f1)
[ "$actual" = '@SHA256@' ] || { echo 'Installer is damaged; copy it again. Nothing was installed.' >&2; exit 1; }
if [ "${1:-}" = --dry-run ]; then
    source_dir=$(mktemp -d /tmp/privacy-os-preview.XXXXXXXX)
    temporary_source=$source_dir
else
    mkdir -p -- "${HOME:?HOME is not set}/PrivacyOS"
    source_dir=$(mktemp -d "$HOME/PrivacyOS/@VERSION@.XXXXXXXX")
fi
tar --extract --gzip --file "$archive" --directory "$source_dir" --no-same-owner --no-same-permissions
rm -f -- "$archive"
printf 'Privacy OS source: %s\\n' "$source_dir"
"$source_dir/setup.sh" "$@"
exit $?
__PRIVACY_OS_PAYLOAD__
'''


def source_files(root: Path) -> list[str]:
    checkout = subprocess.check_output(['git', 'rev-parse', '--show-toplevel'], cwd=root, text=True).strip()
    if Path(checkout).resolve() != root.resolve():
        raise ValueError('Build from the project Git checkout, not an exported source directory.')
    raw = subprocess.check_output(['git', 'ls-files', '--cached', '--others', '--exclude-standard', '-z'], cwd=root)
    names = sorted({name.decode() for name in raw.split(b'\0') if name})
    return [name for name in names if (root / name).exists()]


def build(root: Path, names: list[str], output: Path, version: str) -> str:
    if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+(?:-[a-z0-9.]+)?', version):
        raise ValueError('Invalid version')
    if 'setup.sh' not in names:
        raise ValueError('Missing setup.sh')
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode='w:gz') as archive:
        for name in sorted(set(names)):
            relative = Path(name)
            source = root / relative
            if (relative.is_absolute() or '..' in relative.parts or '.git' in relative.parts
                    or name.startswith(('config/local', 'backups/', 'logs/'))
                    or name.endswith(('.key', '.pem', '.nmconnection', '.conf.private'))
                    or re.match(r'(^|.*/)wg[^/]*\.conf$', name)
                    or source.is_symlink() or not source.is_file()):
                raise ValueError(f'Refusing non-source or unsafe archive member: {name}')
            archive.add(source, arcname=name, recursive=False)
    payload = stream.getvalue()
    digest = hashlib.sha256(payload).hexdigest()
    header = HEADER.replace('@VERSION@', version).replace('@SHA256@', digest).encode()
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(header + payload)
    output.chmod(0o755)
    complete_digest = hashlib.sha256(output.read_bytes()).hexdigest()
    output.with_suffix(output.suffix + '.sha256').write_text(complete_digest + '  ' + output.name + '\n')
    return complete_digest


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    version = re.search(r'^__version__ = "([^"]+)"', (ROOT / 'lib/privacyos/__init__.py').read_text(), re.M).group(1)
    names = source_files(ROOT)
    digest = build(ROOT, names, args.out, version)
    print(f'{args.out}: {len(names)} source files, {args.out.stat().st_size} bytes\nSHA256 {digest}')


if __name__ == '__main__':
    main()
