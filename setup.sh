#!/usr/bin/env bash
# Fresh desktop setup, including packages and LibreWolf. Run without sudo.
set -euo pipefail
POS_SETUP_ROOT=$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)
exec /usr/bin/python3 -IB -c 'import sys; sys.path.insert(0, sys.argv.pop(1)); from privacyos.setup import main; sys.exit(main())' "$POS_SETUP_ROOT/lib" "$@"
