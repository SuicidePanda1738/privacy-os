#!/usr/bin/env bash
# Firewall behaviour tests in a throw-away network namespace.
#
#   tests/netns/run.sh [unittest arguments]
#
# Loads real nftables rules and sends real packets, but only inside a private
# namespace (see enter.sh). The host's firewall and connections are not
# touched. Runs without sudo, through rootless podman; as real root only with
# POS_NETNS_AS_ROOT=1 (see enter.sh for what that gives up).
# Exit status 77: namespaces unavailable, nothing was tested.
set -uo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$ROOT"
if [ $# -eq 0 ]; then
    set -- discover -s tests/netns -t .
fi
exec tests/netns/enter.sh python3 -m unittest "$@"
