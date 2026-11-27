#!/usr/bin/env bash
# Root-only end-to-end test of eBPF return-path steering (network namespaces,
# veth, bridge, GRE, TC). Builds as the invoking user, runs the test as root.
set -euo pipefail
cd "$(dirname "$0")/.."

bin=$(cargo test --test steer --no-run --message-format=json \
  | grep '"name":"steer"' \
  | sed -n 's/.*"executable":"\([^"]*\)".*/\1/p' \
  | tail -n 1)
if [ -z "$bin" ]; then
  echo "could not locate the steer test binary" >&2
  exit 1
fi
exec sudo "$bin" --ignored --nocapture --test-threads=1 "$@"
