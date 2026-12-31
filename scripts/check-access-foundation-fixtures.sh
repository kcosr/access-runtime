#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)

python3 "$ROOT/fixtures/access-flow/reference_decode.py"
python3 "$ROOT/fixtures/access-flow/reference_adapter_parity.py"
python3 "$ROOT/fixtures/access-rpc-framing/reference_decode.py"
python3 "$ROOT/fixtures/access-rpc-session/reference_decode.py"
python3 "$ROOT/fixtures/access-processor-protocol/reference_check.py"

printf 'access foundation fixture consumers passed\n'
