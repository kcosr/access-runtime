#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
source "$ROOT/scripts/lib/external-cargo-target.sh"
ensure_external_cargo_target
cd "$ROOT"

scripts/check-supported-toolchain.py
scripts/check-dependency-direction.py
scripts/check-dependency-policy.py
scripts/check-ci-advisory-provisioning.py
scripts/check-ci-build-directories.py
scripts/check-mitm-dependency-shape.py
scripts/check-upgrade-dependency-shape.py
scripts/check-hyper-patches.sh
scripts/check-http1-parser-api.py
scripts/check-c05-test-inventory.sh --shared-only
scripts/check-documentation-contracts.sh
scripts/check-source-provenance.py
scripts/check-access-foundation-fixtures.sh
scripts/check-access-foundation-boundaries.py
scripts/check-access-flow-tls-measurement.py
scripts/check-product-boundaries.py
scripts/check-pipeline-ownership.sh
scripts/check-header-ownership.sh
scripts/check-forwarding-response-ownership.sh
scripts/check-forwarding-test-inventory.sh
scripts/check-mitm-test-inventory.sh
scripts/check-upgrade-test-inventory.sh
scripts/check-upgrade-core-ownership.py
scripts/check-consumer-harness.sh
scripts/check-secrets.py
scripts/check-public-api.sh
scripts/check-platform-public-api.sh
scripts/check-mitm-tls-api.py
scripts/check-upgrade-public-api.py
scripts/check-access-foundation-cross-targets.sh
scripts/check-supported-targets.sh
scripts/tests/check-pipeline-ownership-test.sh
scripts/tests/check-forwarding-response-ownership-test.sh
scripts/tests/check-forwarding-test-inventory-test.sh
scripts/tests/check-mitm-test-inventory-test.sh
scripts/tests/check-mitm-tls-api-test.sh
scripts/tests/check-upgrade-public-api-test.sh
scripts/tests/check-mitm-dependency-shape-test.sh
scripts/tests/check-upgrade-dependency-shape-test.sh
scripts/tests/check-hyper-patches-test.sh
scripts/tests/check-http1-parser-api-test.sh
scripts/tests/check-c05-test-inventory-test.sh
scripts/tests/check-documentation-contracts-test.sh
scripts/tests/check-source-provenance-test.sh
scripts/tests/check-access-foundation-boundaries-test.sh
scripts/tests/check-access-flow-tls-measurement-test.py
scripts/tests/analyze-access-flow-tls-resources-test.py
scripts/tests/measure-access-flow-tls-sampler-test.py
scripts/tests/check-platform-public-api-test.sh
scripts/tests/check-private-activation-public-api-test.sh
scripts/tests/check-upgrade-test-inventory-test.sh
scripts/tests/check-upgrade-core-ownership-test.sh
scripts/tests/check-consumer-harness-test.sh
scripts/tests/check-header-ownership-test.sh
scripts/tests/check-supported-targets-selection-test.sh
scripts/tests/check-ci-advisory-provisioning-test.sh
scripts/tests/check-supported-toolchain-test.sh
scripts/tests/check-ci-build-directories-test.sh
scripts/tests/repository-policy-test.sh

printf 'repository checks passed\n'
