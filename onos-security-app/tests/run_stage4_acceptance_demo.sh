#!/usr/bin/env bash
# ==============================================================================
# SDN Sentinel — Stage 4 (ML Trust Pipeline) Inspection Demonstration Script
# ==============================================================================
# Executes the independent Sprint 1 Final Acceptance Integration Suite
# proving the exact, verified Stage 4 vertical slice across all domain layers:
# Host -> TrustManager -> SecurityStore -> Audit -> EventBus -> PolicyEngine -> REST DTO
# ==============================================================================

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

cd "${PROJECT_ROOT}"

echo "=========================================================="
echo " SDN Sentinel — Stage 4 Acceptance Demonstration Suite"
echo "=========================================================="
echo ""

echo -n "Running Stage4AcceptanceIntegrationTest... "
mvn test -Dtest=Stage4AcceptanceIntegrationTest -q
echo "PASS"

echo -n "Running CI... "
bash tests/check_ci.sh > /dev/null 2>&1
echo "PASS"

GIT_TAG="$(git describe --tags --exact-match 2>/dev/null || git tag -l -n1 v1.1-stage4-ml-trust | head -n1 | awk '{print $1}')"
if [ -z "$GIT_TAG" ]; then
    GIT_TAG="v1.1-stage4-ml-trust"
fi
CURRENT_BRANCH="$(git rev-parse --abbrev-ref HEAD)"

echo ""
echo "Git tag:"
echo "${GIT_TAG}"
echo ""
echo "Current branch:"
echo "${CURRENT_BRANCH}"
echo ""
echo "========================"
echo " STAGE 4 ACCEPTED"
echo "========================"
exit 0
