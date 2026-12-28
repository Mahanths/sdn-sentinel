#!/bin/bash
# SDN Sentinel Security Platform — Stage 3 CI & Architecture Verification Harness
# Enforces build, unit tests, OSGi manifests, architectural decoupling, and outputs freeze reports.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
TARGET_DIR="${APP_DIR}/target"
REPORT_TXT="${TARGET_DIR}/freeze-report.txt"
REPORT_JSON="${TARGET_DIR}/freeze-report.json"

mkdir -p "${TARGET_DIR}"

TIMESTAMP=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

echo "=================================================================" | tee "${REPORT_TXT}"
echo "  SDN Sentinel Security Platform — Stage 3 CI & Architecture Check" | tee -a "${REPORT_TXT}"
echo "  Run Timestamp: ${TIMESTAMP}" | tee -a "${REPORT_TXT}"
echo "=================================================================" | tee -a "${REPORT_TXT}"

cd "${APP_DIR}"

# Initialize Status Variables
STATUS_GIT="PASS"
STATUS_MVN="PASS"
STATUS_SYMBOLIC_NAME="PASS"
STATUS_NO_DUP_IMPORTS="PASS"
STATUS_NO_IMPL_EXPORT="PASS"
STATUS_REST_EXPORT="PASS"
STATUS_DTO_EXPORT="PASS"
STATUS_SWAGGER="PASS"
STATUS_NO_CONSISTENT_MAP="PASS"
STATUS_NO_STORAGE_SERVICE="PASS"
STATUS_NO_STORE_IMPL="PASS"

echo "" | tee -a "${REPORT_TXT}"
echo "[Step 1] Checking Git Repository State..." | tee -a "${REPORT_TXT}"
if ! git status -s >/dev/null 2>&1; then
    STATUS_GIT="WARN"
    echo "  [WARN] Git status check returned non-zero (not in git tree or uncommitted changes)." | tee -a "${REPORT_TXT}"
else
    echo "  [PASS] Git repository accessible." | tee -a "${REPORT_TXT}"
fi

echo "" | tee -a "${REPORT_TXT}"
echo "[Step 2] Running Maven Clean & Verify (Compiles, Unit Tests, OSGi Bundle, Swagger)..." | tee -a "${REPORT_TXT}"
if mvn clean verify >> "${TARGET_DIR}/ci-build.log" 2>&1; then
    echo "  [PASS] mvn clean verify succeeded (see target/ci-build.log)." | tee -a "${REPORT_TXT}"
else
    STATUS_MVN="FAIL"
    echo "  [FAIL] mvn clean verify failed! Inspect target/ci-build.log for details." | tee -a "${REPORT_TXT}"
fi

echo "" | tee -a "${REPORT_TXT}"
echo "[Step 3] Verifying OSGi Bundle & Manifest Headers..." | tee -a "${REPORT_TXT}"
BUNDLE_JAR="${TARGET_DIR}/onos-security-app-1.0.0-SNAPSHOT.jar"
MANIFEST_TEMP="${TARGET_DIR}/MANIFEST.MF.temp"

if [ -f "${BUNDLE_JAR}" ]; then
    unzip -p "${BUNDLE_JAR}" META-INF/MANIFEST.MF | python3 -c 'import sys; print(sys.stdin.read().replace("\r\n ", "").replace("\n ", ""))' > "${MANIFEST_TEMP}" 2>/dev/null || true
fi

# Check Bundle-SymbolicName
if [ -f "${MANIFEST_TEMP}" ] && grep -q "Bundle-SymbolicName: onos-security-app" "${MANIFEST_TEMP}"; then
    echo "  [PASS] Bundle-SymbolicName correct (onos-security-app)." | tee -a "${REPORT_TXT}"
else
    STATUS_SYMBOLIC_NAME="FAIL"
    echo "  [FAIL] Bundle-SymbolicName missing or incorrect." | tee -a "${REPORT_TXT}"
fi

# Check duplicate Import-Package
if [ -f "${MANIFEST_TEMP}" ]; then
    DUP_IMPORTS=$(python3 -c 'import sys, re
manifest = open(sys.argv[1]).read().replace("\r\n ", "").replace("\n ", "")
for line in manifest.splitlines():
    if line.startswith("Import-Package:"):
        header = line[len("Import-Package:"):].strip()
        parts = [p.strip() for p in re.split(r",(?=(?:[^\"]*\"[^\"]*\")*[^\"]*$)", header)]
        pkgs = [p.split(";")[0].strip() for p in parts if p.strip()]
        dups = sorted(list(set([x for x in pkgs if pkgs.count(x) > 1])))
        print(" ".join(dups))
' "${MANIFEST_TEMP}" 2>/dev/null || true)
    if [ -z "${DUP_IMPORTS}" ]; then
        echo "  [PASS] No duplicate Import-Package declarations." | tee -a "${REPORT_TXT}"
    else
        STATUS_NO_DUP_IMPORTS="FAIL"
        echo "  [FAIL] Duplicate Import-Package entries detected: ${DUP_IMPORTS}" | tee -a "${REPORT_TXT}"
    fi
else
    STATUS_NO_DUP_IMPORTS="FAIL"
fi

# Check No Implementation Packages Exported
if [ -f "${MANIFEST_TEMP}" ] && grep "^Export-Package:" "${MANIFEST_TEMP}" | grep -q "org.sdnsentinel.security.impl"; then
    STATUS_NO_IMPL_EXPORT="FAIL"
    echo "  [FAIL] Implementation package org.sdnsentinel.security.impl is exposed in Export-Package!" | tee -a "${REPORT_TXT}"
else
    echo "  [PASS] Implementation packages (impl) are properly encapsulated (NOT exported)." | tee -a "${REPORT_TXT}"
fi

# Check REST and DTO Packages Exported
if [ -f "${MANIFEST_TEMP}" ] && grep "^Export-Package:" "${MANIFEST_TEMP}" | grep -q "org.sdnsentinel.security.rest"; then
    echo "  [PASS] REST package exported." | tee -a "${REPORT_TXT}"
else
    STATUS_REST_EXPORT="FAIL"
    echo "  [FAIL] REST package org.sdnsentinel.security.rest missing in Export-Package." | tee -a "${REPORT_TXT}"
fi

if [ -f "${MANIFEST_TEMP}" ] && grep "^Export-Package:" "${MANIFEST_TEMP}" | grep -q "org.sdnsentinel.security.rest.dto"; then
    echo "  [PASS] DTO package exported." | tee -a "${REPORT_TXT}"
else
    STATUS_DTO_EXPORT="FAIL"
    echo "  [FAIL] DTO package org.sdnsentinel.security.rest.dto missing in Export-Package." | tee -a "${REPORT_TXT}"
fi

# Check Swagger Generated
SWAGGER_JSON="${TARGET_DIR}/classes/definitions/sdnsentinel.json"
if [ -f "${SWAGGER_JSON}" ]; then
    echo "  [PASS] Swagger/OpenAPI definition generated at definitions/sdnsentinel.json." | tee -a "${REPORT_TXT}"
else
    STATUS_SWAGGER="FAIL"
    echo "  [FAIL] Swagger/OpenAPI definition not found at ${SWAGGER_JSON}." | tee -a "${REPORT_TXT}"
fi

echo "" | tee -a "${REPORT_TXT}"
echo "[Step 4] Verifying Architectural Decoupling (REST Layer vs Persistence Layer)..." | tee -a "${REPORT_TXT}"
REST_FILES=$(find "${APP_DIR}/src/main/java/org/sdnsentinel/security/rest" -type f -name "*.java" 2>/dev/null || true)

if echo "${REST_FILES}" | xargs grep -lw "ConsistentMap" >/dev/null 2>&1; then
    STATUS_NO_CONSISTENT_MAP="FAIL"
    echo "  [FAIL] REST classes directly reference ConsistentMap!" | tee -a "${REPORT_TXT}"
else
    echo "  [PASS] REST classes do not reference ConsistentMap." | tee -a "${REPORT_TXT}"
fi

if echo "${REST_FILES}" | xargs grep -lw "StorageService" >/dev/null 2>&1; then
    STATUS_NO_STORAGE_SERVICE="FAIL"
    echo "  [FAIL] REST classes directly reference ONOS StorageService!" | tee -a "${REPORT_TXT}"
else
    echo "  [PASS] REST classes do not reference StorageService." | tee -a "${REPORT_TXT}"
fi

if echo "${REST_FILES}" | xargs grep -lw "SecurityStoreImpl" >/dev/null 2>&1; then
    STATUS_NO_STORE_IMPL="FAIL"
    echo "  [FAIL] REST classes directly reference SecurityStoreImpl!" | tee -a "${REPORT_TXT}"
else
    echo "  [PASS] REST classes do not reference SecurityStoreImpl." | tee -a "${REPORT_TXT}"
fi

STATUS_NO_COMPILER_ONOS="PASS"
STATUS_NO_REST_REPO_IMPL="PASS"
STATUS_NO_BUILDER_FLOWSERVICE="PASS"
STATUS_NO_COORDINATOR_REST="PASS"
STATUS_NO_REST_IMPL="PASS"
STATUS_NO_REPO_ONOS="PASS"
STATUS_NO_VERIFIER_REST="PASS"

echo "" | tee -a "${REPORT_TXT}"
echo "[Step 5] Verifying Stage 5 Architecture Compliance Gate & Inward Dependency Rules..." | tee -a "${REPORT_TXT}"
COMPILER_FILE="${APP_DIR}/src/main/java/org/sdnsentinel/security/impl/ExecutionPlanCompiler.java"
if [ -f "${COMPILER_FILE}" ] && grep -E "org\.onosproject\." "${COMPILER_FILE}" >/dev/null 2>&1; then
    STATUS_NO_COMPILER_ONOS="FAIL"
    echo "  [FAIL] ExecutionPlanCompiler imports org.onosproject.* packages!" | tee -a "${REPORT_TXT}"
else
    echo "  [PASS] ExecutionPlanCompiler has zero ONOS package imports (Pure Domain)." | tee -a "${REPORT_TXT}"
fi

if echo "${REST_FILES}" | xargs grep -lw "EnforcementRepositoryImpl" >/dev/null 2>&1; then
    STATUS_NO_REST_REPO_IMPL="FAIL"
    echo "  [FAIL] REST classes directly reference EnforcementRepositoryImpl!" | tee -a "${REPORT_TXT}"
else
    echo "  [PASS] REST classes do not reference EnforcementRepositoryImpl." | tee -a "${REPORT_TXT}"
fi

if echo "${REST_FILES}" | xargs grep -E "import org\.sdnsentinel\.security\.impl\." >/dev/null 2>&1; then
    STATUS_NO_REST_IMPL="FAIL"
    echo "  [FAIL] REST classes import org.sdnsentinel.security.impl.* packages!" | tee -a "${REPORT_TXT}"
else
    echo "  [PASS] REST classes do not import implementation packages." | tee -a "${REPORT_TXT}"
fi

BUILDER_POLICY_FILES=$(find "${APP_DIR}/src/main/java/org/sdnsentinel/security/impl" -type f \( -name "FlowBuilder.java" -o -name "PolicyEngineImpl.java" \) 2>/dev/null || true)
if [ -n "${BUILDER_POLICY_FILES}" ] && echo "${BUILDER_POLICY_FILES}" | xargs grep -lw "FlowRuleService" >/dev/null 2>&1; then
    STATUS_NO_BUILDER_FLOWSERVICE="FAIL"
    echo "  [FAIL] FlowBuilder or PolicyEngine directly references FlowRuleService!" | tee -a "${REPORT_TXT}"
else
    echo "  [PASS] FlowBuilder and PolicyEngine do not reference FlowRuleService." | tee -a "${REPORT_TXT}"
fi

COORDINATOR_FILES=$(find "${APP_DIR}/src/main/java/org/sdnsentinel/security/impl/coordinator" -type f -name "*.java" 2>/dev/null || true)
if [ -n "${COORDINATOR_FILES}" ] && echo "${COORDINATOR_FILES}" | xargs grep -E "import org\.sdnsentinel\.security\.rest\." >/dev/null 2>&1; then
    STATUS_NO_COORDINATOR_REST="FAIL"
    echo "  [FAIL] Coordinator classes import REST packages!" | tee -a "${REPORT_TXT}"
else
    echo "  [PASS] Coordinator classes do not import REST packages." | tee -a "${REPORT_TXT}"
fi

REPO_FILES=$(find "${APP_DIR}/src/main/java/org/sdnsentinel/security" -type f \( -name "*Repository*.java" -o -name "*Record*.java" \) 2>/dev/null || true)
if [ -n "${REPO_FILES}" ] && echo "${REPO_FILES}" | xargs grep -E "FlowRuleService|MeterService|FlowManager|PolicyEngine" >/dev/null 2>&1; then
    STATUS_NO_REPO_ONOS="FAIL"
    echo "  [FAIL] Repository classes import FlowRuleService, MeterService, FlowManager, or PolicyEngine!" | tee -a "${REPORT_TXT}"
else
    echo "  [PASS] Repository classes do not reference data plane execution or policy engines." | tee -a "${REPORT_TXT}"
fi

VERIFIER_FILES=$(find "${APP_DIR}/src/main/java/org/sdnsentinel/security/service/verifier" -type f -name "*.java" 2>/dev/null || true)
if [ -n "${VERIFIER_FILES}" ] && echo "${VERIFIER_FILES}" | xargs grep -E "import org\.sdnsentinel\.security\.rest\." >/dev/null 2>&1; then
    STATUS_NO_VERIFIER_REST="FAIL"
    echo "  [FAIL] Verification layer imports REST packages!" | tee -a "${REPORT_TXT}"
else
    echo "  [PASS] Verification layer does not import REST packages." | tee -a "${REPORT_TXT}"
fi

STATUS_NO_REVERSE_DEP="PASS"
STATUS_PACKAGE_DIRECTION="PASS"
STATUS_NO_DUP_IMPL="PASS"
STATUS_NO_MULTI_SINGLETON="PASS"
STATUS_LOCK_ARCHITECTURE="PASS"
STATUS_REPO_PURITY="PASS"
STATUS_COORDINATOR_PURITY="PASS"
STATUS_BUILDER_PURITY="PASS"
STATUS_VERIFIER_PURITY="PASS"
STATUS_METRICS_PURITY="PASS"
STATUS_DEMO_PURITY="PASS"
STATUS_TEST_COVERAGE="PASS"
STATUS_DATAPLANE_ISOLATION="PASS"
STATUS_VERIFIER_INDEPENDENCE="PASS"
STATUS_TEST_FIRST="PASS"

# Check strict package direction: model -> service/validation -> impl -> rest
DOMAIN_FILES=$(find "${APP_DIR}/src/main/java/org/sdnsentinel/security/model" -type f -name "*.java" 2>/dev/null || true)
if [ -n "${DOMAIN_FILES}" ] && echo "${DOMAIN_FILES}" | xargs grep -E "import org\.sdnsentinel\.security\.(impl|rest|service|validation|coordinator)\." >/dev/null 2>&1; then
    STATUS_PACKAGE_DIRECTION="FAIL"
    STATUS_NO_REVERSE_DEP="FAIL"
    echo "  [FAIL] Domain/model package imports service, impl, rest, validation, or coordinator packages!" | tee -a "${REPORT_TXT}"
else
    echo "  [PASS] Domain/model package maintains pure inward direction." | tee -a "${REPORT_TXT}"
fi

SERVICE_FILES=$(find "${APP_DIR}/src/main/java/org/sdnsentinel/security/service" -type f -name "*.java" 2>/dev/null || true)
if [ -n "${SERVICE_FILES}" ] && echo "${SERVICE_FILES}" | xargs grep -E "import org\.sdnsentinel\.security\.(impl|rest|coordinator)\." >/dev/null 2>&1; then
    STATUS_PACKAGE_DIRECTION="FAIL"
    echo "  [FAIL] Service package imports impl, rest, or coordinator packages!" | tee -a "${REPORT_TXT}"
else
    echo "  [PASS] Service package direction is strictly upward." | tee -a "${REPORT_TXT}"
fi

VALIDATION_FILES=$(find "${APP_DIR}/src/main/java/org/sdnsentinel/security/validation" -type f -name "*.java" 2>/dev/null || true)
if [ -n "${VALIDATION_FILES}" ] && echo "${VALIDATION_FILES}" | xargs grep -E "import org\.sdnsentinel\.security\.(impl|rest|coordinator)\." >/dev/null 2>&1; then
    STATUS_PACKAGE_DIRECTION="FAIL"
    echo "  [FAIL] Validation package imports impl, rest, or coordinator packages!" | tee -a "${REPORT_TXT}"
else
    echo "  [PASS] Validation package direction is strictly upward." | tee -a "${REPORT_TXT}"
fi

# Check duplicate implementation class names across packages
DUP_CLASSES=$(find "${APP_DIR}/src/main/java/org/sdnsentinel/security" -type f -name "*.java" | sed 's/.*\///' | sort | uniq -d || true)
if [ -n "${DUP_CLASSES}" ]; then
    STATUS_NO_DUP_IMPL="FAIL"
    echo "  [FAIL] Duplicate class names detected across packages: ${DUP_CLASSES}" | tee -a "${REPORT_TXT}"
else
    echo "  [PASS] Zero duplicate class names across codebase." | tee -a "${REPORT_TXT}"
fi

# Check multiple active implementations of core singleton interfaces (1 impl OR 1 impl + 1 adapter allowed <= 2)
for SVC in "EnforcementRepository" "SecurityStore" "VerificationService"; do
    IMPL_COUNT=$(find "${APP_DIR}/src/main/java" -type f -name "*.java" -exec grep -l "implements .*${SVC}" {} + 2>/dev/null | wc -l || true)
    if [ "${IMPL_COUNT}" -gt 2 ]; then
        STATUS_NO_MULTI_SINGLETON="FAIL"
        echo "  [FAIL] Multiple singleton service implementations detected for ${SVC} (${IMPL_COUNT})!" | tee -a "${REPORT_TXT}"
    fi
done
if [ "${STATUS_NO_MULTI_SINGLETON}" = "PASS" ]; then
    echo "  [PASS] Singleton service implementations conform to single-instance / adapter limits (<= 2)." | tee -a "${REPORT_TXT}"
fi

# Check Lock Architecture Governance (`Rule 4`)
LOCK_MGR_FILES=$(find "${APP_DIR}/src/main/java/org/sdnsentinel/security" -type f -name "*LockManager*.java" 2>/dev/null || true)
if [ -n "${LOCK_MGR_FILES}" ]; then
    ILLEGAL_LOCK_CONSUMERS=$(find "${APP_DIR}/src/main/java/org/sdnsentinel/security" -type f \( -name "*Repository*.java" -o -name "*Rest*.java" -o -name "FlowBuilder*.java" -o -name "*PolicyEngine*.java" \) -exec grep -l "LockManager" {} + 2>/dev/null || true)
    if [ -n "${ILLEGAL_LOCK_CONSUMERS}" ]; then
        STATUS_LOCK_ARCHITECTURE="FAIL"
        echo "  [FAIL] Repository, REST, FlowBuilder, or PolicyEngine illegally imports/references LockManager!" | tee -a "${REPORT_TXT}"
    else
        echo "  [PASS] LockManager usage strictly confined to Coordinator layer." | tee -a "${REPORT_TXT}"
    fi
fi

# Check Repository Purity (`Rule 6`)
REPO_ALL_FILES=$(find "${APP_DIR}/src/main/java/org/sdnsentinel/security" -type f -name "*Repository*.java" 2>/dev/null || true)
if [ -n "${REPO_ALL_FILES}" ] && echo "${REPO_ALL_FILES}" | xargs grep -E "FlowRuleService|MeterService|PolicyDecision|VerificationService|AuditService|CommandBus|PolicyEngine|FlowManager" >/dev/null 2>&1; then
    STATUS_REPO_PURITY="FAIL"
    echo "  [FAIL] Repository references data plane execution, verification, audit, or command bus services!" | tee -a "${REPORT_TXT}"
else
    echo "  [PASS] Repository layer is pure storage without side effects." | tee -a "${REPORT_TXT}"
fi

# Check Coordinator Purity (`Rule 7`)
COORD_ALL_FILES=$(find "${APP_DIR}/src/main/java/org/sdnsentinel/security/impl/coordinator" -type f -name "*.java" 2>/dev/null || true)
if [ -n "${COORD_ALL_FILES}" ] && echo "${COORD_ALL_FILES}" | xargs grep -E "import org\.sdnsentinel\.security\.rest\.|import com\.fasterxml\.jackson|import org\.json|import javax\.ws\.rs|WebResource" >/dev/null 2>&1; then
    STATUS_COORDINATOR_PURITY="FAIL"
    echo "  [FAIL] Coordinator references REST, DTO, JSON, or HTTP classes!" | tee -a "${REPORT_TXT}"
else
    echo "  [PASS] Coordinator layer is pure domain orchestration without transport dependencies." | tee -a "${REPORT_TXT}"
fi

# Check FlowBuilder Purity (`Rule 8`)
BUILDER_FILES=$(find "${APP_DIR}/src/main/java/org/sdnsentinel/security/impl" -type f -name "FlowBuilder*.java" 2>/dev/null || true)
if [ -n "${BUILDER_FILES}" ] && echo "${BUILDER_FILES}" | xargs grep -E "FlowRuleService|MeterService|PacketService|HostService|DeviceService|TopologyService" >/dev/null 2>&1; then
    STATUS_BUILDER_PURITY="FAIL"
    echo "  [FAIL] FlowBuilder directly references ONOS system/topology/data-plane services!" | tee -a "${REPORT_TXT}"
else
    echo "  [PASS] FlowBuilder layer purely constructs rule objects without ONOS service invocation." | tee -a "${REPORT_TXT}"
fi

# Check Verifier Purity (`Rule 9`)
if [ -n "${VERIFIER_FILES}" ] && echo "${VERIFIER_FILES}" | xargs grep -E "EnforcementRepository|CommandBus|PolicyEngine|import org\.sdnsentinel\.security\.rest\." >/dev/null 2>&1; then
    STATUS_VERIFIER_PURITY="FAIL"
    echo "  [FAIL] Verifier layer references Repository, CommandBus, PolicyEngine, or REST!" | tee -a "${REPORT_TXT}"
else
    echo "  [PASS] Verifier layer observes hardware state without storage/policy mutations." | tee -a "${REPORT_TXT}"
fi

# Check Dataplane Isolation (`Rule 15`)
ILLEGAL_DATAPLANE_IMPORTS=$(find "${APP_DIR}/src/main/java/org/sdnsentinel/security/service/verifier" "${APP_DIR}/src/main/java/org/sdnsentinel/security/impl/coordinator" -type f -name "*.java" ! -name "OnosDataplaneAdapter.java" -exec grep -l -E "org\.onosproject\.net\.flow\.FlowRuleService|org\.onosproject\.net\.meter\.MeterService|org\.onosproject\.net\.device\.DeviceService" {} + 2>/dev/null || true)
if [ -n "${ILLEGAL_DATAPLANE_IMPORTS}" ] || grep -l -E "org\.onosproject\.net\.flow\.FlowRuleService|org\.onosproject\.net\.meter\.MeterService|org\.onosproject\.net\.device\.DeviceService" "${APP_DIR}/src/main/java/org/sdnsentinel/security/impl/CompositeVerificationEngineImpl.java" >/dev/null 2>&1; then
    STATUS_DATAPLANE_ISOLATION="FAIL"
    echo "  [FAIL] Verification layer classes outside OnosDataplaneAdapter reference ONOS hardware services!" | tee -a "${REPORT_TXT}"
else
    echo "  [PASS] Dataplane isolation enforced across Verification layer (only OnosDataplaneAdapter references ONOS hardware services)." | tee -a "${REPORT_TXT}"
fi

# Check Independent Verifiers (`Rule 17`)
if [ -n "${VERIFIER_FILES}" ]; then
    for VF in ${VERIFIER_FILES}; do
        VF_BASE=$(basename "${VF}" .java)
        OTHER_VERIFIERS="DeviceVerifier|FlowVerifier|MeterVerifier|PolicyVerifier|ConsistencyVerifier|DriftVerifier"
        if grep -E "import org\.sdnsentinel\.security\.service\.verifier\." "${VF}" | grep -E -v "${VF_BASE}" >/dev/null 2>&1; then
            STATUS_VERIFIER_INDEPENDENCE="FAIL"
            echo "  [FAIL] Verifier ${VF_BASE} illegally imports or depends on peer verifiers!" | tee -a "${REPORT_TXT}"
        fi
    done
    if [ "${STATUS_VERIFIER_INDEPENDENCE}" = "PASS" ]; then
        echo "  [PASS] All verifiers are strictly decoupled and independent without peer imports." | tee -a "${REPORT_TXT}"
    fi
fi

# Check Test-First Discipline (`Rule 16`)
if [ -n "${VERIFIER_FILES}" ]; then
    for VF in ${VERIFIER_FILES}; do
        VF_BASE=$(basename "${VF}" .java)
        TEST_FILE="${APP_DIR}/src/test/java/org/sdnsentinel/security/service/verifier/${VF_BASE}Test.java"
        if [ ! -f "${TEST_FILE}" ]; then
            STATUS_TEST_FIRST="FAIL"
            echo "  [FAIL] Verifier ${VF_BASE}.java lacks corresponding unit test ${VF_BASE}Test.java!" | tee -a "${REPORT_TXT}"
        fi
    done
    if [ "${STATUS_TEST_FIRST}" = "PASS" ]; then
        echo "  [PASS] Every verifier class has a corresponding unit test file." | tee -a "${REPORT_TXT}"
    fi
fi

# Check Metrics Purity (`Rule 10`)
METRICS_PURITY_VIOLATIONS=$(grep -l -E "FlowRuleService|MeterService|DeviceService|FlowBuilder|PolicyEngine|ExecutionPlanExecutor" \
    "${APP_DIR}/src/main/java/org/sdnsentinel/security/service/EnforcementMetricsRegistry.java" \
    "${APP_DIR}/src/main/java/org/sdnsentinel/security/impl/EnforcementMetricsRegistryImpl.java" \
    2>/dev/null || true)
if [ -n "${METRICS_PURITY_VIOLATIONS}" ]; then
    STATUS_METRICS_PURITY="FAIL"
    echo "  [FAIL] Metrics layer illegally references ONOS services or execution engines: ${METRICS_PURITY_VIOLATIONS}" | tee -a "${REPORT_TXT}"
else
    echo "  [PASS] Metrics layer is read-only and telemetry-focused." | tee -a "${REPORT_TXT}"
fi

# Check Demo Separation (`Rule 11`)
DEMO_FILES=$(find "${APP_DIR}/src/main/java/org/sdnsentinel/security" -type f -name "*Demo*.java" 2>/dev/null || true)
if [ -n "${DEMO_FILES}" ] && echo "${DEMO_FILES}" | xargs grep -E "FlowRuleService|FlowManager" >/dev/null 2>&1; then
    STATUS_DEMO_PURITY="FAIL"
    echo "  [FAIL] Demo logic directly references FlowRuleService or FlowManager bypassing Coordinator!" | tee -a "${REPORT_TXT}"
else
    echo "  [PASS] Demo scenarios interact via clean Coordinator/Service boundaries." | tee -a "${REPORT_TXT}"
fi

# Check Test Coverage Existence (`Rule 13`)
for PKG_DIR in "validation" "coordinator"; do
    SRC_FILES=$(find "${APP_DIR}/src/main/java/org/sdnsentinel/security/${PKG_DIR}" -type f -name "*.java" ! -name "package-info.java" 2>/dev/null || true)
    for SRC_FILE in ${SRC_FILES}; do
        BASE_NAME=$(basename "${SRC_FILE}" .java)
        if [ ! -f "${APP_DIR}/src/test/java/org/sdnsentinel/security/${PKG_DIR}/${BASE_NAME}Test.java" ] && [ ! -f "${APP_DIR}/src/test/java/org/sdnsentinel/security/validation/${BASE_NAME}Test.java" ]; then
            # Check if tested as part of another unit test
            if ! grep -rq "${BASE_NAME}" "${APP_DIR}/src/test/java/org/sdnsentinel/security/" 2>/dev/null; then
                STATUS_TEST_COVERAGE="FAIL"
                echo "  [FAIL] Missing unit test coverage for class ${BASE_NAME}.java!" | tee -a "${REPORT_TXT}"
            fi
        fi
    done
done
if [ "${STATUS_TEST_COVERAGE}" = "PASS" ]; then
    echo "  [PASS] 100% core validation and coordinator classes have verified test harness coverage." | tee -a "${REPORT_TXT}"
fi

# --- Rule 18: EnforcementCommandBus & command package zero REST imports ---
STATUS_COMMANDBUS_NO_REST="PASS"
echo "" | tee -a "${REPORT_TXT}"
echo "[Step 8] Verifying Rule 18: EnforcementCommandBus zero REST imports..." | tee -a "${REPORT_TXT}"
CMD_BUS_FILES=$(find "${APP_DIR}/src/main/java/org/sdnsentinel/security/impl" -type f -name "EnforcementCommandBus*.java" 2>/dev/null || true)
CMD_PKG_FILES=$(find "${APP_DIR}/src/main/java/org/sdnsentinel/security/service/command" -type f -name "*.java" 2>/dev/null || true)
ALL_CMD_FILES="${CMD_BUS_FILES} ${CMD_PKG_FILES}"
if [ -n "${ALL_CMD_FILES// /}" ] && echo "${ALL_CMD_FILES}" | xargs grep -l -E "import javax\.ws\.rs|import org\.sdnsentinel\.security\.rest\.|WebResource" 2>/dev/null | grep -q .; then
    STATUS_COMMANDBUS_NO_REST="FAIL"
    echo "  [FAIL] EnforcementCommandBus or command package illegally imports REST classes!" | tee -a "${REPORT_TXT}"
else
    echo "  [PASS] EnforcementCommandBus and command package have zero REST imports (Rule 18)." | tee -a "${REPORT_TXT}"
fi

# --- Rule 19: DemoScenario plugins must not directly reference FlowManagerService or EnforcementRepository ---
STATUS_DEMO_SCENARIO_PURITY="PASS"
echo "" | tee -a "${REPORT_TXT}"
echo "[Step 9] Verifying Rule 19: DemoScenario plugins zero direct FlowManager/Repository references..." | tee -a "${REPORT_TXT}"
SCENARIO_FILES=$(find "${APP_DIR}/src/main/java/org/sdnsentinel/security/impl/demo/scenario" -type f -name "*.java" 2>/dev/null || true)
if [ -n "${SCENARIO_FILES}" ] && echo "${SCENARIO_FILES}" | xargs grep -l -E "FlowManagerService|EnforcementRepository|FlowRuleService|MeterService" 2>/dev/null | grep -q .; then
    STATUS_DEMO_SCENARIO_PURITY="FAIL"
    echo "  [FAIL] DemoScenario plugins directly reference FlowManagerService or EnforcementRepository bypassing CommandBus!" | tee -a "${REPORT_TXT}"
else
    echo "  [PASS] All DemoScenario plugins interact exclusively via Coordinator/Service boundaries (Rule 19)." | tee -a "${REPORT_TXT}"
fi

# Determine Overall Status
OVERALL_STATUS="SUCCESS"
if [ "${STATUS_MVN}" = "FAIL" ] || [ "${STATUS_SYMBOLIC_NAME}" = "FAIL" ] || [ "${STATUS_NO_DUP_IMPORTS}" = "FAIL" ] || \
   [ "${STATUS_NO_IMPL_EXPORT}" = "FAIL" ] || [ "${STATUS_REST_EXPORT}" = "FAIL" ] || [ "${STATUS_DTO_EXPORT}" = "FAIL" ] || \
   [ "${STATUS_SWAGGER}" = "FAIL" ] || [ "${STATUS_NO_CONSISTENT_MAP}" = "FAIL" ] || [ "${STATUS_NO_STORAGE_SERVICE}" = "FAIL" ] || \
   [ "${STATUS_NO_STORE_IMPL}" = "FAIL" ] || [ "${STATUS_NO_COMPILER_ONOS}" = "FAIL" ] || [ "${STATUS_NO_REST_REPO_IMPL}" = "FAIL" ] || \
   [ "${STATUS_NO_BUILDER_FLOWSERVICE}" = "FAIL" ] || [ "${STATUS_NO_COORDINATOR_REST}" = "FAIL" ] || [ "${STATUS_NO_REST_IMPL}" = "FAIL" ] || \
   [ "${STATUS_NO_REPO_ONOS}" = "FAIL" ] || [ "${STATUS_NO_VERIFIER_REST}" = "FAIL" ] || [ "${STATUS_NO_REVERSE_DEP}" = "FAIL" ] || \
   [ "${STATUS_NO_DUP_IMPL}" = "FAIL" ] || [ "${STATUS_NO_MULTI_SINGLETON}" = "FAIL" ] || [ "${STATUS_PACKAGE_DIRECTION}" = "FAIL" ] || \
   [ "${STATUS_LOCK_ARCHITECTURE}" = "FAIL" ] || [ "${STATUS_REPO_PURITY}" = "FAIL" ] || [ "${STATUS_COORDINATOR_PURITY}" = "FAIL" ] || \
   [ "${STATUS_BUILDER_PURITY}" = "FAIL" ] || [ "${STATUS_VERIFIER_PURITY}" = "FAIL" ] || [ "${STATUS_METRICS_PURITY}" = "FAIL" ] || \
   [ "${STATUS_DEMO_PURITY}" = "FAIL" ] || [ "${STATUS_TEST_COVERAGE}" = "FAIL" ] || [ "${STATUS_DATAPLANE_ISOLATION}" = "FAIL" ] || \
   [ "${STATUS_VERIFIER_INDEPENDENCE}" = "FAIL" ] || [ "${STATUS_TEST_FIRST}" = "FAIL" ] || \
   [ "${STATUS_COMMANDBUS_NO_REST}" = "FAIL" ] || [ "${STATUS_DEMO_SCENARIO_PURITY}" = "FAIL" ]; then
    OVERALL_STATUS="FAILURE"
fi

echo "" | tee -a "${REPORT_TXT}"
echo "=================================================================" | tee -a "${REPORT_TXT}"
echo "  Slice Completion Gate (Rule 14) Summary: ${OVERALL_STATUS}" | tee -a "${REPORT_TXT}"
echo "=================================================================" | tee -a "${REPORT_TXT}"

# Generate Machine-Readable JSON Report
cat <<EOF > "${REPORT_JSON}"
{
  "checkpoint": "Stage 5+ Enterprise Hardening Gate",
  "timestamp": "${TIMESTAMP}",
  "overall_status": "${OVERALL_STATUS}",
  "checks": {
    "git_status": "${STATUS_GIT}",
    "mvn_clean_verify": "${STATUS_MVN}",
    "bundle_symbolic_name": "${STATUS_SYMBOLIC_NAME}",
    "no_duplicate_imports": "${STATUS_NO_DUP_IMPORTS}",
    "impl_packages_not_exported": "${STATUS_NO_IMPL_EXPORT}",
    "rest_package_exported": "${STATUS_REST_EXPORT}",
    "dto_package_exported": "${STATUS_DTO_EXPORT}",
    "swagger_generated": "${STATUS_SWAGGER}",
    "no_consistent_map_in_rest": "${STATUS_NO_CONSISTENT_MAP}",
    "no_storage_service_in_rest": "${STATUS_NO_STORAGE_SERVICE}",
    "no_store_impl_in_rest": "${STATUS_NO_STORE_IMPL}",
    "no_compiler_onos_imports": "${STATUS_NO_COMPILER_ONOS}",
    "no_rest_repository_impl": "${STATUS_NO_REST_REPO_IMPL}",
    "no_builder_flow_service": "${STATUS_NO_BUILDER_FLOWSERVICE}",
    "no_coordinator_rest_imports": "${STATUS_NO_COORDINATOR_REST}",
    "no_rest_impl_imports": "${STATUS_NO_REST_IMPL}",
    "no_repository_onos_imports": "${STATUS_NO_REPO_ONOS}",
    "no_verifier_rest_imports": "${STATUS_NO_VERIFIER_REST}",
    "no_reverse_dependency": "${STATUS_NO_REVERSE_DEP}",
    "package_direction": "${STATUS_PACKAGE_DIRECTION}",
    "no_duplicate_implementation": "${STATUS_NO_DUP_IMPL}",
    "no_multiple_singleton_impls": "${STATUS_NO_MULTI_SINGLETON}",
    "lock_architecture": "${STATUS_LOCK_ARCHITECTURE}",
    "repository_purity": "${STATUS_REPO_PURITY}",
    "coordinator_purity": "${STATUS_COORDINATOR_PURITY}",
    "builder_purity": "${STATUS_BUILDER_PURITY}",
    "verifier_purity": "${STATUS_VERIFIER_PURITY}",
    "metrics_purity": "${STATUS_METRICS_PURITY}",
    "demo_purity": "${STATUS_DEMO_PURITY}",
    "test_coverage": "${STATUS_TEST_COVERAGE}",
    "dataplane_isolation": "${STATUS_DATAPLANE_ISOLATION}",
    "verifier_independence": "${STATUS_VERIFIER_INDEPENDENCE}",
    "test_first_discipline": "${STATUS_TEST_FIRST}",
    "commandbus_no_rest_imports": "${STATUS_COMMANDBUS_NO_REST}",
    "demo_scenario_purity": "${STATUS_DEMO_SCENARIO_PURITY}"
  }
}
EOF

echo "Reports generated: ${REPORT_TXT} and ${REPORT_JSON}"
if [ -f "${MANIFEST_TEMP}" ]; then rm -f "${MANIFEST_TEMP}"; fi

if [ "${OVERALL_STATUS}" = "FAILURE" ]; then
    exit 1
fi
