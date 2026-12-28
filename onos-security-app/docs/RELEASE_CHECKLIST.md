# SDN Sentinel — Production Release & Tagging Checklist (`RELEASE_CHECKLIST.md`)

> [!IMPORTANT]
> **Release Governance (`Rule 14` & `Definition of Frozen`)**
> No git version tag (`e.g., v6.0.0`) or production artifact release may be created until every single item in this checklist is verified (`[VERIFIED]`) with exact terminal evidence.

---

## Mandatory Release Readiness Checklist

- [ ] ✓ **Step 1 (`mvn clean test`)**: Execute full clean test suite across all modules (`onos-security-app`). Confirm `100%` pass rate with `0 failures, 0 errors, 0 skipped`. Record execution time (`< 15s`).
- [ ] ✓ **Step 2 (`bash tests/check_ci.sh`)**: Execute the 18-point governance compliance check (`Rule 1` through `Rule 18`). Confirm exact output `OVERALL_STATUS = SUCCESS` and `Exit code: 0`.
- [ ] ✓ **Step 3 (`walkthrough.md`)**: Verify walkthrough document is updated with exact terminal outputs, clean architectural diagrams, and strict tripartite labels (`[ARCHITECTURE]`, `[IMPLEMENTED]`, `[VERIFIED]`).
- [ ] ✓ **Step 4 (`docs/verification_evidence.md`)**: Record the exact commit hash, Maven version (`3.9.x`), Java version (`21`), OS platform (`Linux`), test count (`134+`), and build duration in the Evidence Ledger.
- [ ] ✓ **Step 5 (`docs/adr/ADR_INDEX.md`)**: Verify all architectural additions made during the slice have corresponding accepted or frozen Architecture Decision Records (`ADR-***`).
- [ ] ✓ **Step 6 (`docs/technical_debt.md`)**: Review Technical Debt Register to confirm zero untracked `TODO` comments or high-priority unresolved items exist in source code.
- [ ] ✓ **Step 7 (`REST & Swagger Schema Check`)**: Verify Swagger API definition (`sdnsentinel.json`) matches exact REST endpoints and error codes (`ERROR_CODE_REGISTRY.md`).
- [ ] ✓ **Step 8 (`Git Tag & Archival`)**: Create annotated git tag (`git tag -a v6.0.0 -m "Inspection-Ready Stage 6 Release"`) and export verification logs for presentation archival.
