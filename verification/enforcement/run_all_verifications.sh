#!/bin/bash
echo "================================================================================"
echo "  SDN SENTINEL — Phase 5I Final Root Cause Verification Suite"
echo "================================================================================"

echo -e "\n\n[1/5] EXACT OPENFLOW SELECTOR DUMP"
echo "  (Print the exact match fields of the installed rule)"
python3 verification/enforcement/verify_openflow_selector.py

echo -e "\n\n[2/5] COUNTER CONSISTENCY (ONOS vs OVS)"
echo "  (Are counters zero in both, or only in ONOS?)"
python3 verification/enforcement/verify_counter_consistency.py

echo -e "\n\n[3/5] PACKET vs SELECTOR COMPARISON"
echo "  (Capture real packet from h3 and compare fields against selector)"
echo "  NOTE: Run 'mininet> h3 ping 10.10.10.102' in a separate terminal first."
python3 verification/enforcement/verify_packet_vs_selector.py

echo -e "\n\n[4/5] TABLE PIPELINE TRACE (requires passwordless sudo)"
echo "  (Does a simulated packet from h3 hit the DROP rule?)"
python3 verification/enforcement/verify_table_pipeline.py

echo -e "\n\n[5/5] ENFORCEMENT EFFECTIVENESS FINAL"
python3 verification/enforcement/verify_enforcement_effectiveness.py

echo -e "\n\n================================================================================"
echo "  Verification complete."
echo "================================================================================"\

