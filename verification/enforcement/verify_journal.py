#!/usr/bin/env python3
"""
SDN SENTINEL — Phase 5J: Journal Verification
Verifies the Enforcement Journal and Audit Logs for a specific target.
"""
import os
import json

JOURNAL_PATH = "/home/mahanth-s/sdnproject/enforcement_journal.json"
AUDIT_LOG = "/home/mahanth-s/sdnproject/logs/audit.log"

def header(title):
    print(f"\n{'='*80}")
    print(f"  {title}")
    print(f"{'='*80}")

def verify_journal(target_ip="10.10.10.1"):
    header("Phase 5J: Journal and Audit Verification")
    
    print(f"Target IP: {target_ip}\n")
    
    print("1. Enforcement Journal (enforcement_journal.json)")
    journal_entries = []
    if os.path.exists(JOURNAL_PATH):
        try:
            with open(JOURNAL_PATH) as f:
                journal = json.load(f)
            journal_entries = [e for e in journal if e.get("ip") == target_ip or e.get("mac") == target_ip]
        except Exception as e:
            print(f"  Error reading journal: {e}")
    else:
        print("  Journal file does not exist.")
        
    print(f"  Found {len(journal_entries)} entries for {target_ip}.")
    for e in journal_entries[-3:]:
        print(f"    [{e.get('timestamp')}] Action={e.get('action')} Status={e.get('status')}")
        
    print("\n2. Audit Log (logs/audit.log)")
    audit_entries = []
    if os.path.exists(AUDIT_LOG):
        try:
            with open(AUDIT_LOG) as f:
                lines = f.readlines()
            audit_entries = [l.strip() for l in lines if target_ip in l]
        except Exception as e:
            print(f"  Error reading audit log: {e}")
    else:
        print("  Audit log does not exist.")
        
    print(f"  Found {len(audit_entries)} entries for {target_ip}.")
    for l in audit_entries[-3:]:
        print(f"    {l}")
        
    print("\nSubsystem  : Verification Engine")
    print("Expected   : At least 1 entry in journal and audit log after enforcement")
    print(f"Observed   : {len(journal_entries)} journal entries, {len(audit_entries)} audit entries")
    
    if len(journal_entries) > 0 and len(audit_entries) > 0:
        print("Evidence   : Both journal and audit logs contain records.")
        print("Conclusion : Verification engine is journaling actions properly.")
        print("Next Stage : verify_dashboard_sync.py")
    elif len(journal_entries) > 0:
        print("Evidence   : Journal exists but no audit log.")
        print("Conclusion : Partial failure. Audit logger may be broken.")
    else:
        print("Evidence   : No journal entries found.")
        print("Conclusion : The 'Verify' step of the policy transaction failed or was never reached.")

if __name__ == "__main__":
    verify_journal()
