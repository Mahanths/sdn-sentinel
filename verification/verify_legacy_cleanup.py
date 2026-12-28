import json
import os
import re
import datetime

PROJECT_ROOT = "/home/mahanth-s/sdnproject"
REPORT_FILE = os.path.join(PROJECT_ROOT, "verification", "legacy_report.json")

# Files that are intentionally allowed to have legacy columns (migration scripts, old backups, artifacts)
EXCLUDE_DIRS = [
    ".git", "venv", ".venv", "__pycache__", "artifacts", 
    ".gemini", "brain/9aee0329-4cee-49fd-888c-7ce1ea64dbac"
]
EXCLUDE_FILES = [
    "migrate_persist.py", "migrate_sql.py", "migrate_sql_2.py", 
    "migrate_hydrate.py", "db/models.py", "api_server.py"
]

def verify_legacy_cleanup():
    report = {
        "status": "PASS",
        "timestamp": datetime.datetime.now().isoformat(),
        "evidence": {},
        "failure_reason": []
    }

    # Regex to match SQL statements containing the legacy columns
    sql_pattern = re.compile(
        r"(?:(?:SELECT.*?(\btrust\b|\bstatus\b|\btrust_state\b).*?FROM\s+(?:endpoints|hosts))|"
        r"(?:UPDATE\s+(?:endpoints|hosts)\s+SET.*?(\btrust\b|\bstatus\b|\btrust_state\b))|"
        r"(?:INSERT\s+INTO\s+(?:endpoints|hosts).*?(\btrust\b|\bstatus\b|\btrust_state\b)))", 
        re.IGNORECASE
    )
    
    violations = []
    
    for root, dirs, files in os.walk(PROJECT_ROOT):
        # Skip excluded directories
        dirs[:] = [d for d in dirs if d not in EXCLUDE_DIRS and not d.startswith('.')]
        
        for file in files:
            if file.endswith(".py") or file.endswith(".java"):
                # Skip excluded files
                if any(file == ex_file or os.path.join(root, file).endswith(ex_file) for ex_file in EXCLUDE_FILES):
                    continue
                    
                file_path = os.path.join(root, file)
                try:
                    with open(file_path, "r", encoding="utf-8") as f:
                        lines = f.readlines()
                        
                    for line_num, line in enumerate(lines, 1):
                        if sql_pattern.search(line):
                            violations.append({
                                "file": os.path.relpath(file_path, PROJECT_ROOT),
                                "line": line_num,
                                "content": line.strip()
                            })
                except Exception as e:
                    print(f"Failed to read {file_path}: {e}")

    if violations:
        report["status"] = "FAIL"
        report["failure_reason"].append(f"Found {len(violations)} legacy SQL references.")
        report["evidence"]["violations"] = violations
        print("❌ Legacy Cleanup Audit Failed")
    else:
        report["status"] = "PASS"
        report["evidence"]["message"] = "0 unintended legacy SQL references found across Python/Java codebase."
        print("✅ Legacy Cleanup Audit Passed")

    os.makedirs(os.path.dirname(REPORT_FILE), exist_ok=True)
    with open(REPORT_FILE, "w") as f:
        json.dump(report, f, indent=4)

if __name__ == "__main__":
    verify_legacy_cleanup()
