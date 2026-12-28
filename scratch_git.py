import subprocess

def run_cmd(cmd):
    try:
        return subprocess.check_output(cmd, shell=True, text=True, stderr=subprocess.STDOUT)
    except Exception as e:
        return str(e)

# List all commits
commits = run_cmd("git rev-list --all").strip().split("\n")
print(f"Found {len(commits)} commits.")

found = False
for commit in commits:
    if not commit: continue
    # Search for files in this commit
    files = run_cmd(f"git ls-tree -r --name-only {commit}").strip().split("\n")
    for f in files:
        if not f.endswith(".py"): continue
        content = run_cmd(f"git show {commit}:{f}")
        if "anomaly_weight" in content or "risk_score" in content:
            print(f"FOUND IN COMMIT {commit}, FILE {f}!")
            # Print lines containing it
            lines = content.split("\n")
            for idx, line in enumerate(lines):
                if "anomaly_weight" in line or "risk_score" in line:
                    print(f"  Line {idx+1}: {line}")
            found = True

if not found:
    print("Not found in any python file in git history!")
