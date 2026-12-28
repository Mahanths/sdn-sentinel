#!/bin/bash
OUTPUT="forensic_report.txt"
echo "FORENSIC RECOVERY REPORT - api_server.py" > $OUTPUT
echo "======================================" >> $OUTPUT

# 1. Antigravity working directories
echo "[*] Searching working directories..." >> $OUTPUT
find ~/.gemini/ -type f -name "*api_server.py*" 2>/dev/null | while read file; do
    echo "Found: $file" >> $OUTPUT
    stat -c 'Size: %s bytes | Modified: %y' "$file" >> $OUTPUT
    sha256sum "$file" >> $OUTPUT
    echo "---" >> $OUTPUT
done

# 2. VS Code history
echo "[*] Searching VS Code History..." >> $OUTPUT
find ~/.config/Code/User/History ~/.vscode-server/data/User/History -type f 2>/dev/null | xargs grep -l "Phase5PredictionRequest" >> $OUTPUT 2>/dev/null || echo "No matches found in VS Code history." >> $OUTPUT
echo "---" >> $OUTPUT

# 3. Git forensic analysis
echo "[*] Git Forensic Analysis..." >> $OUTPUT
echo "Running git log --all..." >> $OUTPUT
git log --all -p -- brain/api_server.py | grep -B 2 -A 2 "Phase5PredictionRequest" >> $OUTPUT 2>/dev/null || echo "No matches in git log." >> $OUTPUT
echo "Running git fsck..." >> $OUTPUT
git fsck --dangling 2>/dev/null | awk '/dangling blob/ {print $3}' | while read blob; do git show $blob 2>/dev/null | grep -q "Phase5PredictionRequest" && echo "Found in blob: $blob" >> $OUTPUT; done
echo "---" >> $OUTPUT

# 4. Temporary files
echo "[*] Searching temporary files in repo..." >> $OUTPUT
find . -type f \( -name "*.bak" -o -name "*.orig" -o -name "*.tmp" -o -name "*.old" -o -name "*.rej" -o -name "*.patch" \) -name "*api_server*" 2>/dev/null >> $OUTPUT
echo "---" >> $OUTPUT

echo "Scan complete." >> $OUTPUT
