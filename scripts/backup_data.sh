#!/bin/bash
# BACKUP SCRIPT - Run this regularly to protect your data!

BACKUP_DIR="/backup/sdnproject_data"
SOURCE_DIR="/home/mahanth-s/sdnproject/data"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)

echo "🔒 Starting secure backup of internal datasets..."

# Create backup
mkdir -p "$BACKUP_DIR"
cp -r "$SOURCE_DIR" "$BACKUP_DIR/data_backup_$TIMESTAMP"

# Create manifest
cat > "$SOURCE_DIR/MANIFEST.yml" << 'EOF'
backup_strategy:
  frequency: "daily"
  locations:
    - external_drive: "/backup/sdnproject_data"
    - cloud: "gdrive/aws_s3"
    - git: "git-lfs"
  
  datasets:
    - name: "internal_benign_traffic"
      location: "data/collected/benign_*.csv"
      criticality: "CRITICAL"
      description: "Real internal network benign traffic"
      last_backup: "TIMESTAMP"
      size_mb: "500"
      
protection_rules:
  - "NEVER run rm -rf without 3x manual backups"
  - "ALWAYS use git-lfs for large data files"
  - "WEEKLY cloud upload required"
  - "MONTHLY external drive backup required"

EOF

echo "✅ Backup complete!"
echo "📁 Backup saved to: $BACKUP_DIR/data_backup_$TIMESTAMP"
echo "📝 Manifest created at: $SOURCE_DIR/MANIFEST.yml"
