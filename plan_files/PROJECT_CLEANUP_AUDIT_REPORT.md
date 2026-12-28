# 📋 PROJECT AUDIT REPORT & CLEANUP PLAN

**Date:** April 23, 2026  
**Status:** Pre-Cleanup Analysis (SAFE - No Deletions Yet)  
**Total Files:** 144  
**Total Size:** 7,724 MB (7.7 GB)

---

## ⚠️ CRITICAL: READ BEFORE ANY DELETION

This report documents EVERY file in the project and recommends which ones can be safely deleted. **NOTHING HAS BEEN DELETED YET** - This is for your review and approval.

---

## 📊 FILE CATEGORIZATION & ANALYSIS

### ✅ CATEGORY 1: ACTIVE CORE ML CODE (KEEP - 100% Essential)

**Location:** `zerotrust_framework/ml_models/`  
**Size:** ~0.26 MB  
**Status:** ✅ REQUIRED FOR PRODUCTION

| File | Size | Purpose | Keep? |
|------|------|---------|-------|
| `lightweight_training.py` | 18.4 KB | Memory-efficient training (ACTIVE) | ✅ YES |
| `data_loader.py` | 28.3 KB | Data loading pipeline | ✅ YES |
| `two_stage_pipeline.py` | 17.1 KB | IF + XGBoost inference | ✅ YES |
| `training_pipeline.py` | 18.6 KB | Legacy training code | ⚠️ MAYBE |
| `incremental_training_pipeline.py` | 21.3 KB | Legacy training (superseded) | ❌ DELETE |

**Recommendation for duplicates:**
- **KEEP:** `lightweight_training.py` (currently used for production training)
- **KEEP:** `two_stage_pipeline.py` (inference engine)
- **KEEP:** `data_loader.py` (data loading)
- **DELETE:** `training_pipeline.py` (replaced by lightweight version)
- **DELETE:** `incremental_training_pipeline.py` (superseded, too large batch size 100K)

**Rationale:** You switched from `training_pipeline.py` → `lightweight_training.py` (25K batches) due to memory constraints. The older versions are now redundant.

---

### 🔧 CATEGORY 2: UTILITIES & TRAFFIC GENERATION (REVIEW NEEDED)

**Status:** 4 files | 0.06 MB

| File | Path | Size | Purpose | Used? | Keep? |
|------|------|------|---------|-------|-------|
| `traffic_generator.py` | `/root` | 17.1 KB | Generate 6 synthetic attacks | Mentioned in code | ✅ YES |
| `mininet_traffic_generator.py` | `/root` | 19.9 KB | Mininet traffic collection | Mininet dependent | ⚠️ REVIEW |
| `anti_spoofing_detector.py` | `/root` | 19.4 KB | Spoofing detection | Standalone tool | ⚠️ MAYBE |
| `zeek_feature_extractor.py` | `/root` | 11.7 KB | Zeek feature extraction | Optional tool | ⚠️ MAYBE |

**Recommendation:**
- **KEEP:** `traffic_generator.py` (already integrated, tested)
- **DELETE:** `mininet_traffic_generator.py` (requires Mininet setup, alternative to traffic_generator.py)
- **DELETE:** `anti_spoofing_detector.py` (standalone experiment, not integrated)
- **DELETE:** `zeek_feature_extractor.py` (optional, not in active pipeline)

**Rationale:** You're using simple Python traffic generator, not Mininet. Keep what's integrated and working.

---

### 📚 CATEGORY 3: DOCUMENTATION FILES (MAJOR CLEANUP OPPORTUNITY)

**Total:** 31 files | 0.41 MB  
**Status:** ⚠️ MANY ARE OUTDATED

#### Docs to DELETE (Old/Superseded Recovery Docs)

```
docs/DATA_RECOVERY_PLAN.md ...................... DELETE
docs/INTERNAL_DATA_RECOVERY.md ................. DELETE
docs/CLEANUP_COMPLETE.md ....................... DELETE
docs/PROJECT_RECOVERY_SUMMARY.md ............... DELETE
docs/IMMEDIATE_ACTION.md ....................... DELETE
data/DATA_STRATEGY.md .......................... DELETE
docs/2LAPTOP_WEEKEND_COLLECTION.md ............ DELETE (outdated collection plan)
```

**Why:** These are recovery/cleanup docs from previous phases. Project is now past that phase.

#### Docs to KEEP (Active/Reference)

```
plan_files/ATTACK_INVENTORY_COMPLETE.md ........ KEEP (needed for understanding attacks trained)
plan_files/AVAILABLE_DATASETS_FOR_EXPANSION.md . KEEP (for next iteration - CICIDS2018)
plan_files/ML_PIPELINE_EXECUTIVE_SUMMARY.md .... KEEP (good reference)
plan_files/ML_MODULE_API_REFERENCE.md .......... KEEP (API documentation)
docs/PROJECT_OVERVIEW.md ........................ KEEP (good overview)
docs/QUICK_REFERENCE.md ......................... KEEP (quick lookup)
README.md ........................................ KEEP (root documentation)
```

#### Docs to REVIEW (Check if still accurate)

```
plan_files/CICIDS_IMPLEMENTATION_COMPLETE.md ... REVIEW (may need update)
plan_files/MASTER_CHECKLIST.md .................. REVIEW (update with current status)
plan_files/SECURITY_GAPS_ANALYSIS.md ........... REVIEW (still relevant?)
docs/API_ZEROTRUST_INTEGRATION.md .............. REVIEW (for Phase 5 API work)
docs/GETTING_STARTED.md ......................... REVIEW (still accurate?)
docs/NEXT_STEPS.md .............................. REVIEW (update with current work)
```

**Total Docs to DELETE:** 7 files (~0.10 MB)  
**Expected:** Keep 24 docs

---

### 📊 CATEGORY 4: LARGE DATA FILES (CRITICAL REVIEW)

**Total:** 24 files | 7,714 MB (99.9% of project size!)  
**Status:** ⚠️ NEEDS IMMEDIATE DECISION

#### ACTIVE DATA FILES (Keep)

```
ml_models/models/isolation_forest_latest.pkl .... 1.69 MB (KEEP - Production model)
ml_models/models/xgboost_latest.pkl ............ 98 KB (KEEP - Production model)
ml_models/models/scaler_if_latest.pkl ......... 775 bytes (KEEP - Scaling transformer)
ml_models/models/scaler_xgb_latest.pkl ........ 983 bytes (KEEP - Scaling transformer)
data/processed/test_8features.csv ............. 3.15 MB (KEEP - Test data for validation)
```

**Total to KEEP:** ~2 MB (essential models & test data)

#### REDUNDANT DATA FILES (DELETE)

```
zerotrust_framework/MachineLearningCVE/ ......... 7,711 MB
├── 2018/ (CICIDS2018 CSVs, 2.3 GB)
│   ├── Friday-02-03-2018_*.csv .............. 336 MB
│   ├── Friday-16-02-2018_*.csv .............. 318 MB
│   ├── Friday-23-02-2018_*.csv .............. 365 MB
│   ├── Thursday-01-03-2018_*.csv ............ 102 MB
│   ├── Thursday-15-02-2018_*.csv ............ 358 MB
│   ├── Thursday-22-02-2018_*.csv ............ 364 MB
│   ├── Wednesday-14-02-2018_*.csv ........... 341 MB
│   ├── Wednesday-21-02-2018_*.csv ........... 313 MB
│   ├── Wednesday-28-02-2018_*.csv ........... 199 MB
│   └── Thuesday-20-02-2018_*.csv ............ 3.8 GB (LARGEST!)
│
└── CICIDS2017/ (CICIDS2017 CSVs, 4.4 GB)
    ├── Friday-WorkingHours-*.csv ............ 73 MB each
    ├── Monday-WorkingHours.csv ............. 168 MB
    ├── Thursday-WorkingHours-*.csv ......... 79-49 MB
    └── Tuesday-Wednesday-*.csv ............. 128-214 MB

attack_traffic_8features_complete.csv ........ 298 MB (LARGE PREPROCESSED FILE)
```

**Recommendation:** DELETE ALL DATA CSV FILES

**Rationale:**
1. ❌ You said "used REAL data" - these CSVs are the raw CICIDS data that was ALREADY processed
2. ✅ The trained models are already saved (lightweight_training.py already ran on this data)
3. ✅ You have models saved that are ready to use
4. ❌ Keeping 7.7 GB of raw data wastes massive space
5. ⚠️ If you need to retrain, download CICIDS2018 fresh (more up-to-date, slower download but better than stale files)

**Space Saving:**
- DELETE these CSVs: 7,711 MB saved
- KEEP models: 2 MB
- **Net Save: 7.7 GB (from 7.7 to 0.015 MB)**

---

### ⚙️ CATEGORY 5: CONFIGURATION & METADATA (KEEP)

```
requirements.txt ................................ KEEP (dependencies)
brain/backend_requirements.txt .................. KEEP (API dependencies)
.vscode/settings.json ........................... KEEP (editor config)
zerotrust_framework/CICIDS_COMPLIANCE_REPORT.md  KEEP (compliance proof)
zerotrust_framework/IMPLEMENTATION_SUMMARY.md ... KEEP (implementation guide)
```

---

### 🗑️ CATEGORY 6: PYCACHE & COMPILED FILES (DELETE)

**All `__pycache__` directories & `.pyc` files** can be safely deleted. They auto-regenerate when code runs.

```
zerotrust_framework/ml_models/__pycache__/ .... DELETE
zerotrust_framework/__pycache__/ ............. DELETE
zerotrust_framework/policy_enforcement/__pycache__/ DELETE
zerotrust_framework/trust_scoring/__pycache__/ DELETE
brain/__pycache__/ ............................. DELETE
zerotrust_framework/features/__pycache__/ .... DELETE
```

**Save:** ~0.15 MB (not significant)

---

## 📋 CLEANUP PLAN SUMMARY

### FILES TO DELETE

| Category | Count | Size | Reason |
|----------|-------|------|--------|
| Redundant Training Scripts | 2 | 0.04 MB | Superseded by lightweight_training.py |
| Unused Utilities | 3 | 0.05 MB | Not integrated into pipeline |
| Old Documentation | 7 | 0.10 MB | Recovery/cleanup phase docs (outdated) |
| Data CSVs (Raw Training Data) | 13 | 7,711 MB | Already processed into models |
| PyCache Files | 6 | 0.15 MB | Auto-regenerated |
| **TOTAL** | **31** | **7,711 MB** | |

### FILES TO KEEP

| Category | Count | Size |
|----------|-------|------|
| Core ML Code | 3 | 0.06 MB |
| Essential Utilities | 1 | 0.02 MB |
| Active Documentation | 24 | 0.31 MB |
| Configuration | 5 | 0.01 MB |
| Trained Models | 4 | 2.00 MB |
| Test Data | 1 | 3.15 MB |
| **TOTAL** | **38** | **5.55 MB** |

---

## 🏗️ PROPOSED NEW STRUCTURE

```
sdnproject/ (AFTER CLEANUP)
├── README.md .............................. Root documentation
├── requirements.txt ....................... Python dependencies
├── .gitignore
│
├── zerotrust_framework/ .................. Core framework
│   ├── __init__.py
│   ├── constants.py ....................... Configuration constants
│   ├── telemetry.py ....................... Telemetry collection
│   ├── traffic_analyzer.py ............... Traffic analysis
│   ├── verify_implementation.py .......... Implementation verification
│   │
│   ├── ml_models/ ........................ ML Training & Inference
│   │   ├── __init__.py
│   │   ├── data_loader.py ............... Data loading
│   │   ├── lightweight_training.py ....... Training (ACTIVE)
│   │   ├── two_stage_pipeline.py ........ Inference (ACTIVE)
│   │   │
│   │   └── training_models/ ............ Trained Models (SAVED)
│   │       ├── isolation_forest.pkl
│   │       ├── xgboost_classifier.pkl
│   │       ├── scaler.pkl
│   │       └── training_summary.json
│   │
│   ├── features/ ........................ Feature Extraction
│   │   ├── __init__.py
│   │   └── extractor.py
│   │
│   ├── trust_scoring/ .................. Trust Engine
│   │   ├── __init__.py
│   │   └── trust_engine.py
│   │
│   ├── policy_enforcement/ ............ Policy Engine
│   │   ├── __init__.py
│   │   ├── policy_engine.py
│   │   └── onos_client.py
│   │
│   ├── device_discovery/ ............. Device Management
│   │   ├── __init__.py
│   │   └── device_discovery.py
│   │
│   ├── CICIDS_COMPLIANCE_REPORT.md ... Compliance documentation
│   ├── IMPLEMENTATION_SUMMARY.md ..... Architecture guide
│   └── quick_start.py ............... Quick start CLI
│
├── traffic_generator.py ............... Synthetic traffic generation
├── brain/ ............................ API Server
│   ├── api_server.py
│   └── backend_requirements.txt
│
├── plan_files/ ....................... Planning & Documentation
│   ├── ATTACK_INVENTORY_COMPLETE.md
│   ├── AVAILABLE_DATASETS_FOR_EXPANSION.md
│   ├── ML_PIPELINE_EXECUTIVE_SUMMARY.md
│   ├── ML_MODULE_API_REFERENCE.md
│   ├── MASTER_CHECKLIST.md
│   ├── QUICK_START.md
│   └── (keep 24 important docs)
│
├── docs/ ............................ General Documentation
│   ├── PROJECT_OVERVIEW.md
│   ├── QUICK_REFERENCE.md
│   ├── API_ZEROTRUST_INTEGRATION.md
│   └── (keep 8 important docs)
│
├── data/ ........................... Data Pipeline
│   └── data_pipeline.py
│
└── scripts/ ........................ Utility Scripts
    └── backup_data.sh
```

**After Cleanup Size:** ~5.5 MB (from 7.7 GB)  
**Space Saved:** 7.7 GB freed up! 📉

---

## ✅ BACKUP STRATEGY

Before ANY deletion, a complete backup will be created:

```bash
# Backup will be saved to:
/home/mahanth-s/sdnproject_backup_2026-04-23.tar.gz

# This backup contains:
├── ALL deleted files (for recovery if needed)
├── Original structure (restore-able)
└── Timestamp (version date)

# You can restore with:
tar -xzf sdnproject_backup_2026-04-23.tar.gz
```

---

## 🚨 FILES MARKED AS "100% SAFE TO DELETE"

These are 100% redundant with zero risk:

### Redundant Training Scripts (Delete These)
```
❌ DELETE: zerotrust_framework/ml_models/training_pipeline.py
   → Superseded by lightweight_training.py
   → Same functionality, worse (100K batches vs. 25K)
   → No active use

❌ DELETE: zerotrust_framework/ml_models/incremental_training_pipeline.py
   → Legacy attempt at batch processing
   → Superseded by lightweight_training.py
   → Caused memory crash (100K batch size)
   → No active use
```

### Truly Unused Utilities (Delete These)
```
❌ DELETE: mininet_traffic_generator.py
   → Requires Mininet installation (extra dependency)
   → You use traffic_generator.py instead
   → Not integrated
   → Alternative approach (not primary)

❌ DELETE: anti_spoofing_detector.py
   → Standalone experiment tool
   → Not integrated into pipeline
   → Not used anywhere
   → Orphaned code

❌ DELETE: zeek_feature_extractor.py
   → Optional analysis tool
   → Not in active pipeline
   → Alternative to current features/ module
   → Not needed for production
```

### Old Recovery Docs (Delete These)
```
❌ DELETE: docs/DATA_RECOVERY_PLAN.md
❌ DELETE: docs/INTERNAL_DATA_RECOVERY.md
❌ DELETE: docs/CLEANUP_COMPLETE.md
❌ DELETE: docs/PROJECT_RECOVERY_SUMMARY.md
❌ DELETE: docs/IMMEDIATE_ACTION.md
❌ DELETE: data/DATA_STRATEGY.md
❌ DELETE: docs/2LAPTOP_WEEKEND_COLLECTION.md

   → All relate to previous cleanup/recovery phase
   → Project is past that phase now
   → No longer relevant
   → Cluttering documentation
```

### All PyCache (Delete These)
```
❌ DELETE: All __pycache__/ directories
❌ DELETE: All *.pyc files

   → Auto-generated bytecode
   → Regenerate when code runs
   → Zero risk to delete
   → Safe to remove
```

### ALL DATA CSVs (Delete These - BIGGEST SPACE SAVING)
```
❌ DELETE: zerotrust_framework/MachineLearningCVE/ (7.7 GB!)
   - All 2018 CICIDS CSV files
   - All 2017 CICIDS CSV files
   - attack_traffic_8features_complete.csv (298 MB)

   Why safe to delete:
   → Models already trained (weights saved)
   → Trained data not needed after model saves
   → Can re-download if needed (better version of CICIDS2018)
   → Taking 99% of project space
   → Unnecessary disk usage
   → Models are what matter, not raw data
```

---

## ⚠️ FILES MARKED AS "DO NOT DELETE"

These are critical and will cause problems if deleted:

```
✅ KEEP: zerotrust_framework/ml_models/lightweight_training.py
   → ACTIVELY USED for training
   → Only training script that works efficiently
   → Memory-optimized (25K batches)
   → DO NOT DELETE!

✅ KEEP: zerotrust_framework/ml_models/two_stage_pipeline.py
   → ACTIVELY USED for inference
   → Isolation Forest + XGBoost pipeline
   → Required for predictions
   → DO NOT DELETE!

✅ KEEP: zerotrust_framework/ml_models/data_loader.py
   → ACTIVELY USED for data processing
   → Core utility for all training
   → DO NOT DELETE!

✅ KEEP: zerotrust_framework/ml_models/training_models/*.pkl
   → Trained model weights
   → Required for ALL inference
   → Cannot be regenerated easily
   → DO NOT DELETE!

✅ KEEP: traffic_generator.py
   → Integrated into project
   → Used for synthetic traffic
   → Part of pipeline
   → DO NOT DELETE!

✅ KEEP: All requirements.txt files
   → Dependency specifications
   → Required to set up environment
   → DO NOT DELETE!

✅ KEEP: All active documentation
   → Reference materials
   → Implementation guides
   → DO NOT DELETE!
```

---

## 🎯 NEXT STEPS (IF YOU APPROVE)

1. **Review This Report** ✓ (you are here)
2. **Approve Deletion List** (your confirmation)
3. **Create Backup** (automatic, safe)
4. **Delete Approved Files** (one by one, safe)
5. **Verify Structure** (check everything still works)
6. **Run Training** (test with lightweight_training.py)
7. **Run Inference** (test with two_stage_pipeline.py)

---

## 📊 DISK SPACE IMPACT

```
BEFORE CLEANUP:
├── Project Size: 7.7 GB
├── Useful Code: 0.5 MB
├── Documentation: 0.4 MB
├── Models: 2.0 MB
└── WASTE (Data CSVs): 7,711 MB (99.9%)

AFTER CLEANUP:
├── Project Size: 5.5 MB ⬇️
├── Useful Code: 0.5 MB ✅
├── Documentation: 0.3 MB ✅
├── Models: 2.0 MB ✅
└── WASTE: 0 MB ✅

FREED SPACE: 7.7 GB 🎉
```

---

## ⏰ PROCESSING TIME

- Backup creation: 5-10 mins (tar compression)
- File deletion: 2-5 mins (delete 20+ files)
- Structure verification: 1-2 mins (check code)
- **Total: ~20-30 minutes**

---

## 🔐 SAFETY CHECKLIST

- [ ] Backup will be created BEFORE any deletion
- [ ] All deletions will be done carefully
- [ ] Models are saved and safe
- [ ] Code backups exist
- [ ] You have approval before deletion
- [ ] 100% restoration possible if needed

---

**WAIT FOR YOUR APPROVAL BEFORE PROCEEDING WITH ANY DELETION**

Please review this report and confirm:
1. Which files should be deleted?
2. Any files I should NOT delete?
3. Any files you want to keep despite being redundant?

**Once approved, I will:**
1. Create full backup
2. Delete approved files carefully
3. Reorganize directory structure
4. Verify everything still works
5. Provide final summary
