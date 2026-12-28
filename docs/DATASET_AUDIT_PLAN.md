# Dataset Audit and Validation Procedure Before Model Retraining

## Objective
Perform a comprehensive forensic audit of the CICIDS2017 and CICIDS2018 datasets before retraining the Hybrid Machine Learning models. The purpose is to determine whether the datasets are capable of training a model that can detect the real-world attacks generated in our SDN Zero-Trust test environment. Only after the audit is complete and validated should retraining begin.

## Overall Goals
1. Are the datasets clean and suitable for training?
2. What attacks are actually present?
3. How are those attacks represented?
4. How many packets are required before an attack becomes distinguishable?
5. How long must a flow exist before it resembles the attack in the dataset?
6. Can attacks generated using our tools be detected using these datasets?
7. If not, why not?

## Phase 1 — Dataset Inventory
**Objective:** Create a complete inventory of every dataset that will participate in training.
**Metrics:** File name, Dataset, Number of rows, Number of columns, Labels contained, Attack categories, File size, Missing values, Infinite values, Duplicate rows, Corrupted records.
**Deliverable:** Dataset Inventory Report

## Phase 1.5 — Schema and Label Normalization Audit
**Objective:** Analyze inconsistencies in schemas, labels, encodings, and headers across all files without modifying the raw data.
**Metrics:** Schema comparison (missing/extra/reordered columns), label normalization mappings, encoding errors (`` characters), header row contamination (e.g., 'Label' rows).
**Deliverable:** Schema & Label Normalization Report

## Phase 1.6 — Feature Equivalence Audit
**Objective:** Resolve schema naming differences between dataset versions by building a canonical feature mapping dictionary.
**Metrics:** Equivalent feature pairs, truly missing features, truly extra features, unsupported features.
**Deliverable:** Canonical Feature Dictionary & Equivalence Report

## Phase 2 — Dataset Integrity Verification
**Objective:** Verify that every dataset is suitable for training.
**Metrics:** Missing values, Infinite values, NaN values, Duplicate flows, Empty flows, Negative values, Invalid timestamps, Feature consistency, Data types, Outliers.
**Deliverable:** Dataset Quality Report

## Phase 3 — Label Verification
**Objective:** Verify every attack label.
**Metrics:** Number of flows, Percentage of dataset, Attack family, Dataset location.
**Deliverable:** Attack Label Distribution Report

## Phase 4 — Feature Verification
**Objective:** Verify every one of the 40 CICFlowMeter features.
**Metrics:** Min, Max, Mean, Median, StdDev, Missing %, Zero %, Infinite %, Outlier %, Distribution, Variance.
**Deliverable:** Feature Audit Report

## Phase 5 — Attack Behaviour Analysis
**Objective:** Perform a complete behavioral analysis for every attack separately.
**Metrics:** Flow duration (min/avg/max), packets per flow (avg/median/min/max), Forward/Backward packets, packet/byte rates, avg packet length, IATs, Idle/Active times.
**Deliverable:** Attack Behaviour Report

## Phase 6 — Attack Signature Extraction
**Objective:** Determine what makes every attack distinguishable.
**Metrics:** Discriminative features, useless features, feature ranges, overlap with benign traffic, feature importance.
**Deliverable:** Attack Signature Report

## Phase 7 — Runtime Attack Comparison
**Objective:** Compare dataset attacks against attacks generated in our laboratory.
**Deliverable:** Runtime Attack Similarity Report

## Phase 8 — Packet Threshold Analysis
**Objective:** Determine how much traffic is required before an attack becomes distinguishable.
**Deliverable:** Detection Threshold Report

## Phase 9 — Detection Capability Analysis
**Objective:** Determine if Isolation Forest, XGBoost, and the Hybrid model can detect each attack, and if runtime flows match training samples.
**Deliverable:** Detection Capability Matrix

## Phase 10 — Dataset Weakness Analysis
**Objective:** Identify missing/underrepresented/rare/imbalanced attacks, overlapping classes, and poor quality samples.
**Deliverable:** Dataset Weakness Report

## Phase 11 — Training Readiness Assessment
**Objective:** Provide final recommendations on readiness, balancing, feature selection, adding datasets, synthetic generation, etc.

## Phase 12 — Final Audit Report
**Objective:** Produce a single consolidated report containing all phases.

**Important Constraint:** This phase is **analysis only**. Do **not** retrain, rebalance, modify features, or export new models until the audit has been completed, documented, and reviewed.
