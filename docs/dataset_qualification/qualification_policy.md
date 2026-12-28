# Dataset Governance and Qualification Policy

This document defines the governing policies, statuses, and promotion criteria for the Dataset Qualification Framework, which evaluates the structural and semantic compatibility of raw datasets for use in the SDN Sentinel retraining pipeline.

## 1. Architectural Pipeline

The qualification pipeline is strictly linear and read-only. Raw datasets are never modified.

1. **Phase A (Dataset Discovery & Foundation):** Establishes an immutable inventory, parses schemas, hashes the file, and evaluates structural integrity.
2. **Phase B (Structural Compatibility):** Maps the dataset's schema to the canonical 40-feature runtime schema.
3. **Phase C (Semantic Validation):** Validates the statistical distributions, ranges, data types, and units of the dataset against a canonical reference (DS-0001).

## 2. Qualification Status Definitions

At the conclusion of Phase C, every dataset is assigned one of the following statuses:

* **`Qualified`**: The dataset perfectly aligns with the canonical schema in both structure and semantics. It is immediately eligible for the training candidate pool.
* **`Qualified with preprocessing`**: The dataset aligns structurally but requires deterministic, semantic conversions (e.g., converting seconds to microseconds, or casting floats to integers). The required transformations are stored declaratively in `preprocessing_spec.json`.
* **`Qualified (Partial Schema)`**: The dataset is missing certain non-critical canonical features but provides enough semantic value to be retained. It requires specialized imputation or model-handling during the training phase.
* **`Rejected`**: The dataset lacks mandatory canonical features, exhibits severe data corruption, or demonstrates completely incompatible semantics that cannot be deterministically resolved. It is excluded from the training pool.

## 3. Preprocessing Policy

* **Declarative Over Imperative:** Preprocessing rules are defined in `preprocessing_spec.json` during Phase C. The framework does NOT execute these rules.
* **Acceptable Operations:** Deterministic scaling (e.g., unit conversions), numeric type casting, and filtering corrupted data (e.g., dropping negative durations).
* **Unacceptable Operations:** Feature engineering, semantic imputation (guessing values), or label manipulation.

## 4. Promotion Criteria (Pipeline Admission)

For a dataset to proceed to the Training Candidate Pool, it must:
1. Pass Phase A without critical parse errors.
2. Achieve `Fully Compatible` or `Partially Compatible` in Phase B.
3. Attain a Phase C Confidence Score of at least `80%`.
4. Contain no unexplained semantic conflicts.

## 5. Adding Future Datasets

Any new dataset introduced to the pipeline must start at Phase A to generate its `metadata.json` and cryptographic hash. Manual overrides or skipping phases is strictly prohibited to ensure full auditability.
