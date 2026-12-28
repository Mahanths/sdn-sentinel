# ML Training v2 Package
"""
Upgraded ML Training Pipeline - Version 2 with 20 Features

Modules:
- data_loader_v2: Load CICIDS data with 20 features
- preprocessing_v2: Data cleaning and label standardization
- anomaly_model: Isolation Forest wrapper
- classifier_model: XGBoost classifier wrapper
- train_v2: Main training orchestration
- evaluate_v2: Model evaluation and inference

Usage:
    from ml_training_v2 import train_v2, evaluate_v2
    
    # Train
    pipeline = train_v2.TrainingPipelineV2()
    pipeline.run()
    pipeline.save_artifacts()
    
    # Evaluate
    evaluator = evaluate_v2.EvaluatorV2()
    metrics = evaluator.evaluate(X_test, y_test)
"""

try:
    from .train_v2_adapted import CICIDSDataLoader, TrainingPipelineV2CICIDS
except ImportError:  # pragma: no cover - optional import fallback
    CICIDSDataLoader = None
    TrainingPipelineV2CICIDS = None

try:
    from .evaluate_v2 import EvaluatorV2, inference_function_v2
except ImportError:  # pragma: no cover - optional import fallback
    EvaluatorV2 = None
    inference_function_v2 = None

# Backward-compatible aliases for code that imports the package-level symbols.
DataLoaderV2 = CICIDSDataLoader
PreprocessorV2 = None
AnomalyDetectorV2 = None
ClassifierV2 = None
TrainingPipelineV2 = TrainingPipelineV2CICIDS

__version__ = '2.0.0'
__all__ = [
    'CICIDSDataLoader',
    'TrainingPipelineV2CICIDS',
    'DataLoaderV2',
    'PreprocessorV2',
    'AnomalyDetectorV2',
    'ClassifierV2',
    'TrainingPipelineV2',
    'EvaluatorV2',
    'inference_function_v2',
]
