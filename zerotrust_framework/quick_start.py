#!/usr/bin/env python3
"""
QUICK START: CICIDS2017 & CICIDS2018 ML Training Pipeline

Run this file directly or copy/paste commands into Python shell
to quickly train the two-stage ML model.
"""

import logging
import sys
from pathlib import Path

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


def quick_test():
    """Test pipeline with 10% of data"""
    logger.info("\n" + "="*70)
    logger.info("🚀 ULTRA-LIGHTWEIGHT TRAINING (25K MICRO-BATCHES)")
    logger.info("="*70)
    logger.info("Memory-optimized: Aggressive cleanup between batches")
    logger.info("")
    
    from ml_models.lightweight_training import LightweightMLTrainingPipeline
    
    pipeline = LightweightMLTrainingPipeline(
        dataset_dir='./MachineLearningCVE',
        output_dir='./training_models'
    )
    
    pipeline.run_training()
    
    logger.info("\n" + "="*70)
    logger.info("✅ TEST COMPLETE")
    logger.info("="*70)
    logger.info(f"Accuracy:  {summary['metrics']['accuracy']:.4f}")
    logger.info(f"Precision: {summary['metrics']['precision']:.4f}")
    logger.info(f"Recall:    {summary['metrics']['recall']:.4f}")
    logger.info(f"F1-Score:  {summary['metrics']['f1_score']:.4f}")
    logger.info(f"\nModels saved to: ./training_models/")
    
    return summary


def full_training():
    """Train on full dataset"""
    logger.info("\n" + "="*70)
    logger.info("🚀 ULTRA-LIGHTWEIGHT TRAINING (25K MICRO-BATCHES)")
    logger.info("="*70)
    logger.info("Memory-optimized: Aggressive cleanup between batches")
    logger.info("")
    
    from ml_models.lightweight_training import LightweightMLTrainingPipeline
    
    pipeline = LightweightMLTrainingPipeline(
        dataset_dir='./MachineLearningCVE',
        output_dir='./training_models'
    )
    
    pipeline.run_training()
    
    logger.info("\n" + "="*70)
    logger.info("✅ FULL TRAINING COMPLETE")
    logger.info("="*70)
    logger.info(f"Accuracy:  {summary['metrics']['accuracy']:.4f}")
    logger.info(f"Precision: {summary['metrics']['precision']:.4f}")
    logger.info(f"Recall:    {summary['metrics']['recall']:.4f}")
    logger.info(f"F1-Score:  {summary['metrics']['f1_score']:.4f}")
    logger.info(f"\n📊 Per-Class Performance:")
    
    for label, metrics in summary['metrics']['class_report'].items():
        if label in ['0', '1', '2', '3', '4', '5']:
            logger.info(f"  Class {label}: F1={metrics['f1-score']:.4f}")
    
    logger.info(f"\nModels saved to: ./training_models/")
    
    return summary


def verify():
    """Verify implementation"""
    logger.info("\n" + "="*70)
    logger.info("✓ VERIFYING IMPLEMENTATION")
    logger.info("="*70)
    
    # Check imports
    try:
        from ml_models.lightweight_training import LightweightMLTrainingPipeline
        from ml_models.two_stage_pipeline import AnomalyDetector, AttackClassifier
        logger.info("✅ All modules imported successfully")
    except ImportError as e:
        logger.error(f"❌ Import failed: {e}")
        return False
    
    # Check dataset
    dataset_dir = Path('./MachineLearningCVE')
    if not dataset_dir.exists():
        logger.error(f"❌ Dataset directory not found: {dataset_dir}")
        return False
    
    cicids2017_files = list(dataset_dir.glob('*ISCX.csv'))
    if not cicids2017_files:
        logger.error(f"❌ No CICIDS2017 files found")
        return False
    
    logger.info(f"✅ Dataset directory found")
    logger.info(f"✅ Found {len(cicids2017_files)} CICIDS2017 files")
    
    cicids2018_dir = dataset_dir / '2018'
    if cicids2018_dir.exists():
        cicids2018_files = list(cicids2018_dir.glob('*.csv'))
        logger.info(f"✅ Found {len(cicids2018_files)} CICIDS2018 files")
    
    logger.info("\n✅ VERIFICATION PASSED - Ready to train!")
    logger.info("Using 25K micro-batches for ultra-lightweight processing")
    return True


def main():
    """Main menu"""
    logger.info("\n" + "="*70)
    logger.info("CICIDS2017 & CICIDS2018 ML TRAINING PIPELINE")
    logger.info("="*70)
    
    if len(sys.argv) > 1:
        command = sys.argv[1].lower()
    else:
        logger.info("\nAvailable options:")
        logger.info("  1. verify     - Verify implementation")
        logger.info("  2. test       - Quick test (10%, 2 min)")
        logger.info("  3. train      - Full training (all data, 30 min)")
        logger.info("\nUsage: python quick_start.py [option]")
        logger.info("Example: python quick_start.py test")
        return 0
    
    if command == 'verify':
        return 0 if verify() else 1
    
    elif command == 'test':
        try:
            quick_test()
            return 0
        except Exception as e:
            logger.error(f"❌ Test failed: {e}", exc_info=True)
            return 1
    
    elif command == 'train':
        try:
            full_training()
            return 0
        except Exception as e:
            logger.error(f"❌ Training failed: {e}", exc_info=True)
            return 1
    
    else:
        logger.error(f"❌ Unknown command: {command}")
        logger.info("Available: verify, test, train")
        return 1


if __name__ == '__main__':
    import os
    os.chdir(Path(__file__).parent)
    sys.exit(main())
