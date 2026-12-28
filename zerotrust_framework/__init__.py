"""
SDN Zero-Trust Security Framework
Production-grade framework for enterprise Zero-Trust security

Version: 1.0.0
Author: SDN Security Team
License: MIT
"""

__version__ = '1.0.0'
__author__ = 'SDN Security Team'
__all__ = [
    'FeatureExtractor',
    'DataPipeline',
    'TwoStagePipeline',
    'TrustScoringEngine',
    'PolicyEngine'
]

# Lazy imports to avoid circular dependencies
def __getattr__(name):
    if name == 'FeatureExtractor':
        from .features.extractor import FeatureExtractor
        return FeatureExtractor
    elif name == 'DataPipeline':
        from .features.extractor import DataPipeline
        return DataPipeline
    elif name == 'TwoStagePipeline':
        from .ml_models.two_stage_pipeline import TwoStagePipeline
        return TwoStagePipeline
    elif name == 'TrustScoringEngine':
        from .trust_scoring.trust_engine import TrustScoringEngine
        return TrustScoringEngine
    elif name == 'PolicyEngine':
        from .policy_enforcement.policy_engine import PolicyEngine
        return PolicyEngine
    raise AttributeError(f"module '{__name__}' has no attribute '{name}'")
