"""
ALETHEOR AI — Model Wrappers & Calibrators
"""

import numpy as np


class KasperskyCalibratedGBDT:
    """
    Production-grade model wrapper combining Cost-Sensitive LightGBM
    and Isotonic Probability Calibration.
    """

    def __init__(self, base_estimator, isotonic_calibrator, threshold: float = 0.50):
        self.base_estimator = base_estimator
        self.calibrator = isotonic_calibrator
        self.threshold = threshold

    def predict_proba(self, X):
        raw_prob = self.base_estimator.predict_proba(X)[:, 1]
        cal_prob = np.clip(self.calibrator.predict(raw_prob), 0.0, 1.0)
        return np.column_stack([1.0 - cal_prob, cal_prob])

    def predict(self, X):
        p1 = self.predict_proba(X)[:, 1]
        return (p1 >= self.threshold).astype(int)
