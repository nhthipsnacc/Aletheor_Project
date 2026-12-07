"""
ALETHEOR AI — ONNX Model Conversion Pipeline (Plan 05)
Converts trained LightGBM GBDT model to ONNX format (C++ SIMD inference).
"""

import os
import sys
import joblib
import onnxmltools
from onnxmltools.convert.common.data_types import FloatTensorType

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(BASE_DIR, "backend"))

from backend.train_kaspersky_grade_model import KasperskyCalibratedGBDT


def convert_model_to_onnx():
    joblib_path = os.path.join(BASE_DIR, "backend", "models", "model_v2_kaspersky.joblib")
    onnx_path = os.path.join(BASE_DIR, "backend", "models", "model_v2_kaspersky.onnx")

    print(f"[*] Loading trained model bundle from: {joblib_path}")
    bundle = joblib.load(joblib_path)
    base_model = bundle["base_model"]
    feature_names = bundle["feature_names"]
    num_features = len(feature_names)

    print(f"[*] Converting LightGBM model with {num_features} input features to ONNX...")
    initial_types = [('float_input', FloatTensorType([None, num_features]))]

    onnx_model = onnxmltools.convert_lightgbm(
        base_model,
        initial_types=initial_types,
        target_opset=15
    )

    os.makedirs(os.path.dirname(os.path.abspath(onnx_path)), exist_ok=True)
    with open(onnx_path, "wb") as f:
        f.write(onnx_model.SerializeToString())

    file_size_kb = os.path.getsize(onnx_path) / 1024
    print(f"[+] Successfully exported ONNX model to: {onnx_path} ({file_size_kb:.2f} KB)")


if __name__ == "__main__":
    convert_model_to_onnx()
