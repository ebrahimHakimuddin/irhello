#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODELS_DIR="${1:-$ROOT_DIR/models}"
mkdir -p "$MODELS_DIR"

YUNET_URL="https://github.com/opencv/opencv_zoo/raw/main/models/face_detection_yunet/face_detection_yunet_2023mar.onnx"
YUNET_SHA="8f2383e4dd3cfbb4553ea8718107fc0423210dc964f9f4280604804ed2552fa4"

BUFFALO_URL="https://github.com/deepinsight/insightface/releases/download/v0.7/buffalo_l.zip"
ARCFACE_SHA="4c06341c33c2ca1f86781dab0e829f88ad5b64be9fba56e56bc9ebdefc619e43"

if [[ ! -f "$MODELS_DIR/face_detection_yunet_2023mar.onnx" ]]; then
    echo "Downloading YuNet face detector..."
    curl -fL --retry 2 -o "$MODELS_DIR/face_detection_yunet_2023mar.onnx" "$YUNET_URL"
fi
echo "${YUNET_SHA}  ${MODELS_DIR}/face_detection_yunet_2023mar.onnx" | sha256sum -c -

if [[ ! -f "$MODELS_DIR/arcface_w600k_r50.onnx" ]]; then
    echo "Downloading InsightFace buffalo_l (extracting w600k_r50.onnx)..."
    TMP_ZIP="$(mktemp /tmp/buffalo_l.XXXXXX.zip)"
    trap 'rm -f "$TMP_ZIP"' EXIT
    curl -fL --retry 2 -o "$TMP_ZIP" "$BUFFALO_URL"
    python3 -c '
import sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as z:
    for name in z.namelist():
        if name.endswith("w600k_r50.onnx"):
            with z.open(name) as src, open(sys.argv[2], "wb") as dst:
                dst.write(src.read())
            break
' "$TMP_ZIP" "$MODELS_DIR/arcface_w600k_r50.onnx"
    rm -f "$TMP_ZIP"
fi
echo "${ARCFACE_SHA}  ${MODELS_DIR}/arcface_w600k_r50.onnx" | sha256sum -c -

echo "Models verified in $MODELS_DIR"
