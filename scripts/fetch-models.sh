#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODELS_DIR="${1:-$ROOT_DIR/models}"
mkdir -p "$MODELS_DIR"

YUNET_URL="https://github.com/opencv/opencv_zoo/raw/main/models/face_detection_yunet/face_detection_yunet_2023mar.onnx"
YUNET_SHA="8f2383e4dd3cfbb4553ea8718107fc0423210dc964f9f4280604804ed2552fa4"

BUFFALO_URL="https://github.com/deepinsight/insightface/releases/download/v0.7/buffalo_l.zip"
ARCFACE_SHA="4c06341c33c2ca1f86781dab0e829f88ad5b64be9fba56e56bc9ebdefc619e43"

ANTISPOOF_URL="https://github.com/yakhyo/face-anti-spoofing/releases/download/weights/MiniFASNetV2.onnx"
ANTISPOOF_SHA="b32929adc2d9c34b9486f8c4c7bc97c1b69bc0ea9befefc380e4faae4e463907"

OCEC_URL="https://github.com/PINTO0309/OCEC/releases/download/onnx/ocec_s.onnx"
OCEC_SHA="9a346a08b256ad70725044cd2aa582858e108c6f45d42a9c3415afc604ba9b64"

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

if [[ ! -f "$MODELS_DIR/MiniFASNetV2.onnx" ]]; then
    echo "Downloading MiniFASNet-V2 neural anti-spoofing model..."
    curl -fL --retry 2 -o "$MODELS_DIR/MiniFASNetV2.onnx" "$ANTISPOOF_URL"
fi
echo "${ANTISPOOF_SHA}  ${MODELS_DIR}/MiniFASNetV2.onnx" | sha256sum -c -

if [[ ! -f "$MODELS_DIR/ocec_s.onnx" ]]; then
    echo "Downloading OCEC-S open-eye classification model..."
    curl -fL --retry 2 -o "$MODELS_DIR/ocec_s.onnx" "$OCEC_URL"
fi
echo "${OCEC_SHA}  ${MODELS_DIR}/ocec_s.onnx" | sha256sum -c -

echo "All 4 ONNX models verified in $MODELS_DIR"
