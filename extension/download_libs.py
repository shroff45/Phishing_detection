import urllib.request
import os
import shutil

# Create directories
os.makedirs("models", exist_ok=True)
os.makedirs("lib", exist_ok=True)

# Copy model
src_model = "../ml-training/model.onnx"
dst_model = "models/model.onnx"
if os.path.exists(src_model):
    shutil.copy2(src_model, dst_model)
    print("Copied model.onnx")

# Download ONNX files
version = "1.14.0" # using a stable version to be safe
files = {
    "ort.min.js": f"https://cdn.jsdelivr.net/npm/onnxruntime-web@{version}/dist/ort.min.js",
    "ort-wasm.wasm": f"https://cdn.jsdelivr.net/npm/onnxruntime-web@{version}/dist/ort-wasm.wasm",
    "ort-wasm-simd.wasm": f"https://cdn.jsdelivr.net/npm/onnxruntime-web@{version}/dist/ort-wasm-simd.wasm"
}

for filename, url in files.items():
    dest = os.path.join("lib", filename)
    if not os.path.exists(dest):
        print(f"Downloading {filename}...")
        urllib.request.urlretrieve(url, dest)
        print(f"Saved {filename}")

print("Installation complete.")
