#!/bin/bash
set -e

# Step 1: Create and activate virtual env
echo "[+] Creating virtual environment..."
python3 -m venv ~/oqs-env_2
source ~/oqs-env_2/bin/activate

# Step 2: Install build dependencies
echo "[+] Installing dependencies..."
sudo apt update -y
sudo apt install -y cmake ninja-build libssl-dev python3-dev git build-essential

# Step 3: Clone and build liboqs
echo "[+] Cloning and building liboqs..."
cd ~
rm -rf liboqs
git clone --branch main https://github.com/open-quantum-safe/liboqs.git
cd liboqs
mkdir build && cd build
cmake -GNinja -DCMAKE_INSTALL_PREFIX=$HOME/liboqs-install -DOQS_BUILD_ONLY_LIB=ON ..
ninja
ninja install

# Step 4: Export library path
export LD_LIBRARY_PATH=$HOME/liboqs-install/lib:$LD_LIBRARY_PATH
export LIBOQS_INSTALL_PATH=$HOME/liboqs-install

# Step 5: Reinstall Python wrapper
echo "[+] Installing liboqs-python..."
pip install --upgrade pip setuptools wheel
pip install --force-reinstall git+https://github.com/open-quantum-safe/liboqs-python.git

# Step 6: Verify installation
echo "[+] Testing oqs module..."
python3 - <<'EOF'
import oqs
print("✅ oqs module imported successfully!")
if hasattr(oqs, "KEM"):
    print("Available KEM algorithms:")
    print(oqs.KEM.algorithms)
else:
    print("❌ oqs.KEM not found — build failed.")
EOF

echo "[✔] Setup complete!"

