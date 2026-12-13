#!/bin/bash
set -e

BASE_DIR="$(cd "$(dirname "${BASH_SOURCE}")" && pwd)"
KERNEL_DIR="$BASE_DIR"
AK_DIR="$BASE_DIR/anykernel"

TOOLCHAIN_DIR="$BASE_DIR"
[ -d "$BASE_DIR/../clang" ] && TOOLCHAIN_DIR="$(cd "$BASE_DIR/.." && pwd)"

AOSP_HOST="https://googlesource.com"
if [ ! -d "$TOOLCHAIN_DIR/clang" ]; then
    echo "[+] Cloning clang from AOSP..."
    git clone --depth=1 "$AOSP_HOST/platform/prebuilts/clang/host/linux-x86" "$TOOLCHAIN_DIR/clang-aosp"
    LATEST_CLANG=$(ls -d "$TOOLCHAIN_DIR/clang-aosp"/clang-r* | sort -V | tail -n 1)
    mv "$LATEST_CLANG" "$TOOLCHAIN_DIR/clang"
    rm -rf "$TOOLCHAIN_DIR/clang-aosp"
fi

if [ ! -d "$TOOLCHAIN_DIR/gcc64" ]; then
    echo "[+] Cloning gcc64..."
    git clone --depth=1 "$AOSP_HOST/platform/prebuilts/gcc/linux-x86/aarch64/aarch64-linux-android-4.9" "$TOOLCHAIN_DIR/gcc64"
fi

if [ ! -d "$TOOLCHAIN_DIR/gcc32" ]; then
    echo "[+] Cloning gcc32..."
    git clone --depth=1 "$AOSP_HOST/platform/prebuilts/gcc/linux-x86/arm/arm-linux-androideabi-4.9" "$TOOLCHAIN_DIR/gcc32"
fi

export PATH="$TOOLCHAIN_DIR/clang/bin:$TOOLCHAIN_DIR/gcc64/bin:$TOOLCHAIN_DIR/gcc32/bin:$PATH"

echo "=========================================="
echo "      MidnightKernel Build Script         "
echo "=========================================="
read -p "Include KSU? (y/n): " KSU_CHOICE

echo "Which variant are you building:"
echo "1 - Regular (MidnightKernel, EROFS)"
echo "2 - Legacy (MidnightKernel-Legacy, EXT4)"
read -p "Enter choice [1/2]: " VARIANT_CHOICE

echo "What device are you building for:"
echo "1 - blueline (Pixel 3)"
echo "2 - crosshatch (Pixel 3 XL)"
read -p "Enter choice [1/2]: " DEVICE_CHOICE

if [ "$DEVICE_CHOICE" = "2" ]; then
    DEVICE="crosshatch"
else
    DEVICE="blueline"
fi

OUT_ZIPS="$BASE_DIR/out/target/product/$DEVICE"

cd "$KERNEL_DIR"

if [ "$VARIANT_CHOICE" = "2" ]; then
    BRANCH="legacy"
    VARIANT_NAME="MidnightKernel-Legacy"
else
    BRANCH="main"
    VARIANT_NAME="MidnightKernel"
fi

echo "[+] Building $VARIANT_NAME for $DEVICE (branch: $BRANCH)..."
CURRENT_BRANCH="$(git rev-parse --abbrev-ref HEAD)"
if [ "$CURRENT_BRANCH" != "$BRANCH" ]; then
    git checkout "$BRANCH"
fi

if [ -d out ]; then
    find out -maxdepth 1 -mindepth 1 ! -name target -exec rm -rf {} +
fi
make O=out ARCH=arm64 b1c1_defconfig

if [[ "$KSU_CHOICE" =~ ^[Yy]$ ]]; then
    echo "[+] Enabling KernelSU-Next (Manual Hooks)..."
    ./scripts/config --file out/.config \
        -e KSU \
        -e KSU_MANUAL_HOOK \
        -d KSU_KPROBES_HOOK \
        -d KSU_SYSCALL_TABLE_HOOK
    LOCAL_VER="-${VARIANT_NAME}-KSUN"
    ZIP_NAME="${VARIANT_NAME}-KSU-${DEVICE}-$(date +%Y%m%d).zip"
else
    echo "[+] Building Vanilla (No KSU)..."
    ./scripts/config --file out/.config -d KSU
    LOCAL_VER="-${VARIANT_NAME}"
    ZIP_NAME="${VARIANT_NAME}-NoKSU-${DEVICE}-$(date +%Y%m%d).zip"
fi

./scripts/config --file out/.config --set-str LOCALVERSION "$LOCAL_VER" -d LOCALVERSION_AUTO -d LTO_CLANG
make O=out ARCH=arm64 olddefconfig

LOG_FILE="$BASE_DIR/build.log"
echo "[+] Compiling $ZIP_NAME (logging to $LOG_FILE)..."
trap 'echo ""; echo "========== BUILD FAILED (Errors from $LOG_FILE) =========="; grep -nE "error:|Error [0-9]" "$LOG_FILE" | tail -n 25' ERR
exec > >(tee "$LOG_FILE") 2>&1
make -j$(nproc) O=out ARCH=arm64 \
    CC=clang \
    CLANG_TRIPLE=aarch64-linux-gnu- \
    CROSS_COMPILE=aarch64-linux-android- \
    CROSS_COMPILE_ARM32=arm-linux-androideabi-

echo "[+] Packaging AnyKernel3 zip for $DEVICE..."
mkdir -p "$OUT_ZIPS"
AK_STAGE="$(mktemp -d)"
trap 'rm -rf "$AK_STAGE"' EXIT
cp -a "$AK_DIR"/. "$AK_STAGE/"
if [ -f "$KERNEL_DIR/out/arch/arm64/boot/Image.lz4-dtb" ]; then
    cp "$KERNEL_DIR/out/arch/arm64/boot/Image.lz4-dtb" "$AK_STAGE/"
else
    cp "$KERNEL_DIR/out/arch/arm64/boot/Image.lz4" "$AK_STAGE/"
fi
sed -i "s/kernel.string=.*/kernel.string=${VARIANT_NAME}🌟/" "$AK_STAGE/anykernel.sh"
sed -i "s/device.name1=.*/device.name1=${DEVICE}/" "$AK_STAGE/anykernel.sh"
sed -i "s/device.name2=.*/device.name2=/" "$AK_STAGE/anykernel.sh"

cd "$AK_STAGE"
zip -r9 "$OUT_ZIPS/$ZIP_NAME" * -x .git README.md '*placeholder'
cd "$KERNEL_DIR"
rm -rf "$AK_STAGE"

echo "=========================================="
echo "Built successfully: the files are in $OUT_ZIPS/$ZIP_NAME"
echo "=========================================="
