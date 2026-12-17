#!/usr/bin/env bash
set -euo pipefail

# Build KernelSU-Next + SUSFS + MuMu kernel patch for Windows MuMuPlayer (x86_64, Android 15).
# Run inside WSL2 / Linux. Requires: python3, make, gcc, flex, bison, bc, lz4, strip, curl, git, unzip.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORK_DIR="${WORK_DIR:-$HOME/ksu_mumu_build}"
OUT_DIR="${OUT_DIR:-$REPO_ROOT/out}"
DL_DIR="${DL_DIR:-$WORK_DIR/downloads}"
STOCK_KERNEL="${STOCK_KERNEL:-}"
CONFIG_GZ="${CONFIG_GZ:-}"

KSUN_TAG="v3.4.2"
SUSFS_LKM_COMMIT="761b93083afd846858257221453bf306465042a3"
SUSFS_BINS_COMMIT="14b577368caf43c84577918f5d8ba6cae56c8d63"
KERNEL_TAG="android14-6.1-2024-08_r1"
KERNEL_TAR_URL="https://android.googlesource.com/kernel/common/+archive/refs/tags/${KERNEL_TAG}.tar.gz"

usage() {
    echo "Usage: $0 --stock-kernel <sda3_kernel> --config-gz <config.gz> [--work-dir <dir>] [--out-dir <dir>]"
    exit 1
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --stock-kernel) STOCK_KERNEL="$2"; shift 2 ;;
        --config-gz)    CONFIG_GZ="$2"; shift 2 ;;
        --work-dir)     WORK_DIR="$2"; shift 2 ;;
        --out-dir)      OUT_DIR="$2"; shift 2 ;;
        *) usage ;;
    esac
done

[[ -n "$STOCK_KERNEL" && -f "$STOCK_KERNEL" ]] || { echo "Error: --stock-kernel is required"; usage; }
[[ -n "$CONFIG_GZ" && -f "$CONFIG_GZ" ]] || { echo "Error: --config-gz is required"; usage; }

mkdir -p "$WORK_DIR" "$DL_DIR" "$OUT_DIR"

fetch() {
    local name="$1" url="$2"
    if [[ ! -s "$DL_DIR/$name" ]]; then
        echo "[download] $name <- $url"
        curl -fL --retry 3 -o "$DL_DIR/$name.part" "$url"
        mv "$DL_DIR/$name.part" "$DL_DIR/$name"
    fi
}

fetch "KernelSU-Next-${KSUN_TAG}.tar.gz" "https://codeload.github.com/KernelSU-Next/KernelSU-Next/tar.gz/refs/tags/${KSUN_TAG}"
fetch "KernelSU_Next_${KSUN_TAG}_33355-release.apk" "https://github.com/KernelSU-Next/KernelSU-Next/releases/download/${KSUN_TAG}/KernelSU_Next_${KSUN_TAG}_33355-release.apk"
fetch "ksud-x86_64-linux-android" "https://github.com/KernelSU-Next/KernelSU-Next/releases/download/${KSUN_TAG}/ksud-x86_64-linux-android"
fetch "${KERNEL_TAG}.tar.gz" "$KERNEL_TAR_URL"

if [[ ! -d "$WORK_DIR/susfs4ksu-for-lkm" ]]; then
    git clone --no-checkout https://github.com/inforcqb/susfs4ksu-for-lkm.git "$WORK_DIR/susfs4ksu-for-lkm"
fi
git -C "$WORK_DIR/susfs4ksu-for-lkm" fetch --depth 1 origin "$SUSFS_LKM_COMMIT" || true
git -C "$WORK_DIR/susfs4ksu-for-lkm" checkout -f "$SUSFS_LKM_COMMIT"

if [[ ! -d "$WORK_DIR/susfs4ksu-binaries" ]]; then
    git clone --no-checkout https://github.com/sidex15/susfs4ksu-binaries.git "$WORK_DIR/susfs4ksu-binaries"
fi
git -C "$WORK_DIR/susfs4ksu-binaries" fetch --depth 1 origin "$SUSFS_BINS_COMMIT" || true
git -C "$WORK_DIR/susfs4ksu-binaries" checkout -f "$SUSFS_BINS_COMMIT"

echo "[1/5] Patching MuMu kernel & extracting vmlinux ABI metadata..."
python3 "$REPO_ROOT/scripts/kernel/patch_mumu_kernel.py" \
    "$STOCK_KERNEL" "$OUT_DIR/kernel.patched" --dump-vmlinux "$WORK_DIR/vmlinux.stock"

python3 "$REPO_ROOT/scripts/kernel/extract_vmlinux_meta.py" \
    "$WORK_DIR/vmlinux.stock" \
    --symvers "$WORK_DIR/Module.symvers" \
    --kallsyms "$WORK_DIR/decoded_kallsyms.txt"

python3 "$REPO_ROOT/scripts/make_kernel_patch.py" \
    "$STOCK_KERNEL" "$OUT_DIR/kernel.patched" "$OUT_DIR/kernel.kpatch"

echo "[2/5] Preparing Android 14-6.1 GKI x86_64 module build tree..."
KDIR="$WORK_DIR/android14-6.1"
if [[ ! -f "$KDIR/.prepared_mumu" ]]; then
    rm -rf "$KDIR" && mkdir -p "$KDIR"
    tar -xzf "$DL_DIR/${KERNEL_TAG}.tar.gz" -C "$KDIR" --strip-components=1
    zcat "$CONFIG_GZ" > "$KDIR/.config"
    sed -i 's/CONFIG_CC_IS_CLANG=y/# CONFIG_CC_IS_CLANG is not set/' "$KDIR/.config" || true
    make -C "$KDIR" ARCH=x86_64 olddefconfig
    make -C "$KDIR" ARCH=x86_64 modules_prepare -j"$(nproc)"
    "$KDIR/scripts/selinux/genheaders/genheaders" "$KDIR/security/selinux/flask.h" "$KDIR/security/selinux/av_permissions.h"
    touch "$KDIR/.prepared_mumu"
fi
cp "$WORK_DIR/Module.symvers" "$KDIR/Module.symvers"

echo "[3/5] Building hardened KernelSU-Next LKM..."
KSUN_SRC="$WORK_DIR/ksun_src"
rm -rf "$KSUN_SRC"
mkdir -p "$KSUN_SRC"
tar -xzf "$DL_DIR/KernelSU-Next-${KSUN_TAG}.tar.gz" -C "$KSUN_SRC" --strip-components=1
python3 "$REPO_ROOT/scripts/build/harden_ksun.py" "$KSUN_SRC/kernel"
cp "$WORK_DIR/Module.symvers" "$KSUN_SRC/kernel/Module.symvers"
make -C "$KDIR" M="$KSUN_SRC/kernel" ARCH=x86_64 KBUILD_MODPOST_WARN=1 \
    CONFIG_KSU=m CONFIG_KSU_DEBUG=n CONFIG_KSU_X86_PATCH_SYSCALL_DISPATCHER=y modules -j"$(nproc)"
strip --strip-debug "$KSUN_SRC/kernel/kernelsu.ko" -o "$OUT_DIR/kernelsu.stripped.ko"

echo "[4/5] Building x86_64 SUSFS guard LKM & static ksu_susfs..."
SUSFS_WORK="$WORK_DIR/susfs_x86_64"
rm -rf "$SUSFS_WORK"
cp -a "$WORK_DIR/susfs4ksu-for-lkm/kernel" "$SUSFS_WORK"
python3 "$REPO_ROOT/scripts/build/port_susfs_x86_64.py" "$SUSFS_WORK"
make -C "$KDIR" M="$SUSFS_WORK" ARCH=x86_64 KBUILD_MODPOST_WARN=1 modules -j"$(nproc)"
strip --strip-debug "$SUSFS_WORK/susfs_guard_lkm.ko" -o "$OUT_DIR/susfs_guard_lkm.stripped.ko"

make -C "$WORK_DIR/susfs4ksu-binaries/ksu_susfs" clean || true
make -C "$WORK_DIR/susfs4ksu-binaries/ksu_susfs" CC=gcc TARGET= \
    CFLAGS="-Os -Iinclude -Dst_atimensec=st_atim.tv_nsec -Dst_mtimensec=st_mtim.tv_nsec -Dst_ctimensec=st_ctim.tv_nsec -Wall -Wextra -Wno-unused-parameter" \
    OUT=ksu_susfs_x86_64
strip "$WORK_DIR/susfs4ksu-binaries/ksu_susfs/ksu_susfs_x86_64" -o "$OUT_DIR/ksu_susfs"

echo "[5/5] Copying userspace payload & APK..."
cp "$DL_DIR/ksud-x86_64-linux-android" "$OUT_DIR/ksud"
chmod +x "$OUT_DIR/ksud"
cp "$DL_DIR/KernelSU_Next_${KSUN_TAG}_33355-release.apk" "$OUT_DIR/KernelSU_Next.apk"
cp "$REPO_ROOT/payload/boot.sh" "$OUT_DIR/boot.sh"
cp "$REPO_ROOT/payload/ksu-emulator.rc" "$OUT_DIR/ksu-emulator.rc"

echo "Build complete. Outputs in $OUT_DIR"
ls -lh "$OUT_DIR"
