#!/usr/bin/env bash
# Builds SoftHSMv2 from the third-party/softhsmv2 submodule and copies
# libsofthsm2.so (or .dylib) and softhsm2-util into the test output directory.
#
# Usage: build-softhsmv2.sh <test-output-dir>
#
# Outputs (relative to <test-output-dir>):
#   runtimes/<rid>/native/libsofthsm2.<ext>
#   runtimes/<rid>/native/softhsm2-util
#
# Idempotent: skips the rebuild when the staged outputs were built from this submodule commit by
# this script (see is_built_from).

set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"
require_args 1 "<test-output-dir>" "$@"

OUT_BASE="$1"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC_DIR="${REPO_ROOT}/vendor/softhsmv2"

require_submodule "${SRC_DIR}" softhsmv2

RID="$(host_rid)"
# Also on macOS: libsofthsm2 is built with libtool `-module`, which produces a `.so` bundle there
# (not a `.dylib`). dlopen and .NET's NativeLibrary.Load load `.so` bundles fine, so keep the name.
LIB_NAME="libsofthsm2.so"

DEST_DIR="${OUT_BASE}/runtimes/${RID}/native"
DEST_LIB="${DEST_DIR}/${LIB_NAME}"
DEST_UTIL="${DEST_DIR}/softhsm2-util"

mkdir -p "${DEST_DIR}"

STAMP_FILE="${DEST_LIB}.built-from"
STAMP="$(build_stamp "${SRC_DIR}")"
if is_built_from "${STAMP_FILE}" "${STAMP}" "${DEST_LIB}" "${DEST_UTIL}"; then
  echo "softhsmv2 up to date at ${DEST_DIR}"
  exit 0
fi
rm -f "${STAMP_FILE}"

echo "Building SoftHSMv2 for ${RID}..."

# We build with autotools: only the autotools path wires up ML-DSA (CKM_ML_DSA), ML-KEM
# (CKM_ML_KEM) and SLH-DSA (CKM_SLH_DSA), via `--enable-mldsa` / `--enable-mlkem` /
# `--enable-slhdsa` defaulting to "detect" — each auto-enables when the OpenSSL backend exposes
# the algorithm (OpenSSL 3.5+). The CMake build's
# ENABLE_MLDSA option is a no-op (it never sets WITH_ML_DSA), so it can never produce a
# post-quantum-capable token.
#
# To build against a non-system OpenSSL (e.g. 3.5+ for ML-DSA/ML-KEM), set OPENSSL_PREFIX to its
# install dir; we point configure at it and bake an rpath so libsofthsm2 loads that OpenSSL
# at runtime. When unset, the system OpenSSL is used (ML-DSA simply detects off).
NPROC="$(nproc 2>/dev/null || sysctl -n hw.logicalcpu 2>/dev/null || echo 4)"

OPENSSL_CONFIGURE_ARGS=()
if [[ -n "${OPENSSL_PREFIX:-}" && -d "${OPENSSL_PREFIX}" ]]; then
  OPENSSL_CONFIGURE_ARGS+=("--with-openssl=${OPENSSL_PREFIX}")
  # OpenSSL built from source installs to lib64 (with a lib -> lib64 symlink); cover both.
  for libdir in "${OPENSSL_PREFIX}/lib64" "${OPENSSL_PREFIX}/lib"; do
    if [[ -d "${libdir}" ]]; then
      export LDFLAGS="-Wl,-rpath,${libdir} -L${libdir} ${LDFLAGS:-}"
      export PKG_CONFIG_PATH="${libdir}/pkgconfig:${PKG_CONFIG_PATH:-}"
    fi
  done
  echo "Using OpenSSL from ${OPENSSL_PREFIX}"
fi

SANITIZE="$(sanitizer_flags)"
if [[ -n "${SANITIZE}" ]]; then
  export CFLAGS="${SANITIZE} ${CFLAGS:-}" CXXFLAGS="${SANITIZE} ${CXXFLAGS:-}" LDFLAGS="${SANITIZE} ${LDFLAGS:-}"
  # configure runs the programs it builds: LeakSanitizer would fail its feature probes (which leak by
  # design) and they would detect features as missing ("OpenSSL library has no ECC support").
  export ASAN_OPTIONS="detect_leaks=0${ASAN_OPTIONS:+:${ASAN_OPTIONS}}"
  echo "Sanitizer: ${NATIVE_SANITIZE}"
fi

# autogen.sh generates ./configure in the source tree; build out-of-tree (VPATH) to keep it clean.
( cd "${SRC_DIR}" && sh ./autogen.sh ) 2>&1

BUILD_DIR="${SRC_DIR}/_at_build"
INSTALL_DIR="${BUILD_DIR}/install"
rm -rf "${BUILD_DIR}"
mkdir -p "${BUILD_DIR}"

(
  cd "${BUILD_DIR}"
  "${SRC_DIR}/configure" \
    --prefix="${INSTALL_DIR}" \
    --with-crypto-backend=openssl \
    --enable-ecc \
    --enable-eddsa \
    --disable-non-paged-memory \
    --disable-p11-kit \
    "${OPENSSL_CONFIGURE_ARGS[@]}"
  make -j"${NPROC}"
  make install
) 2>&1

# Locate installed outputs (autotools: lib/softhsm/libsofthsm2.so, bin/softhsm2-util).
SRC_LIB="$(find "${INSTALL_DIR}" -name "${LIB_NAME}" ! -name '*-static*' | head -1)"
SRC_UTIL="$(find "${INSTALL_DIR}" -name "softhsm2-util" -type f | head -1)"

if [[ -z "${SRC_LIB}" ]]; then
  echo "build succeeded but ${LIB_NAME} not found under ${BUILD_DIR}" >&2; exit 1
fi
if [[ -z "${SRC_UTIL}" ]]; then
  echo "build succeeded but softhsm2-util not found under ${BUILD_DIR}" >&2; exit 1
fi

cp "${SRC_LIB}"  "${DEST_LIB}"
cp "${SRC_UTIL}" "${DEST_UTIL}"
chmod +x "${DEST_UTIL}"
record_build "${STAMP_FILE}" "${STAMP}"
echo "Installed ${DEST_LIB}"
echo "Installed ${DEST_UTIL}"

# Log whether ML-DSA/ML-KEM/SLH-DSA actually compiled in (depends on OpenSSL 3.5+). WITH_ML_DSA/WITH_ML_KEM/WITH_SLH_DSA
# gate the mechanism's entry into SoftHSM's own supportedMechanisms set (SoftHSM.cpp), so
# C_GetMechanismList already tells the test suite the truth at fixture construction time — no
# marker file needed, this is diagnostic output only.
if grep -q '^#define WITH_ML_DSA' "${BUILD_DIR}/config.h" 2>/dev/null; then
  echo "ML-DSA: enabled"
else
  echo "ML-DSA: not available in this build (OpenSSL < 3.5)"
fi

if grep -q '^#define WITH_ML_KEM' "${BUILD_DIR}/config.h" 2>/dev/null; then
  echo "ML-KEM: enabled"
else
  echo "ML-KEM: not available in this build (OpenSSL < 3.5)"
fi

if grep -q '^#define WITH_SLH_DSA' "${BUILD_DIR}/config.h" 2>/dev/null; then
  echo "SLH-DSA: enabled"
else
  echo "SLH-DSA: not available in this build (OpenSSL < 3.5)"
fi
