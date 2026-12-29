#!/usr/bin/env bash
# Builds the tpm2-pkcs11 backend image (build/tpm2-pkcs11/Dockerfile) from the vendored submodules.
#
# Usage: build/build-tpm2-pkcs11-image.sh [image tag]   (default: kerckhoffslabs/tpm2-pkcs11:local)
#
# Each source is passed as a named build context, so the image is built from exactly the submodule
# commits and the build context is only build/tpm2-pkcs11. The tpm2-pkcs11 and tpm2-abrmd versions come from the
# submodules, since the bootstraps of tpm2-pkcs11, tpm2-abrmd and tpm2-tss can't run git describe inside the build.
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tag="${1:-kerckhoffslabs/tpm2-pkcs11:local}"

for module in ibmswtpm2 json-glib libtpms swtpm tcg-tpm tpm2-abrmd tpm2-pkcs11 tpm2-tss wolfssl wolftpm; do
    if [[ ! -e "$repo/vendor/$module/.git" ]]; then
        echo "vendor/$module is not checked out: git submodule update --init vendor/$module" >&2
        exit 1
    fi
done

docker build \
    --build-context ibmswtpm2="$repo/vendor/ibmswtpm2" \
    --build-context json-glib="$repo/vendor/json-glib" \
    --build-context libtpms="$repo/vendor/libtpms" \
    --build-context swtpm="$repo/vendor/swtpm" \
    --build-context tcg-tpm="$repo/vendor/tcg-tpm" \
    --build-context tpm2-abrmd="$repo/vendor/tpm2-abrmd" \
    --build-context tpm2-pkcs11="${TPM2_PKCS11_SOURCE:-$repo/vendor/tpm2-pkcs11}" \
    --build-context tpm2-tss="$repo/vendor/tpm2-tss" \
    --build-context wolfssl="$repo/vendor/wolfssl" \
    --build-context wolftpm="$repo/vendor/wolftpm" \
    --build-arg TPM2_ABRMD_VERSION="$(git -C "$repo/vendor/tpm2-abrmd" describe --tags --always)" \
    --build-arg TPM2_TSS_VERSION="$(git -C "$repo/vendor/tpm2-tss" describe --tags --always)" \
    --build-arg TPM2_PKCS11_VERSION="$(git -C "${TPM2_PKCS11_SOURCE:-$repo/vendor/tpm2-pkcs11}" describe --tags --always)" \
    --tag "$tag" \
    "$repo/build/tpm2-pkcs11"
