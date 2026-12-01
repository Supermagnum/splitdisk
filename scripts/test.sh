#!/usr/bin/env bash
# Run the SplitDisk test suite inside the project container image.
# Hardened: no network, read-only root, dropped caps, non-root, no devices.
#
# Prefer Docker (`docker`). If the Docker socket is unavailable, set
# CONTAINER_ENGINE=podman (rootless) — same flags, same image.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

ENGINE="${CONTAINER_ENGINE:-docker}"
IMAGE_NAME="${SPLITDISK_IMAGE:-splitdisk-test:phase6}"
TESTDATA_HOST="${ROOT}/testdata"
mkdir -p "${TESTDATA_HOST}"

# Kernel + GRUB object trees need far more than the Phase 3 2 GiB /tmp.
# This is a resource limit only (OPEN-QUESTIONS (i)), not a security change:
# still --network none, --read-only root, --cap-drop ALL; /dev/kvm optional for QEMU.
TMPFS_SIZE="${SPLITDISK_TMPFS_SIZE:-48g}"

USERNS_ARGS=()
USER_ARGS=(--user 1000:1000)
if [[ "${ENGINE}" == *podman* ]]; then
  # Rootless podman: map container uid to host so testdata/lock writes work.
  USERNS_ARGS=(--userns=keep-id)
  USER_ARGS=()
fi

# Optional KVM passthrough for faster QEMU (TCG fallback if absent).
KVM_ARGS=()
if [[ -e /dev/kvm ]]; then
  KVM_ARGS=(--device /dev/kvm)
fi

echo "Building image ${IMAGE_NAME} with ${ENGINE}..."
"${ENGINE}" build --target test -t "${IMAGE_NAME}" .

echo "Running tests (network none, read-only, cap-drop ALL, tmpfs ${TMPFS_SIZE})..."
# Hide Debian's USB ifd-ccid.bundle so a host-attached smartcard (visible via
# /sys/bus/usb) cannot pull libccid into the vpcd ATR isolation check.
# Production ifd-ccid.so is exercised from vendor-blobs inside QEMU guests only.
"${ENGINE}" run --rm \
  --network none \
  --read-only \
  --tmpfs "/tmp:rw,exec,nosuid,nodev,size=${TMPFS_SIZE}" \
  --tmpfs "/run:rw,nosuid,nodev,size=64m,mode=1777" \
  --tmpfs "/usr/lib/pcsc/drivers/ifd-ccid.bundle:ro,nosuid,nodev,size=1m" \
  --cap-drop ALL \
  --security-opt no-new-privileges \
  "${USERNS_ARGS[@]}" \
  "${USER_ARGS[@]}" \
  "${KVM_ARGS[@]}" \
  -v "${ROOT}:/work:ro" \
  -v "${TESTDATA_HOST}:/work/testdata:rw" \
  -e CARGO_HOME=/home/builder/.cargo \
  -e CARGO_TARGET_DIR=/tmp/cargo-target \
  -e SPLITDISK_BLOB_CACHE=/work/testdata/vendor-blobs \
  -e HOME=/home/builder \
  "${IMAGE_NAME}" \
  bash -c 'mkdir -p "$CARGO_TARGET_DIR" "$SPLITDISK_BLOB_CACHE" && bash scripts/docker-test-inner.sh'
