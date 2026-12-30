# SPDX-License-Identifier: GPL-2.0-only
#
# Hyfy board profile for ZTE ZXHN G7716V6 (ZX279133 + ZX279201 + QCN9224).
# Install next to the locked ZWRT tree as:
#   target/linux/zte/image/boards/community/zte_g7716v6.mk
# with the board DTS at:
#   target/linux/zte/files/arch/arm64/boot/dts/zte/zx279133-zte-g7716v6.dts
#
# Image format: inherits Device/zte-xgpon-onu-nand-ubi -> sysupgrade-tar with
# a FIT "kernel" (config-1) and a squashfs "root" entry, i.e. the same
# kernel-in-UBI payload shape as base/zte_g7716v6-allkmods-sysupgrade.bin.
# The matching flash geometry lives in the board DTS (&spifc partitions):
# kernel1 48 MiB read-only @0x1700000 + kernel2 185 MiB linux,ubi @0x4700000.
#
# Mesh: pinned XXMesh only (zmeshd, zmeshd-ir, zmesh-ctl, zmesh-agent,
# luci-app-zmesh; xxxpush/xxmesh 1.1.0-r10 + xxxpush/xxmesh-agent
# 1.2.0-r8).  The image Makefile's default mesh macro and ZWRT's extra
# backhaul/prpl helpers must never be added here.

define Device/zte_g7716v6
  $(Device/zte-xgpon-onu-nand-ubi)
  DEVICE_VENDOR := ZTE
  DEVICE_MODEL := ZXHN G7716V6
  DEVICE_DTS := zx279133-zte-g7716v6
  DEVICE_DTS_CONFIG := config-1
  KERNEL_SIZE := 16384k
  DEVICE_PACKAGES += kmod-zte-zx279201 \
	kmod-ath12k ath12k-firmware-qcn9274 wpad-openssl \
	zte-fttrd luci-app-zte-fttr \
	zmeshd zmeshd-ir zmesh-ctl zmesh-agent luci-app-zmesh
  # Keep SoC-wide strings (zte,zx279133 / zte,133) OUT so no other ZX279133
  # board can ever accept this image through sysupgrade.
  SUPPORTED_DEVICES := zte,g7716v6 zte,zxhn-g7716v6
endef
TARGET_DEVICES += zte_g7716v6
