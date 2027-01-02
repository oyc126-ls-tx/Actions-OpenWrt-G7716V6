# SPDX-License-Identifier: GPL-2.0-only
#
# FerroOS board profile for ZTE ZXHN G7716V6
# (ZX279133 + 1 GiB RAM + ZX279201 companion 2.5G/FTTR mini-OLT + Qualcomm QCN9224 ath12k Wi-Fi 7)
#
# G7716V6: 2.5G PHY on MDIO1:1 (reset gpio1.0), 15 panel LEDs + 3 keys.
#
# Persistent NAND layout: 16 MiB raw FIT at the start of the OEM kernel1
# slot (0x1700000, 15 MiB FIT hard limit) plus a shared 217 MiB UBI partition
# at 0x2700000 (preserving OEM u-boot/others/parameter tags/wlan/usercfg/middle
# mtd0..mtd5 read-only). Uses FerroOS native stack (zte-core, ferro-web,
# ferro-ipsec-gw, zte-ota, zte-fttrd, zmesh) with zero LuCI packages.

define Device/zte_g7716v6
  $(Device/zte-xgpon-onu-nand-ubi)
  DEVICE_VENDOR := ZTE
  DEVICE_MODEL := ZXHN G7716V6
  DEVICE_DTS := zx279133-zte-g7716v6
  DEVICE_DTS_CONFIG := config-1
  DEVICE_COMPAT_VERSION := 1.0
  DEVICE_COMPAT_MESSAGE := 256 MiB NAND single-system UBI layout (mtd6 16 MiB kernel @ 0x1700000 + mtd7 217 MiB ubi)
  KERNEL_SIZE := 15360k
  DEVICE_PACKAGES += \
	kmod-zte-zx279201 kmod-i2c-gpio kmod-usb-ledtrig-usbport \
	zte-miniolt \
	kmod-ath12k ath12k-firmware-qcn9274 wpad-openssl iw iwinfo \
	uboot-envtools zte-roam-runtime $(G100_BUILTIN_PACKAGES)
  SUPPORTED_DEVICES := zte,g7716v6 zte,zxhn-g7716v6 zte,zx279133-g7716v6
endef
TARGET_DEVICES += zte_g7716v6
