// SPDX-License-Identifier: GPL-2.0-only
//! Hardware board, MTD flash layout (`compat_version`), and RAM headroom guard detection.

use std::fs;
use std::path::{Path, PathBuf};

use crate::semver::detect_current_version;

/// Required free RAM headroom above firmware image size (48 MiB for `/tmp` tmpfs + sysupgrade stage2 ramroot).
pub const RAM_GUARD_HEADROOM_BYTES: u64 = 48 * 1024 * 1024;
/// Fixed kernel MTD partition size across supported ZX279133 boards (16 MiB).
pub const KERNEL_PARTITION_BYTES: u64 = 16 * 1024 * 1024;
/// Hard FIT kernel image ceiling enforced by U-Boot / `zte-g100-image.sh` (15 MiB).
pub const FIT_HARD_LIMIT_BYTES: u64 = 15 * 1024 * 1024;
/// Kernel MTD partition size on ZX279132 Syzygy `prod-single-104` dual-UBI boards (12 MiB).
pub const SYZYGY_KERNEL_PARTITION_BYTES: u64 = 12 * 1024 * 1024;
/// Hard FIT kernel image ceiling on ZX279132 Syzygy `prod-single-104` boards (11.5 MiB).
pub const SYZYGY_FIT_HARD_LIMIT_BYTES: u64 = 11 * 1024 * 1024 + 512 * 1024;
/// Realtek Taurus (`rtl9617c-uboot`) hard FIT `.itb` staging window ceiling (`0x05000000 -> 0x08000000` = 48 MiB).
pub const TAURUS_ITB_HARD_LIMIT_BYTES: u64 = 48 * 1024 * 1024;
/// Alias for `TAURUS_ITB_HARD_LIMIT_BYTES` (48 MiB).
pub const TAURUS_FIT_HARD_LIMIT_BYTES: u64 = TAURUS_ITB_HARD_LIMIT_BYTES;
/// Realtek Taurus (`rtl9617c-uboot`) uncompressed kernel `Image` ceiling (below `0x09000000` NI packet memory = 16 MiB).
pub const TAURUS_KERNEL_IMAGE_LIMIT_BYTES: u64 = 16 * 1024 * 1024;
/// Alias for `TAURUS_KERNEL_IMAGE_LIMIT_BYTES` (16 MiB).
pub const TAURUS_KERNEL_HARD_LIMIT_BYTES: u64 = TAURUS_KERNEL_IMAGE_LIMIT_BYTES;
/// Minimum valid UBI MTD partition span (`ubi_device`) for Realtek Taurus 256 MiB SPI-NAND boards (`0x0f000000` = 240 MiB).
pub const TAURUS_UBI_MIN_BYTES: u64 = 0x0f00_0000;
/// Alias for `TAURUS_UBI_MIN_BYTES` (240 MiB floor for 256 MiB SPI-NAND Taurus `ubi_device`).
pub const TAURUS_UBI_MIN_256M_BYTES: u64 = TAURUS_UBI_MIN_BYTES;
/// Minimum valid UBI MTD partition span (`ubi_device`) for generic 128 MiB+ Taurus SPI-NAND boards.
pub const TAURUS_MIN_UBI_DEVICE_BYTES: u64 = 64 * 1024 * 1024;
/// Canonical OTA `compat_version` for Realtek Taurus `fitblk` single-UBI images.
pub const TAURUS_FITBLK_COMPAT_VERSION: &str = "1.0";
/// Default Rockchip SD/eMMC boot partition size (`CONFIG_TARGET_KERNEL_PARTSIZE=32`, 32 MiB).
pub const ROCKCHIP_BOOT_PARTITION_BYTES: u64 = 32 * 1024 * 1024;
/// Canonical OTA `compat_version` for Rockchip SD/eMMC SquashFS block images.
pub const ROCKCHIP_COMPAT_VERSION: &str = "1.0";

/// Physical NAND/UBI flash layout class determining firmware rollback capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlashTopology {
    /// Production three-board single-UBI layout (no separate rescue partition).
    /// Once sysupgrade removes old `rootfs`/`rootfs_data` volumes, automatic hardware
    /// dual-slot OS rollback is NOT physically available; recovery relies on RAM stage2
    /// recovery shell, config rollback, or external console/transit recovery.
    SingleUbiNoRescue,
    /// Legacy G100S compat 3.0 layout with an explicit 16 MiB `rescue` MTD partition.
    SingleUbiWithRescue,
    /// ZX279132 Syzygy `prod-single-104` dual-UBI layout (12 MiB `kernel` + 104 MiB
    /// `rootfs` UBI + 125 MiB `rootfs_data` UBI, no automatic dual-slot OS rollback).
    SyzygyDualUbi104M,
    /// OpenWrt eMMC GPT `sysupgrade-tar` layout (e.g. GL.iNet GL-MT6000 Flint 2:
    /// GPT `kernel` + `rootfs` partitions with `f2fs`/`ext4` overlay, no `/proc/mtd`).
    EmmcGpt,
    /// OpenWrt FIT sysupgrade (`.itb`) on SD/eMMC GPT or SPI-NAND UBI (e.g. MediaTek Filogic BPI-R4 / Redmi AX6000 U-Boot Mod).
    FitSysupgrade,
    /// Generic x86_64 UEFI/BIOS combined SquashFS block disk image (no MTD/UBI).
    BlockImageEfi,
    /// Rockchip ARM64 SD/eMMC combined SquashFS block disk image (`*-squashfs-sysupgrade.img.gz`, no MTD/UBI).
    BlockImageSdEmmc,
    /// Realtek Taurus (`RTL9617C` / `RTL9607DM` / `RTL9607DQ`) single-UBI `fitblk` layout
    /// (`ubi_device` containing `fit` + `factory` NVMEM volumes, `-squashfs-sysupgrade.itb` < 48 MiB,
    /// uncompressed `Image` < 16 MiB; recovery via Web Failsafe U-Boot on 1GE LAN or `-recovery.itb`).
    FitblkSingleUbi,
    /// Unrecognized or unsupported flash geometry.
    Unsupported,
}

impl FlashTopology {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SingleUbiNoRescue => "single_ubi_no_rescue",
            Self::SingleUbiWithRescue => "single_ubi_with_rescue",
            Self::SyzygyDualUbi104M => "syzygy_dual_ubi_104m",
            Self::EmmcGpt => "emmc_gpt",
            Self::FitSysupgrade => "fit_sysupgrade",
            Self::BlockImageEfi => "block_image_efi",
            Self::BlockImageSdEmmc => "block_image_sd_emmc",
            Self::FitblkSingleUbi => "fitblk_single_ubi",
            Self::Unsupported => "unsupported",
        }
    }

    /// True ONLY when a dedicated physical rescue/rollback partition exists in `/proc/mtd`.
    pub const fn supports_automatic_slot_rollback(self) -> bool {
        matches!(self, Self::SingleUbiWithRescue)
    }

    pub const fn is_single_ubi(self) -> bool {
        matches!(
            self,
            Self::SingleUbiNoRescue | Self::SingleUbiWithRescue | Self::FitblkSingleUbi
        )
    }

    pub const fn is_fitblk(self) -> bool {
        matches!(self, Self::FitblkSingleUbi)
    }

    pub const fn is_dual_ubi(self) -> bool {
        matches!(self, Self::SyzygyDualUbi104M)
    }

    pub const fn is_block_image(self) -> bool {
        matches!(self, Self::BlockImageEfi | Self::BlockImageSdEmmc)
    }

    pub const fn kernel_partition_bytes(self) -> u64 {
        match self {
            Self::SyzygyDualUbi104M => SYZYGY_KERNEL_PARTITION_BYTES,
            Self::FitblkSingleUbi => TAURUS_KERNEL_IMAGE_LIMIT_BYTES,
            Self::BlockImageSdEmmc => ROCKCHIP_BOOT_PARTITION_BYTES,
            _ => KERNEL_PARTITION_BYTES,
        }
    }

    pub const fn fit_hard_limit_bytes(self) -> u64 {
        match self {
            Self::SyzygyDualUbi104M => SYZYGY_FIT_HARD_LIMIT_BYTES,
            Self::FitblkSingleUbi => TAURUS_ITB_HARD_LIMIT_BYTES,
            Self::BlockImageSdEmmc => ROCKCHIP_BOOT_PARTITION_BYTES,
            _ => FIT_HARD_LIMIT_BYTES,
        }
    }
}

/// Return true if a normalized board ID belongs to the Realtek Taurus (`RTL9617C`/`RTL9607DM`) sibling family.
pub fn is_realtek_taurus_board(board: &str) -> bool {
    matches!(
        board,
        "youhua,pt1500-h10-2p5g"
            | "youhua,pt1500-h01-2p5g"
            | "youhua,pt1570-h10-ct-2p5g"
            | "youhua,pt1570-h10-cu-2p5g"
            | "youhua,pt1570-r10-4ge"
            | "tianyi,tyfca1-2p5g"
    )
}

/// Verified board + flash `compat_version` + `single-ubi` anti-brick invariant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompatInvariant {
    pub board: String,
    pub compat_version: String,
    pub flash_topology: FlashTopology,
    pub kernel_partition_bytes: u64,
    pub fit_hard_limit_bytes: u64,
    pub supports_automatic_slot_rollback: bool,
}

/// Validate Realtek Taurus U-Boot RAM staging limits:
/// `.itb < 48 MiB` (`0x05000000 -> 0x08000000`) and uncompressed `Image < 16 MiB` (below `0x09000000`).
pub fn validate_taurus_fitblk_sizes(
    itb_bytes: u64,
    kernel_image_bytes: Option<u64>,
) -> Result<(), String> {
    if itb_bytes == 0 || itb_bytes >= TAURUS_ITB_HARD_LIMIT_BYTES {
        return Err(format!(
            "Realtek Taurus FIT .itb size ({itb_bytes} bytes) violates U-Boot < 48 MiB ({TAURUS_ITB_HARD_LIMIT_BYTES} bytes) staging cap."
        ));
    }
    if let Some(img_bytes) = kernel_image_bytes {
        if img_bytes == 0 || img_bytes >= TAURUS_KERNEL_IMAGE_LIMIT_BYTES {
            return Err(format!(
                "Realtek Taurus uncompressed kernel Image size ({img_bytes} bytes) violates U-Boot < 16 MiB ({TAURUS_KERNEL_IMAGE_LIMIT_BYTES} bytes) NI packet-memory boundary."
            ));
        }
    }
    Ok(())
}

/// Return true if a filename identifies a RAM transit/recovery `.itb` artifact that must NEVER
/// enter the normal daily ZTE `-sysupgrade.bin` OTA pipeline.
pub fn is_transit_image_filename(filename: &str) -> bool {
    let lower = filename.trim().to_ascii_lowercase();
    lower.ends_with(".itb") || lower.contains("transit")
}

/// Return true if a filename identifies a recovery/transit artifact forbidden for routine OTA
/// on the given `FlashTopology`.
///
/// - On ZTE single-UBI / Syzygy / x86_64 topologies, ALL `.itb` and `*transit*` files are forbidden.
/// - On OpenWrt `FitSysupgrade` (BPI-R4), `*-sysupgrade.itb` is allowed while `recovery`/`initramfs`/`transit`
///   and non-sysupgrade `.itb` images are rejected.
/// - On Realtek Taurus `FitblkSingleUbi`, ONLY `*-sysupgrade.itb` / `*_sysupgrade.itb` is allowed
///   (plain `.bin`, `*-recovery.itb`, `*initramfs*`, and `*transit*` are strictly rejected).
pub fn is_disallowed_ota_image_for_topology(topology: FlashTopology, filename: &str) -> bool {
    let lower = filename.trim().to_ascii_lowercase();
    match topology {
        FlashTopology::FitblkSingleUbi => {
            if lower.contains("transit")
                || lower.contains("recovery")
                || lower.contains("initramfs")
            {
                return true;
            }
            !(lower.ends_with("-sysupgrade.itb") || lower.ends_with("_sysupgrade.itb"))
        }
        FlashTopology::EmmcGpt => {
            !lower.ends_with(".bin")
                || !lower.contains("sysupgrade")
                || lower.contains("transit")
                || lower.contains("recovery")
                || lower.contains("initramfs")
                || lower.contains("factory")
                || lower.contains("preloader")
                || lower.contains("bl31")
                || lower.contains("u-boot")
                || lower.ends_with(".fip")
        }
        FlashTopology::FitSysupgrade => {
            !lower.ends_with(".itb")
                || !lower.contains("sysupgrade")
                || lower.contains("transit")
                || lower.contains("recovery")
                || lower.contains("initramfs")
                || lower.contains("factory")
                || lower.contains("preloader")
                || lower.contains("bl31")
                || lower.contains("u-boot")
                || lower.ends_with(".fip")
                || lower.contains("stock")
                || lower.contains("sdcard")
        }
        FlashTopology::BlockImageSdEmmc => {
            if lower.contains("transit")
                || lower.contains("initramfs")
                || lower.contains("recovery")
                || lower.contains("factory")
                || lower.ends_with(".itb")
            {
                return true;
            }
            !lower.ends_with("-squashfs-sysupgrade.img.gz")
        }
        _ => {
            is_transit_image_filename(filename)
                || lower.contains("initramfs")
                || lower.contains("recovery")
                || lower.contains("factory")
        }
    }
}

/// Alias for `is_disallowed_ota_image_for_topology` (`(topology, filename)` order).
pub fn is_transit_image_filename_for_topology(topology: FlashTopology, filename: &str) -> bool {
    is_disallowed_ota_image_for_topology(topology, filename)
}

/// Alias for `is_disallowed_ota_image_for_topology` with `(filename, topology)` argument order.
pub fn is_forbidden_ota_artifact(filename: &str, topology: FlashTopology) -> bool {
    is_disallowed_ota_image_for_topology(topology, filename)
}

/// Validate exact board identity, immutable `compat_version`, flash topology, and
/// separation between formal sysupgrade OTA images and RAM recovery/transit images.
pub fn validate_compat_invariant(
    device: &DeviceInfo,
    target_board: &str,
    target_compat: &str,
    artifact_filename: &str,
) -> Result<CompatInvariant, String> {
    if is_disallowed_ota_image_for_topology(device.flash_topology, artifact_filename) {
        return Err(format!(
            "RAM transit/recovery image '{}' cannot be flashed via routine OTA; use the dedicated recovery workflow.",
            artifact_filename
        ));
    }
    let norm_target = normalize_board(target_board);
    if device.board != norm_target {
        return Err(format!(
            "Board identity mismatch: device is '{}', artifact targets '{}' (even when compat_version matches, cross-board flashing is forbidden).",
            device.board, norm_target
        ));
    }
    let Some(local_compat) = device.compat_version.as_deref() else {
        return Err("Unable to verify local MTD compat_version invariant; upgrade blocked.".to_string());
    };
    if local_compat != target_compat.trim() {
        return Err(format!(
            "Flash compat_version invariant violated: device requires '{}', artifact provides '{}'.",
            local_compat, target_compat
        ));
    }
    if device.flash_topology == FlashTopology::Unsupported {
        return Err(format!(
            "Unsupported flash topology on board '{}'; refusing OTA.",
            device.board
        ));
    }
    Ok(CompatInvariant {
        board: device.board.clone(),
        compat_version: local_compat.to_string(),
        flash_topology: device.flash_topology,
        kernel_partition_bytes: device.flash_topology.kernel_partition_bytes(),
        fit_hard_limit_bytes: device.flash_topology.fit_hard_limit_bytes(),
        supports_automatic_slot_rollback: device.flash_topology.supports_automatic_slot_rollback(),
    })
}

/// Parsed entry from `/proc/mtd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MtdPartition {
    pub dev: String,
    pub size: u64,
    pub erasesize: u64,
    pub name: String,
}

/// RAM safety evaluation result (Anti-Brick Layer 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RamGuard {
    pub mem_total_bytes: u64,
    pub mem_available_bytes: u64,
    pub image_size_bytes: u64,
    pub headroom_bytes: u64,
    pub required_bytes: u64,
    pub enough_ram: bool,
    pub message: String,
}

/// Detected live hardware & firmware identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceInfo {
    pub board: String,
    pub board_raw: String,
    pub board_label: String,
    pub compat_version: Option<String>,
    pub flash_topology: FlashTopology,
    pub layout_description: String,
    pub current_version: String,
    pub mem_total_bytes: u64,
    pub mem_available_bytes: u64,
}

/// Resolve an absolute Linux path against an optional test `sysroot`.
pub fn resolve_sysroot(sysroot: Option<&Path>, abs_path: &str) -> PathBuf {
    match sysroot {
        Some(root) if root != Path::new("/") => root.join(abs_path.trim_start_matches('/')),
        Some(_) => PathBuf::from(abs_path),
        None => PathBuf::from(abs_path),
    }
}

/// Return true when `board` (normalized) is a Tianyi TYFZA1 (Realtek RTL9617C Taurus) board.
pub fn is_tyfza1_board(board: &str) -> bool {
    matches!(
        board,
        "tianyi,tyfza1-2p5g"
            | "tianyi,tyfza1-2p5g-asic"
            | "tianyi,tyfza1-4ge"
            | "tianyi,tyfza1-4ge-asic"
    )
}

/// Return true if a normalized board or SoC compatible identifies a Realtek Taurus
/// (`RTL9617C` / `RTL9615C` / `RTL9607DM` / `RTL9607DQ`) board.
pub fn is_taurus_board_id(board: &str) -> bool {
    matches!(
        board,
        "realtek,rtl9617c"
            | "realtek,rtl9615c"
            | "realtek,rtl9607dm"
            | "realtek,rtl9607dq"
            | "realtek,taurus"
            | "tianyi,tyfza1-2p5g"
            | "tianyi,tyfza1-4ge"
            | "tianyi,tyfza1-2p5g-asic"
            | "tianyi,tyfza1-4ge-asic"
            | "tianyi,tyfca1-2p5g"
            | "youhua,pt1500-h10-2p5g"
            | "youhua,pt1500-h01-2p5g"
            | "youhua,pt1570-h10-ct-2p5g"
            | "youhua,pt1570-h10-cu-2p5g"
            | "youhua,pt1570-r10-4ge"
            | "youhua,pt1570-r10"
            | "vsol,hg325ax30"
    )
}

/// Normalize board compatible string to canonical FerroOS OTA key.
/// Specifically normalizes `zte,zxen-g100s-17n3` (and underscore variants) -> `zte,g100s-17n3`,
/// as well as Realtek Taurus underscore/alias variants.
pub fn normalize_board(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('\0').trim();
    if trimmed.is_empty() {
        return "unknown".to_string();
    }
    let lowered = trimmed.to_ascii_lowercase();
    match lowered.as_str() {
        "zte,zxen-g100s-17n3" | "zte_zxen-g100s-17n3" | "zte_g100s-17n3" => {
            "zte,g100s-17n3".to_string()
        }
        "zte_g100p-17n3-256m" => "zte,g100p-17n3-256m".to_string(),
        "zte_g100p-17n6" | "zte,zxen-g100p-17n6" | "zte_zxen-g100p-17n6" => {
            "zte,g100p-17n6".to_string()
        }
        "zte,g7715v5"
        | "zte_g7715v5"
        | "zte,zxhn-g7715v5"
        | "zte_zxhn-g7715v5"
        | "zte,zx279133-g7715v5"
        | "zte_zx279133-g7715v5" => "zte,g7715v5".to_string(),
        "zte,g7716v6"
        | "zte_g7716v6"
        | "zte,zxhn-g7716v6"
        | "zte_zxhn-g7716v6"
        | "zte,zx279133-g7716v6"
        | "zte_zx279133-g7716v6" => "zte,g7716v6".to_string(),
        "zte_f7015tv3" | "zte,zxhn-f7015tv3" | "zte_zxhn-f7015tv3" => {
            "zte,f7015tv3".to_string()
        }
        "zte_f7715tv3" => "zte,f7715tv3".to_string(),
        // Preserve Syzygy brick-prevention guard: NEVER normalize zte,g7615-cmcc or zte,hx5-fm1pro.
        "zte,g7615" | "zte_g7615" | "zte,g7615-cu" | "zte_g7615-cu" | "zte,g7615-ct"
        | "zte_g7615-ct" => "zte,g7615".to_string(),
        "zte,g7615a" | "zte_g7615a" | "zte,zxhn-g7615a" | "zte_zxhn-g7615a" => {
            "zte,g7615a".to_string()
        }
        "bananapi,bpi-r4" | "bananapi_bpi-r4" => "bananapi,bpi-r4".to_string(),
        "bananapi,bpi-r4-poe"
        | "bananapi_bpi-r4-poe"
        | "bananapi,bpi-r4-2g5"
        | "bananapi_bpi-r4-2g5" => "bananapi,bpi-r4-poe".to_string(),
        "glinet,gl-mt6000" | "glinet_gl-mt6000" | "gl-mt6000" => "glinet,gl-mt6000".to_string(),
        "xiaomi,redmi-router-ax6000-ubootmod"
        | "xiaomi_redmi-router-ax6000-ubootmod"
        | "redmi-router-ax6000-ubootmod"
        | "redmi-ax6000-ubootmod" => "xiaomi,redmi-router-ax6000-ubootmod".to_string(),
        // NEVER fold xiaomi,redmi-router-ax6000-stock into -ubootmod (incompatible flash layouts!)
        "asus,zenwifi-bt8" | "asus_zenwifi-bt8" => "asus,zenwifi-bt8".to_string(),
        "asus,zenwifi-bt8-ubootmod" | "asus_zenwifi-bt8-ubootmod" => {
            "asus,zenwifi-bt8-ubootmod".to_string()
        }
        "glinet,gl-mt3600be" | "glinet_gl-mt3600be" => "glinet,gl-mt3600be".to_string(),
        "friendlyarm,nanopi-r6s" | "friendlyarm_nanopi-r6s" | "nanopi-r6s" | "nanopi_r6s" => {
            "friendlyarm,nanopi-r6s".to_string()
        }
        "friendlyarm,nanopi-r6c" | "friendlyarm_nanopi-r6c" | "nanopi-r6c" | "nanopi_r6c" => {
            "friendlyarm,nanopi-r6c".to_string()
        }
        "friendlyarm,nanopi-r5s" | "friendlyarm_nanopi-r5s" | "nanopi-r5s" | "nanopi_r5s" => {
            "friendlyarm,nanopi-r5s".to_string()
        }
        "x86,generic" | "generic,x86-64" | "x86-64" | "x86-64-generic" | "x86_64" | "x86/64" => {
            "x86,generic".to_string()
        }
        "realtek_rtl9617c" => "realtek,rtl9617c".to_string(),
        "realtek_rtl9607dm" => "realtek,rtl9607dm".to_string(),
        "realtek_rtl9607dq" => "realtek,rtl9607dq".to_string(),
        "realtek_taurus" => "realtek,taurus".to_string(),
        "tianyi,tyfza1-2p5g"
        | "tianyi_tyfza1-2p5g"
        | "tianyi_tyfza1_2p5g"
        | "chinatelecom,tyfza1-2p5g"
        | "chinatelecom_tyfza1-2p5g"
        | "tianyi,tyfza1"
        | "tianyi_tyfza1" => "tianyi,tyfza1-2p5g".to_string(),
        "tianyi,tyfza1-2p5g-asic"
        | "tianyi_tyfza1-2p5g-asic"
        | "tianyi_tyfza1_2p5g_asic"
        | "chinatelecom,tyfza1-2p5g-asic"
        | "chinatelecom_tyfza1-2p5g-asic" => "tianyi,tyfza1-2p5g-asic".to_string(),
        "tianyi,tyfza1-4ge"
        | "tianyi_tyfza1-4ge"
        | "tianyi_tyfza1_4ge"
        | "chinatelecom,tyfza1-4ge"
        | "chinatelecom_tyfza1-4ge" => "tianyi,tyfza1-4ge".to_string(),
        "tianyi,tyfza1-4ge-asic"
        | "tianyi_tyfza1-4ge-asic"
        | "tianyi_tyfza1_4ge_asic"
        | "chinatelecom,tyfza1-4ge-asic"
        | "chinatelecom_tyfza1-4ge-asic" => "tianyi,tyfza1-4ge-asic".to_string(),
        "tianyi,tyfca1-2p5g"
        | "tianyi_tyfca1_2p5g"
        | "chinatelecom,tyfca1-2p5g"
        | "tianyi,tyfca1"
        | "tyfca1-2p5g"
        | "tyfca1" => "tianyi,tyfca1-2p5g".to_string(),
        "youhua,pt1500-h10-2p5g"
        | "youhua_pt1500_h10_2p5g"
        | "youhua,pt1500-h10"
        | "pt1500-h10-2p5g"
        | "pt1500-h10"
        | "pt1500" => "youhua,pt1500-h10-2p5g".to_string(),
        "youhua,pt1500-h01-2p5g"
        | "youhua_pt1500_h01_2p5g"
        | "youhua,pt1500-h01"
        | "pt1500-h01-2p5g"
        | "pt1500-h01" => "youhua,pt1500-h01-2p5g".to_string(),
        "youhua,pt1570-h10-ct-2p5g"
        | "youhua_pt1570_h10_ct_2p5g"
        | "youhua,pt1570-h10-ct"
        | "pt1570-h10-ct-2p5g"
        | "pt1570-h10-ct"
        | "pt1570-h10"
        | "pt1570" => "youhua,pt1570-h10-ct-2p5g".to_string(),
        "youhua,pt1570-h10-cu-2p5g"
        | "youhua_pt1570_h10_cu_2p5g"
        | "youhua,pt1570-h10-cu"
        | "pt1570-h10-cu-2p5g"
        | "pt1570-h10-cu" => "youhua,pt1570-h10-cu-2p5g".to_string(),
        "youhua,pt1570-r10-4ge"
        | "youhua_pt1570_r10_4ge"
        | "youhua,pt1570-r10"
        | "pt1570-r10-4ge"
        | "pt1570-r10" => "youhua,pt1570-r10-4ge".to_string(),
        _ => lowered,
    }
}

/// Return true when `board` (normalized) uses OpenWrt eMMC GPT `sysupgrade-tar` layout.
pub fn is_emmc_gpt_board(board: &str) -> bool {
    matches!(board, "glinet,gl-mt6000")
}

/// Return true when `board` (normalized) is a MediaTek Filogic FIT sysupgrade board
/// (BPI-R4 / Redmi AX6000 U-Boot Mod / ASUS ZenWiFi BT8 U-Boot Mod).
pub fn is_fit_sysupgrade_board(board: &str) -> bool {
    matches!(
        board,
        "bananapi,bpi-r4"
            | "bananapi,bpi-r4-poe"
            | "xiaomi,redmi-router-ax6000-ubootmod"
            | "asus,zenwifi-bt8-ubootmod"
    )
}

/// True when the normalized board uses Rockchip SD/eMMC SquashFS block disk images (`rockchip/armv8`).
pub fn is_rockchip_sd_emmc_board(board: &str) -> bool {
    matches!(
        board,
        "friendlyarm,nanopi-r6s" | "friendlyarm,nanopi-r6c" | "friendlyarm,nanopi-r5s"
    )
}

/// Human-friendly device label for status output.
pub fn board_display_label(board: &str) -> &'static str {
    match board {
        "zte,g100s-17n3" => "ZTE G100S/P-17N3",
        "zte,g100p-17n3-256m" => "ZTE G100P-17N3 (256M Legacy)",
        "zte,g100p-17n6" => "ZTE G100P-17N6",
        "zte,g7715v5" => "ZTE ZXHN G7715V5 (256M)",
        "zte,g7716v6" => "ZTE ZXHN G7716V6 (256M)",
        "zte,f7015tv3" => "ZTE ZXHN F7015TV3",
        "zte,f7715tv3" => "ZTE F7715TV3 (256M)",
        "zte,g7615" => "ZTE ZXHN G7615 (ZX279132)",
        "zte,g7615a" => "ZTE ZXHN G7615A (ZX279132)",
        "bananapi,bpi-r4" => "Banana Pi BPI-R4 (MT7988A)",
        "bananapi,bpi-r4-poe" => "Banana Pi BPI-R4 PoE 2.5GE (MT7988A)",
        "glinet,gl-mt6000" => "GL.iNet GL-MT6000 Flint 2 (MT7986A)",
        "xiaomi,redmi-router-ax6000-ubootmod" => "Redmi Router AX6000 U-Boot Mod (MT7986A)",
        "asus,zenwifi-bt8" => "ASUS ZenWiFi BT8 (MT7988D)",
        "asus,zenwifi-bt8-ubootmod" => "ASUS ZenWiFi BT8 U-Boot mod (MT7988D)",
        "glinet,gl-mt3600be" => "GL.iNet GL-MT3600BE (MT7987A)",
        "friendlyarm,nanopi-r6s" => "FriendlyElec NanoPi R6S (RK3588S)",
        "friendlyarm,nanopi-r6c" => "FriendlyElec NanoPi R6C (RK3588S)",
        "friendlyarm,nanopi-r5s" => "FriendlyElec NanoPi R5S (RK3568)",
        "x86,generic" => "Generic x86_64 (EFI/SquashFS)",
        "tianyi,tyfza1-2p5g" => "Tianyi TYFZA1 2.5G (RTL9617C)",
        "tianyi,tyfza1-4ge" => "Tianyi TYFZA1 4GE (RTL9617C)",
        "tianyi,tyfza1-2p5g-asic" => "Tianyi TYFZA1 2.5G ASIC (RTL9617C)",
        "tianyi,tyfza1-4ge-asic" => "Tianyi TYFZA1 4GE ASIC (RTL9617C)",
        "tianyi,tyfca1-2p5g" => "Tianyi TYFCA1 2.5G (RTL9607DM GPON)",
        "youhua,pt1500-h10-2p5g" => "Youhua PT1500-H10 2.5G (RTL9617C Wired)",
        "youhua,pt1500-h01-2p5g" => "Youhua PT1500-H01 2.5G (RTL9617C Wired)",
        "youhua,pt1570-h10-ct-2p5g" => "Youhua PT1570-H10-CT 2.5G (RTL9617C)",
        "youhua,pt1570-h10-cu-2p5g" => "Youhua PT1570-H10-CU 2.5G (RTL9617C)",
        "youhua,pt1570-r10-4ge" | "youhua,pt1570-r10" => "Youhua PT1570-R10 4GE (RTL9617C)",
        "vsol,hg325ax30" => "VSOL HG325AX30 (RTL9607DQ)",
        "realtek,rtl9617c"
        | "realtek,rtl9615c"
        | "realtek,rtl9607dm"
        | "realtek,rtl9607dq"
        | "realtek,taurus" => "Realtek Taurus (RTL9617C)",
        _ => "Unknown Device",
    }
}

fn is_dmi_placeholder(val: &str) -> bool {
    let t = val.trim();
    if t.is_empty() {
        return true;
    }
    let lc = t.to_ascii_lowercase();
    matches!(
        lc.as_str(),
        "empty"
            | "none"
            | "default string"
            | "system manufacturer"
            | "system product name"
            | "to be filled by o.e.m."
            | "not specified"
            | "chassis manufacture"
    )
}

fn read_dmi_field(sysroot: Option<&Path>, field: &str) -> Option<String> {
    let p = resolve_sysroot(sysroot, &format!("/sys/devices/virtual/dmi/id/{field}"));
    let raw = fs::read_to_string(p).ok()?;
    let cleaned = raw.trim();
    (!cleaned.is_empty()).then(|| cleaned.to_string())
}

/// True when `sysroot` contains a readable Linux DMI table (`/sys/devices/virtual/dmi/id/*`).
pub fn has_dmi_table(sysroot: Option<&Path>) -> bool {
    ["sys_vendor", "board_vendor", "product_name", "board_name", "bios_vendor"]
        .iter()
        .any(|f| read_dmi_field(sysroot, f).is_some())
}

/// Build a human-friendly model string from `/tmp/sysinfo/model` or DMI vendor + product.
pub fn read_dmi_model_string(sysroot: Option<&Path>) -> Option<String> {
    let model_path = resolve_sysroot(sysroot, "/tmp/sysinfo/model");
    if let Ok(raw) = fs::read_to_string(&model_path) {
        let cleaned = raw.trim();
        if !cleaned.is_empty() && !is_dmi_placeholder(cleaned) {
            return Some(cleaned.to_string());
        }
    }
    let vendor = ["sys_vendor", "board_vendor"]
        .iter()
        .find_map(|f| read_dmi_field(sysroot, f).filter(|v| !is_dmi_placeholder(v)));
    let product = ["product_name", "board_name"]
        .iter()
        .find_map(|f| read_dmi_field(sysroot, f).filter(|v| !is_dmi_placeholder(v)));
    match (vendor, product) {
        (Some(v), Some(p)) => {
            if p.to_ascii_lowercase().starts_with(&v.to_ascii_lowercase()) {
                Some(p)
            } else {
                Some(format!("{v} {p}"))
            }
        }
        (None, Some(p)) => Some(p),
        (Some(v), None) => Some(v),
        (None, None) => None,
    }
}

fn openwrt_release_is_x86_64(sysroot: Option<&Path>) -> bool {
    let path = resolve_sysroot(sysroot, "/etc/openwrt_release");
    let Ok(text) = fs::read_to_string(path) else {
        return false;
    };
    text.lines().any(|line| {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("DISTRIB_TARGET=") {
            let v = rest.trim().trim_matches(['\'', '"']);
            return v == "x86/64";
        }
        if let Some(rest) = t.strip_prefix("DISTRIB_ARCH=") {
            let v = rest.trim().trim_matches(['\'', '"']);
            return v == "x86_64";
        }
        false
    })
}

fn board_raw_looks_x86(raw: &str) -> bool {
    let lc = raw.trim().to_ascii_lowercase();
    if lc.is_empty() || lc.starts_with("zte,") || lc.starts_with("zte_") {
        return false;
    }
    matches!(
        lc.as_str(),
        "x86,generic" | "generic,x86-64" | "x86-64" | "x86-64-generic" | "x86_64" | "x86/64"
    ) || lc.contains("qemu")
        || lc.contains("vmware")
        || lc.contains("virtualbox")
        || lc.contains("bochs")
        || lc.contains("proxmox")
        || lc.contains("hyper-v")
        || lc.contains("innotek")
        || lc.contains("intel-")
        || lc.contains("amd-")
}

/// Detect whether `sysroot` represents a generic `x86_64` board (QEMU/PVE/ESXi/Mini PC)
/// rather than a ZTE DeviceTree board. Empty unit-test sysroots (`sysroot.is_some()` with
/// no DMI, no `x86/64` release, and no x86 board slug) stay `false` so existing tests remain
/// deterministic across both `aarch64` and `x86_64` build hosts.
pub fn is_x86_64_sysroot(
    sysroot: Option<&Path>,
    dt_compat_entries: &[String],
    board_raw: &str,
) -> bool {
    if dt_compat_entries
        .iter()
        .any(|c| c.to_ascii_lowercase().starts_with("zte,"))
    {
        return false;
    }
    let raw_lc = board_raw.trim().to_ascii_lowercase();
    if raw_lc.starts_with("zte,") || raw_lc.starts_with("zte_") {
        return false;
    }
    if board_raw_looks_x86(board_raw) {
        return true;
    }
    if dt_compat_entries.is_empty() {
        if has_dmi_table(sysroot) || openwrt_release_is_x86_64(sysroot) {
            return true;
        }
        if sysroot.is_none() && cfg!(target_arch = "x86_64") {
            return true;
        }
    }
    false
}

fn read_dt_compat_entries(sysroot: Option<&Path>) -> Vec<String> {
    let dt_path = resolve_sysroot(sysroot, "/proc/device-tree/compatible");
    fs::read(&dt_path)
        .ok()
        .map(|raw| {
            raw.split(|&b| b == 0 || b == b'\n')
                .filter_map(|slice| std::str::from_utf8(slice).ok())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default()
}

/// Detect raw board identifier from `/proc/device-tree/compatible` (first NUL-delimited entry)
/// with fallback to `/tmp/sysinfo/board_name`.
pub fn detect_board_raw(sysroot: Option<&Path>) -> Option<String> {
    let dt_path = resolve_sysroot(sysroot, "/proc/device-tree/compatible");
    if let Ok(raw) = fs::read(&dt_path) {
        if let Some(first) = raw
            .split(|&b| b == 0)
            .filter_map(|slice| std::str::from_utf8(slice).ok())
            .map(str::trim)
            .find(|s| !s.is_empty())
        {
            return Some(first.to_string());
        }
    }

    let sysinfo_path = resolve_sysroot(sysroot, "/tmp/sysinfo/board_name");
    if let Ok(text) = fs::read_to_string(&sysinfo_path) {
        let trimmed = text.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }

    if has_dmi_table(sysroot) || openwrt_release_is_x86_64(sysroot) || (sysroot.is_none() && cfg!(target_arch = "x86_64")) {
        return Some("x86,generic".to_string());
    }

    None
}

/// Parse `/proc/mtd` lines into `MtdPartition` entries.
pub fn parse_proc_mtd(text: &str) -> Vec<MtdPartition> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("mtd") {
            continue;
        }
        let Some((dev, rest)) = trimmed.split_once(':') else {
            continue;
        };
        let mut fields = rest.split_whitespace();
        let Some(size_hex) = fields.next() else {
            continue;
        };
        let Some(erase_hex) = fields.next() else {
            continue;
        };
        let Ok(size) = u64::from_str_radix(size_hex, 16) else {
            continue;
        };
        let Ok(erasesize) = u64::from_str_radix(erase_hex, 16) else {
            continue;
        };
        let name = rest
            .split('"')
            .nth(1)
            .unwrap_or("")
            .trim()
            .to_string();
        out.push(MtdPartition {
            dev: dev.trim().to_string(),
            size,
            erasesize,
            name,
        });
    }
    out
}

fn read_mtd_offset(sysroot: Option<&Path>, dev: &str) -> Option<u64> {
    let path = resolve_sysroot(sysroot, &format!("/sys/class/mtd/{dev}/offset"));
    let raw = fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse::<u64>().ok()
    }
}

/// Infer exact MTD flash layout `compat_version` and description for a normalized board,
/// optionally reading authoritative `/sys/class/mtd/mtdX/offset` values from `sysroot`.
pub fn infer_compat_version_with_sysroot(
    sysroot: Option<&Path>,
    board: &str,
    parts: &[MtdPartition],
) -> (Option<String>, String) {
    infer_compat_version_inner(Some(sysroot), board, parts)
}

/// Infer exact MTD flash layout `compat_version` and description for a normalized board.
///
/// Strict dynamic hardware mapping:
/// - `zte,g100p-17n6`: 16 MiB kernel, >=464 MiB (128K/256K PEB) or >=460 MiB (512K PEB) PEB-aligned UBI, matching PEB in 128K/256K/512K, no rescue => "2.0"
/// - `zte,g100s-17n3`:
///   - `kernel=0x01000000` + `ubi >= 0x0d500000` (128K/256K PEB) or `>= 0x0d100000` (512K PEB), matching PEB in 128K/256K/512K, no `rescue` => `"2.0"` (256M/512M/1G/2G+ auto-detected)
///   - `kernel=0x01000000` + `rescue=0x01000000` + `ubi=0x1c000000` => `"3.0"` (448 MiB UBI + Rescue)
/// - `zte,g100p-17n3-256m`:
///   - `kernel=0x01000000` + `ubi >= 0x0d500000` (128K/256K PEB) or `>= 0x0d100000` (512K PEB), matching PEB in 128K/256K/512K, no `rescue` => `"1.0"` (legacy 256M+)
/// - `zte,f7715tv3`:
///   - `kernel=0x01000000` + `ubi=0x0d500000` (no `rescue`) => `"1.0"` (256 MiB Flash / 213 MiB UBI)
pub fn infer_compat_version(board: &str, parts: &[MtdPartition]) -> (Option<String>, String) {
    infer_compat_version_inner(None, board, parts)
}

fn read_system_compat_version(sysroot: Option<&Path>) -> Option<String> {
    let sys_path = resolve_sysroot(sysroot, "/etc/config/system");
    if let Ok(text) = fs::read_to_string(&sys_path) {
        for raw in text.lines() {
            let line = raw.trim();
            if let Some(rest) = line.strip_prefix("option") {
                let mut parts = rest.split_whitespace();
                let key = parts.next().unwrap_or("").trim_matches(['\'', '"']);
                if key == "compat_version" {
                    let val = parts.next().unwrap_or("").trim_matches(['\'', '"']);
                    if !val.is_empty() {
                        return Some(val.to_string());
                    }
                }
            }
        }
    }
    None
}

fn infer_fit_sysupgrade_compat(
    sysfs_root: Option<Option<&Path>>,
    board: &str,
) -> (Option<String>, String) {
    if board == "glinet,gl-mt6000" {
        let compat = sysfs_root
            .and_then(read_system_compat_version)
            .unwrap_or_else(|| "1.0".to_string());
        return (
            Some(compat.clone()),
            format!("OpenWrt 8 GiB eMMC GPT sysupgrade layout (glinet,gl-mt6000, compat {compat})"),
        );
    }
    if board == "xiaomi,redmi-router-ax6000-ubootmod" {
        let compat = sysfs_root
            .and_then(read_system_compat_version)
            .unwrap_or_else(|| "1.0".to_string());
        if let Some(sr) = sysfs_root {
            let mtd_path = resolve_sysroot(sr, "/proc/mtd");
            if let Ok(text) = fs::read_to_string(&mtd_path) {
                let parts = parse_proc_mtd(&text);
                if !parts.is_empty() {
                    let has_ubi = parts.iter().any(|p| p.name == "ubi");
                    let has_stock_dual =
                        parts.iter().any(|p| p.name == "ubi1" || p.name == "overlay");
                    if !has_ubi || has_stock_dual {
                        return (
                            None,
                            "Detected non-ubootmod SPI-NAND layout (missing single 'ubi' or found stock 'ubi1'/'overlay'); refusing FIT sysupgrade".to_string(),
                        );
                    }
                }
            }
        }
        return (
            Some(compat.clone()),
            format!("OpenWrt 128 MiB SPI-NAND UBI FIT sysupgrade layout (ax6000-ubootmod, compat {compat})"),
        );
    }
    if board == "asus,zenwifi-bt8-ubootmod" {
        let compat = sysfs_root
            .and_then(read_system_compat_version)
            .unwrap_or_else(|| "1.0".to_string());
        if let Some(sr) = sysfs_root {
            let mtd_path = resolve_sysroot(sr, "/proc/mtd");
            if let Ok(text) = fs::read_to_string(&mtd_path) {
                let parts = parse_proc_mtd(&text);
                if parts.iter().any(|p| p.name == "Bootloader") {
                    return (
                        None,
                        "Detected ASUS stock Bootloader MTD on bt8-ubootmod; install U-Boot mod first"
                            .to_string(),
                    );
                }
                if let Some(u) = parts.iter().find(|p| p.name == "UBI_DEV") {
                    let valid_peb = matches!(u.erasesize, 0x20000 | 0x40000);
                    if valid_peb && u.size >= 0x0700_0000 && u.size % u.erasesize == 0 {
                        return (
                            Some(compat.clone()),
                            format!(
                                "{} MiB UBI_DEV FIT layout (ASUS ZenWiFi BT8 U-Boot mod, compat {compat})",
                                u.size / (1024 * 1024)
                            ),
                        );
                    }
                    return (
                        None,
                        format!(
                            "Unsupported ASUS ZenWiFi BT8 U-Boot mod UBI_DEV size (0x{:08x})",
                            u.size
                        ),
                    );
                }
            }
        }
        return (
            Some(compat.clone()),
            format!("FIT UBI sysupgrade layout (ASUS ZenWiFi BT8 U-Boot mod, compat {compat})"),
        );
    }
    let default_compat = match board {
        "bananapi,bpi-r4" | "bananapi,bpi-r4-poe" => "1.1",
        _ => return (None, "Unsupported FIT sysupgrade board".to_string()),
    };
    let compat = sysfs_root
        .and_then(read_system_compat_version)
        .unwrap_or_else(|| default_compat.to_string());
    let desc = format!("MediaTek MT7988A FIT sysupgrade (SD/eMMC/SPI-NAND, compat {compat})");
    (Some(compat), desc)
}

fn is_taurus_dt_present(sysroot: Option<&Path>) -> bool {
    let dt_path = resolve_sysroot(sysroot, "/proc/device-tree/compatible");
    fs::read(&dt_path).ok().is_some_and(|raw| {
        raw.split(|&b| b == 0 || b == b'\n')
            .filter_map(|s| std::str::from_utf8(s).ok())
            .map(normalize_board)
            .any(|c| is_taurus_board_id(&c))
    })
}

fn infer_taurus_fitblk_compat(parts: &[MtdPartition]) -> (Option<String>, String) {
    let Some(ubi) = parts
        .iter()
        .find(|p| p.name == "ubi_device" || p.name == "ubi")
    else {
        return (
            None,
            "Unrecognized Taurus MTD table (missing ubi_device partition)".to_string(),
        );
    };
    let valid_peb = matches!(ubi.erasesize, 0x20000 | 0x40000 | 0x80000);
    if valid_peb && ubi.size >= TAURUS_MIN_UBI_DEVICE_BYTES && ubi.size % ubi.erasesize == 0 {
        (
            Some(TAURUS_FITBLK_COMPAT_VERSION.to_string()),
            format!(
                "{} MiB fitblk single-UBI layout (Taurus, .itb < 48 MiB, Image < 16 MiB)",
                ubi.size / (1024 * 1024)
            ),
        )
    } else {
        (
            None,
            format!(
                "Unsupported Taurus ubi_device layout (size=0x{:08x}, erasesize=0x{:x})",
                ubi.size, ubi.erasesize
            ),
        )
    }
}

fn infer_tyfza1_fitblk_compat(
    sysfs_root: Option<Option<&Path>>,
    parts: &[MtdPartition],
) -> (Option<String>, String) {
    let Some(ubi) = parts
        .iter()
        .find(|p| p.name == "ubi_device" || p.name == "ubi")
    else {
        return (
            None,
            "Missing Taurus ubi_device MTD partition".to_string(),
        );
    };
    if !matches!(ubi.erasesize, 0x20000 | 0x40000)
        || ubi.size < TAURUS_UBI_MIN_256M_BYTES
        || ubi.size % ubi.erasesize != 0
    {
        return (
            None,
            format!(
                "Unsupported Taurus ubi_device geometry (size=0x{:08x}, erasesize=0x{:08x})",
                ubi.size, ubi.erasesize
            ),
        );
    }
    if let Some(boot) = parts.iter().find(|p| p.name == "boot") {
        if boot.size != 0x0020_0000 {
            return (
                None,
                format!("Unsupported Taurus boot partition size (0x{:08x})", boot.size),
            );
        }
    }
    if let Some(uoff) = sysfs_root.and_then(|sr| read_mtd_offset(sr, &ubi.dev)) {
        if uoff != 0x0034_0000 {
            return (
                None,
                format!(
                    "Unsupported Taurus ubi_device offset (0x{:08x}, expected 0x00340000)",
                    uoff
                ),
            );
        }
    }
    (
        Some(TAURUS_FITBLK_COMPAT_VERSION.to_string()),
        format!(
            "256 MiB SPI-NAND / {} MiB UBI fitblk layout (Realtek Taurus, compat 1.0)",
            ubi.size / (1024 * 1024)
        ),
    )
}

fn infer_compat_version_inner(
    sysfs_root: Option<Option<&Path>>,
    board: &str,
    parts: &[MtdPartition],
) -> (Option<String>, String) {
    if is_emmc_gpt_board(board) || is_fit_sysupgrade_board(board) {
        return infer_fit_sysupgrade_compat(sysfs_root, board);
    }
    if board == "asus,zenwifi-bt8" {
        let has_ubootmod_bl2 = parts.iter().any(|p| p.name == "bl2");
        if let Some(u) = parts.iter().find(|p| p.name == "UBI_DEV") {
            let valid_peb = matches!(u.erasesize, 0x20000 | 0x40000);
            if !has_ubootmod_bl2
                && valid_peb
                && u.size >= 0x0700_0000
                && u.size % u.erasesize == 0
            {
                return (
                    Some("1.0".to_string()),
                    format!(
                        "{} MiB UBI_DEV SPI-NAND layout (ASUS stock, compat 1.0)",
                        u.size / (1024 * 1024)
                    ),
                );
            }
        }
        return (
            None,
            "Unsupported ASUS ZenWiFi BT8 stock flash layout (requires UBI_DEV without bl2)"
                .to_string(),
        );
    }
    if board == "glinet,gl-mt3600be" {
        if let Some(u) = parts.iter().find(|p| p.name == "ubi") {
            let valid_peb = matches!(u.erasesize, 0x20000 | 0x40000 | 0x80000);
            if valid_peb && u.size >= 0x1000_0000 && u.size % u.erasesize == 0 {
                return (
                    Some("1.0".to_string()),
                    format!(
                        "{} MiB UBI SPI-NAND layout (KERNEL_IN_UBI, compat 1.0)",
                        u.size / (1024 * 1024)
                    ),
                );
            }
        }
        return (
            None,
            "Unsupported GL.iNet GL-MT3600BE SPI-NAND flash layout".to_string(),
        );
    }
    if is_tyfza1_board(board) {
        return infer_tyfza1_fitblk_compat(sysfs_root, parts);
    }
    if is_realtek_taurus_board(board) {
        let ubi = parts
            .iter()
            .find(|p| p.name == "ubi_device" || p.name == "ubi");
        let rescue = parts.iter().find(|p| p.name == "rescue");
        let Some(u) = ubi else {
            return (
                None,
                "Missing Realtek Taurus 'ubi_device' MTD partition".to_string(),
            );
        };
        let valid_peb = matches!(u.erasesize, 0x20000 | 0x40000 | 0x80000);
        let uoff = sysfs_root.and_then(|sr| read_mtd_offset(sr, &u.dev));
        let offset_ok = match uoff {
            Some(off) => off == 0x0034_0000,
            None => true,
        };
        if rescue.is_none()
            && valid_peb
            && offset_ok
            && u.size >= TAURUS_UBI_MIN_BYTES
            && u.size % u.erasesize == 0
        {
            return (
                Some(TAURUS_FITBLK_COMPAT_VERSION.to_string()),
                format!(
                    "{} MiB fitblk single-UBI layout (Realtek Taurus, compat 1.0)",
                    u.size / (1024 * 1024)
                ),
            );
        }
        return (
            None,
            format!(
                "Unsupported Realtek Taurus fitblk UBI layout (ubi=0x{:08x}, erasesize=0x{:06x})",
                u.size, u.erasesize
            ),
        );
    }
    if is_taurus_board_id(board) || sysfs_root.is_some_and(is_taurus_dt_present) {
        return infer_taurus_fitblk_compat(parts);
    }

    let kernel = parts.iter().find(|p| p.name == "kernel");
    let rescue = parts.iter().find(|p| p.name == "rescue");

    // ZX279132 Syzygy `prod-single-104` dual-UBI layout:
    // kernel (12 MiB @ 0x00d00000) + rootfs (104 MiB @ 0x01a00000) + rootfs_data (125 MiB @ 0x08200000), PEB 128 KiB.
    if matches!(board, "zte,g7615" | "zte,g7615a") {
        let rootfs = parts.iter().find(|p| p.name == "rootfs");
        let rootfs_data = parts.iter().find(|p| p.name == "rootfs_data");
        let (Some(k), Some(r), Some(d)) = (kernel, rootfs, rootfs_data) else {
            return (
                None,
                "Unsupported ZX279132 flash layout (requires Syzygy prod-single-104 kernel/rootfs/rootfs_data)".to_string(),
            );
        };
        let peb_ok = k.erasesize == 0x20000
            && r.erasesize == 0x20000
            && d.erasesize == 0x20000;
        let sizes_ok = k.size == 0x00c0_0000
            && r.size == 0x0680_0000
            && d.size == 0x07d0_0000;
        let koff = sysfs_root.and_then(|sr| read_mtd_offset(sr, &k.dev));
        let roff = sysfs_root.and_then(|sr| read_mtd_offset(sr, &r.dev));
        let doff = sysfs_root.and_then(|sr| read_mtd_offset(sr, &d.dev));
        let offsets_ok = match (koff, roff, doff) {
            (Some(ko), Some(ro), Some(do_)) => {
                ko == 0x00d0_0000 && ro == 0x01a0_0000 && do_ == 0x0820_0000
            }
            _ => true,
        };
        if rescue.is_none() && peb_ok && sizes_ok && offsets_ok {
            return (
                Some("1.0".to_string()),
                "Syzygy prod-single-104 Dual-UBI layout (12 MiB kernel / 104 MiB rootfs / 125 MiB rootfs_data, compat 1.0)".to_string(),
            );
        }
        return (
            None,
            format!(
                "Unsupported ZX279132 Syzygy layout (kernel=0x{:08x}, rootfs=0x{:08x}, rootfs_data=0x{:08x})",
                k.size, r.size, d.size
            ),
        );
    }

    let ubi = parts.iter().find(|p| p.name == "ubi");

    let (Some(k), Some(u)) = (kernel, ubi) else {
        return (None, "Unrecognized MTD partition table".to_string());
    };

    if k.size != 0x0100_0000 {
        return (
            None,
            format!("Unsupported kernel partition size (0x{:08x})", k.size),
        );
    }

    let valid_g100_peb =
        k.erasesize == u.erasesize && matches!(k.erasesize, 0x20000 | 0x40000 | 0x80000);
    let min_256m_ubi = if u.erasesize == 0x80000 {
        0x0d10_0000
    } else {
        0x0d50_0000
    };
    let min_512m_ubi = if u.erasesize == 0x80000 {
        0x1cc0_0000
    } else {
        0x1d00_0000
    };

    let koff = sysfs_root.and_then(|sr| read_mtd_offset(sr, &k.dev));
    let uoff = sysfs_root.and_then(|sr| read_mtd_offset(sr, &u.dev));

    match board {
        "zte,g100p-17n6" => {
            let offsets_ok = match (koff, uoff) {
                (Some(ko), Some(uo)) => ko == 0x01c0_0000 && uo == 0x02c0_0000,
                _ => true,
            };
            if rescue.is_none()
                && valid_g100_peb
                && offsets_ok
                && u.size >= min_512m_ubi
                && u.size % u.erasesize == 0
            {
                (
                    Some("2.0".to_string()),
                    format!(
                        "{} MiB UBI layout (auto-detected, compat 2.0)",
                        u.size / (1024 * 1024)
                    ),
                )
            } else {
                (None, "Unsupported G100P-17N6 flash layout".to_string())
            }
        }
        "zte,g100s-17n3" => {
            let valid_ubi_span = match (koff, uoff) {
                (Some(ko), Some(uo)) => {
                    (ko == 0x0170_0000 && uo == 0x0270_0000 && u.size >= min_256m_ubi)
                        || (ko == 0x01c0_0000 && uo == 0x02c0_0000 && u.size >= min_512m_ubi)
                }
                _ => {
                    let kernel_prefix: u64 = koff.unwrap_or_else(|| {
                        parts
                            .iter()
                            .take_while(|p| p.name != "kernel")
                            .map(|p| p.size)
                            .sum()
                    });
                    if kernel_prefix == 0x01c0_0000 {
                        u.size >= min_512m_ubi
                    } else {
                        u.size >= min_256m_ubi
                    }
                }
            };
            if rescue.is_none()
                && valid_g100_peb
                && valid_ubi_span
                && u.size % u.erasesize == 0
            {
                (
                    Some("2.0".to_string()),
                    format!(
                        "{} MiB UBI layout (auto-detected, compat 2.0)",
                        u.size / (1024 * 1024)
                    ),
                )
            } else if let Some(r) = rescue {
                if valid_g100_peb && r.size == 0x0100_0000 && u.size == 0x1c00_0000 {
                    (
                        Some("3.0".to_string()),
                        "448 MiB UBI + 16 MiB Rescue layout (compat 3.0)".to_string(),
                    )
                } else {
                    (
                        None,
                        format!(
                            "Unsupported G100S rescue/ubi layout (rescue=0x{:08x}, ubi=0x{:08x})",
                            r.size, u.size
                        ),
                    )
                }
            } else {
                (
                    None,
                    format!("Unsupported G100S UBI size (0x{:08x})", u.size),
                )
            }
        }
        "zte,g100p-17n3-256m" => {
            let offsets_ok = match (koff, uoff) {
                (Some(ko), Some(uo)) => ko == 0x0170_0000 && uo == 0x0270_0000,
                _ => true,
            };
            if rescue.is_none()
                && valid_g100_peb
                && offsets_ok
                && u.size >= min_256m_ubi
                && u.size % u.erasesize == 0
            {
                (
                    Some("1.0".to_string()),
                    format!(
                        "{} MiB UBI layout (legacy 256M+, compat 1.0)",
                        u.size / (1024 * 1024)
                    ),
                )
            } else {
                (
                    None,
                    format!("Unsupported 256M UBI layout (ubi=0x{:08x})", u.size),
                )
            }
        }
        "zte,g7715v5" => {
            let offsets_ok = match (koff, uoff) {
                (Some(ko), Some(uo)) => ko == 0x0170_0000 && uo == 0x0270_0000,
                _ => true,
            };
            if rescue.is_none()
                && valid_g100_peb
                && offsets_ok
                && u.size >= min_256m_ubi
                && u.size % u.erasesize == 0
            {
                (
                    Some("1.0".to_string()),
                    format!(
                        "{} MiB UBI layout (256M NAND, compat 1.0)",
                        u.size / (1024 * 1024)
                    ),
                )
            } else {
                (
                    None,
                    format!("Unsupported G7715V5 UBI layout (ubi=0x{:08x})", u.size),
                )
            }
        }
        "zte,g7716v6" => {
            let offsets_ok = match (koff, uoff) {
                (Some(ko), Some(uo)) => ko == 0x0170_0000 && uo == 0x0270_0000,
                _ => true,
            };
            if rescue.is_none()
                && valid_g100_peb
                && offsets_ok
                && u.size >= min_256m_ubi
                && u.size % u.erasesize == 0
            {
                (
                    Some("1.0".to_string()),
                    format!(
                        "{} MiB UBI layout (256M NAND, compat 1.0)",
                        u.size / (1024 * 1024)
                    ),
                )
            } else {
                (
                    None,
                    format!("Unsupported G7716V6 UBI layout (ubi=0x{:08x})", u.size),
                )
            }
        }
        "zte,f7015tv3" => {
            let offsets_ok = match (koff, uoff) {
                (Some(ko), Some(uo)) => ko == 0x0090_0000 && uo == 0x0190_0000,
                _ => true,
            };
            if rescue.is_none() && valid_g100_peb && offsets_ok && u.size == 0x0e60_0000 {
                (
                    Some("1.0".to_string()),
                    "256 MiB SPI-NAND / 230 MiB UBI layout (compat 1.0)".to_string(),
                )
            } else {
                (
                    None,
                    format!("Unsupported F7015TV3 256M UBI layout (ubi=0x{:08x})", u.size),
                )
            }
        }
        "zte,f7715tv3" => {
            if rescue.is_none() && u.size == 0x0d50_0000 {
                (
                    Some("1.0".to_string()),
                    "256 MiB Flash / 213 MiB UBI layout (compat 1.0)".to_string(),
                )
            } else {
                (
                    None,
                    format!("Unsupported 256M UBI layout (ubi=0x{:08x})", u.size),
                )
            }
        }
        _ => (None, "Unsupported device board".to_string()),
    }
}

/// Parse `/proc/meminfo` and return `(mem_total_bytes, mem_available_bytes)`.
pub fn parse_proc_meminfo(text: &str) -> (u64, u64) {
    let mut mem_total_kib: Option<u64> = None;
    let mut mem_avail_kib: Option<u64> = None;
    let mut mem_free_kib: u64 = 0;
    let mut buffers_kib: u64 = 0;
    let mut cached_kib: u64 = 0;

    for line in text.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let Some(val_str) = rest.split_whitespace().next() else {
            continue;
        };
        let Ok(kib) = val_str.parse::<u64>() else {
            continue;
        };
        match key.trim() {
            "MemTotal" => mem_total_kib = Some(kib),
            "MemAvailable" => mem_avail_kib = Some(kib),
            "MemFree" => mem_free_kib = kib,
            "Buffers" => buffers_kib = kib,
            "Cached" => cached_kib = kib,
            _ => {}
        }
    }

    let total_bytes = mem_total_kib.unwrap_or(0).saturating_mul(1024);
    let avail_kib =
        mem_avail_kib.unwrap_or_else(|| mem_free_kib.saturating_add(buffers_kib).saturating_add(cached_kib));
    let avail_bytes = avail_kib.saturating_mul(1024);
    (total_bytes, avail_bytes)
}

/// Evaluate RAM guard: reserve the staged archive, extracted parts and the recovery ramroot.
pub fn evaluate_ram_guard(
    mem_total_bytes: u64,
    mem_available_bytes: u64,
    image_size_bytes: u64,
) -> RamGuard {
    let required_bytes = image_size_bytes.saturating_mul(2).saturating_add(RAM_GUARD_HEADROOM_BYTES);
    let enough_ram = mem_available_bytes >= required_bytes;
    let avail_mib = mem_available_bytes / (1024 * 1024);
    let mib = 1024 * 1024;
    let req_mib = required_bytes.saturating_add(mib - 1) / mib;
    let message = if enough_ram {
        format!("可用内存 {avail_mib} MiB，需要 {req_mib} MiB。")
    } else {
        format!(
            "可用 {avail_mib} MiB，升级需要 {req_mib} MiB（含 48 MiB 系统预留）。请释放内存后重试。"
        )
    };
    RamGuard {
        mem_total_bytes,
        mem_available_bytes,
        image_size_bytes,
        headroom_bytes: RAM_GUARD_HEADROOM_BYTES,
        required_bytes,
        enough_ram,
        message,
    }
}

fn classify_flash_topology(board: &str, compat: Option<&str>) -> FlashTopology {
    if is_emmc_gpt_board(board) {
        return match compat {
            Some(_) => FlashTopology::EmmcGpt,
            None => FlashTopology::Unsupported,
        };
    }
    if is_fit_sysupgrade_board(board) {
        return match compat {
            Some(_) => FlashTopology::FitSysupgrade,
            None => FlashTopology::Unsupported,
        };
    }
    if is_taurus_board_id(board) {
        return match compat {
            Some(_) => FlashTopology::FitblkSingleUbi,
            None => FlashTopology::Unsupported,
        };
    }
    if matches!(board, "zte,g7615" | "zte,g7615a") {
        return match compat {
            Some("1.0") => FlashTopology::SyzygyDualUbi104M,
            _ => FlashTopology::Unsupported,
        };
    }
    match compat {
        Some("1.0") | Some("2.0") => FlashTopology::SingleUbiNoRescue,
        Some("3.0") => FlashTopology::SingleUbiWithRescue,
        _ => FlashTopology::Unsupported,
    }
}

/// Classify `FlashTopology` alongside `compat_version` so callers explicitly distinguish
/// `single-ubi` no-rescue layouts, Syzygy dual-UBI layouts, OpenWrt FIT sysupgrade,
/// Realtek Taurus `fitblk` single-UBI, x86_64 block images, and legacy compat 3.0 rescue layouts.
fn infer_rockchip_sd_emmc_layout(sysroot: Option<&Path>) -> (Option<String>, String) {
    let cmdline = fs::read_to_string(resolve_sysroot(sysroot, "/proc/cmdline")).unwrap_or_default();
    let root_hint = cmdline
        .split_ascii_whitespace()
        .find_map(|tok| tok.strip_prefix("root="))
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let has_mmc = fs::read_dir(resolve_sysroot(sysroot, "/sys/block"))
        .ok()
        .is_some_and(|rd| {
            rd.flatten().any(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|n| n.starts_with("mmcblk"))
            })
        });
    let desc = match (root_hint, has_mmc) {
        (Some(root), _) => format!(
            "Rockchip SD/eMMC SquashFS block image (compat {ROCKCHIP_COMPAT_VERSION}, root={root})"
        ),
        (None, true) => {
            format!("Rockchip SD/eMMC SquashFS block image (compat {ROCKCHIP_COMPAT_VERSION}, mmcblk)")
        }
        (None, false) => {
            format!("Rockchip SD/eMMC SquashFS block image (compat {ROCKCHIP_COMPAT_VERSION})")
        }
    };
    (Some(ROCKCHIP_COMPAT_VERSION.to_string()), desc)
}

pub fn infer_flash_topology(board: &str, parts: &[MtdPartition]) -> FlashTopology {
    let norm = normalize_board(board);
    if norm == "x86,generic" {
        return FlashTopology::BlockImageEfi;
    }
    if is_rockchip_sd_emmc_board(&norm) {
        return FlashTopology::BlockImageSdEmmc;
    }
    if is_emmc_gpt_board(&norm) {
        return FlashTopology::EmmcGpt;
    }
    if is_fit_sysupgrade_board(&norm) {
        return FlashTopology::FitSysupgrade;
    }
    let compat = infer_compat_version(&norm, parts).0;
    classify_flash_topology(&norm, compat.as_deref())
}

/// Detect complete board, MTD `compat_version` (or FIT/x86_64/Taurus layout), current version, and RAM telemetry.
pub fn detect_device(sysroot: Option<&Path>) -> DeviceInfo {
    let dt_entries = read_dt_compat_entries(sysroot);
    let board_raw = detect_board_raw(sysroot).unwrap_or_else(|| "unknown".to_string());
    let is_taurus = is_taurus_board_id(&normalize_board(&board_raw)) || is_taurus_dt_present(sysroot);
    let is_x86_64 = !is_taurus && is_x86_64_sysroot(sysroot, &dt_entries, &board_raw);
    let board = if is_x86_64 {
        "x86,generic".to_string()
    } else {
        normalize_board(&board_raw)
    };
    let board_label = if is_x86_64 {
        read_dmi_model_string(sysroot)
            .unwrap_or_else(|| board_display_label("x86,generic").to_string())
    } else if is_taurus && board_display_label(&board) == "Unknown Device" {
        "Realtek Taurus (RTL9617C)".to_string()
    } else {
        board_display_label(&board).to_string()
    };

    let (compat_version, flash_topology, layout_description) = if is_x86_64 {
        let is_efi = resolve_sysroot(sysroot, "/sys/firmware/efi").exists();
        let desc = if is_efi {
            "x86_64 UEFI GPT Combined SquashFS (compat 1.0)".to_string()
        } else {
            "x86_64 BIOS/EFI Combined SquashFS (compat 1.0)".to_string()
        };
        (Some("1.0".to_string()), FlashTopology::BlockImageEfi, desc)
    } else if is_rockchip_sd_emmc_board(&board) {
        let (compat, desc) = infer_rockchip_sd_emmc_layout(sysroot);
        let topo = if compat.is_some() {
            FlashTopology::BlockImageSdEmmc
        } else {
            FlashTopology::Unsupported
        };
        (compat, topo, desc)
    } else if is_emmc_gpt_board(&board) || is_fit_sysupgrade_board(&board) {
        let (compat, desc) = infer_fit_sysupgrade_compat(Some(sysroot), &board);
        let topo = classify_flash_topology(&board, compat.as_deref());
        (compat, topo, desc)
    } else {
        let mtd_path = resolve_sysroot(sysroot, "/proc/mtd");
        match fs::read_to_string(&mtd_path) {
            Ok(text) => {
                let parts = parse_proc_mtd(&text);
                let (compat, desc) = infer_compat_version_with_sysroot(sysroot, &board, &parts);
                let topo = if is_taurus && compat.is_some() {
                    FlashTopology::FitblkSingleUbi
                } else {
                    classify_flash_topology(&board, compat.as_deref())
                };
                (compat, topo, desc)
            }
            Err(_) => (
                None,
                FlashTopology::Unsupported,
                "Unable to read /proc/mtd".to_string(),
            ),
        }
    };

    let meminfo_path = resolve_sysroot(sysroot, "/proc/meminfo");
    let (mem_total_bytes, mem_available_bytes) = match fs::read_to_string(&meminfo_path) {
        Ok(text) => parse_proc_meminfo(&text),
        Err(_) => (0, 0),
    };

    let current_version = detect_current_version(sysroot);

    DeviceInfo {
        board,
        board_raw,
        board_label,
        compat_version,
        flash_topology,
        layout_description,
        current_version,
        mem_total_bytes,
        mem_available_bytes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_root(tag: &str) -> PathBuf {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "zte-ota-board-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("proc/device-tree")).unwrap();
        fs::create_dir_all(dir.join("tmp/sysinfo")).unwrap();
        fs::create_dir_all(dir.join("etc")).unwrap();
        dir
    }

    #[test]
    fn n6_requires_dynamic_valid_geometry_and_no_rescue() {
        let id = "zte,g100p-17n6";
        assert_eq!(normalize_board("ZTE_G100P-17N6"), id);
        assert_eq!(normalize_board("zte,zxen-g100p-17n6"), id);
        assert_eq!(board_display_label(id), "ZTE G100P-17N6");
        for (ubi_hex, peb_hex, expect_mib) in [
            ("1cc00000", "00080000", "460 MiB"),
            ("1d000000", "00040000", "464 MiB"),
            ("3d000000", "00020000", "976 MiB"),
            ("7cc00000", "00080000", "1996 MiB"),
            ("7d000000", "00080000", "2000 MiB"),
        ] {
            let mtd = format!("mtd6: 01000000 {peb_hex} \"kernel\"\nmtd7: {ubi_hex} {peb_hex} \"ubi\"\n");
            let (compat, desc) = infer_compat_version(id, &parse_proc_mtd(&mtd));
            assert_eq!(compat.as_deref(), Some("2.0"), "{mtd}");
            assert!(desc.contains(expect_mib), "{desc}");
        }
        let base = "mtd6: 01000000 00040000 \"kernel\"\nmtd7: 1d000000 00040000 \"ubi\"\n";
        for bad in [
            "mtd6: 01000000 00040000 \"kernel\"\nmtd7: 1d000000 00020000 \"ubi\"\n".to_string(),
            "mtd6: 01000000 00040000 \"kernel\"\nmtd7: 1cc00000 00040000 \"ubi\"\n".to_string(),
            "mtd6: 01000000 00080000 \"kernel\"\nmtd7: 1cb80000 00080000 \"ubi\"\n".to_string(),
            base.replace("00040000", "00010000"),
            base.replace("1d000000", "0d500000"),
            base.replace("1d000000", "1d001000"),
            format!("{base}mtd8: 01000000 00040000 \"rescue\"\n"),
        ] {
            assert_eq!(infer_compat_version(id, &parse_proc_mtd(&bad)).0, None, "{bad}");
        }
    }

    #[test]
    fn unified_17n3_accepts_256m_512m_1g_2g_and_legacy_label() {
        let id = "zte,g100s-17n3";
        assert_eq!(board_display_label(id), "ZTE G100S/P-17N3");
        assert_eq!(board_display_label("zte,g100p-17n3-256m"), "ZTE G100P-17N3 (256M Legacy)");
        for (ubi_hex, peb_hex, expect_mib) in [
            ("0d100000", "00080000", "209 MiB"),
            ("0d500000", "00020000", "213 MiB"),
            ("1cc00000", "00080000", "460 MiB"),
            ("1d000000", "00040000", "464 MiB"),
            ("3d000000", "00040000", "976 MiB"),
            ("7cc00000", "00080000", "1996 MiB"),
            ("7d000000", "00080000", "2000 MiB"),
        ] {
            let mtd = format!("mtd4: 01000000 {peb_hex} \"kernel\"\nmtd5: {ubi_hex} {peb_hex} \"ubi\"\n");
            let (compat, desc) = infer_compat_version(id, &parse_proc_mtd(&mtd));
            assert_eq!(compat.as_deref(), Some("2.0"), "{mtd}");
            assert!(desc.contains(expect_mib), "{desc}");
        }
        assert_eq!(
            infer_compat_version(
                "zte,g100p-17n3-256m",
                &parse_proc_mtd("mtd4: 01000000 00080000 \"kernel\"\nmtd5: 0d100000 00080000 \"ubi\"\n")
            )
            .0
            .as_deref(),
            Some("1.0")
        );
        for bad in [
            "mtd4: 01000000 00020000 \"kernel\"\nmtd5: 0d400000 00020000 \"ubi\"\n",
            "mtd4: 01000000 00020000 \"kernel\"\nmtd5: 0d100000 00020000 \"ubi\"\n",
            "mtd4: 01000000 00080000 \"kernel\"\nmtd5: 0d080000 00080000 \"ubi\"\n",
            "mtd4: 01000000 00010000 \"kernel\"\nmtd5: 1d000000 00010000 \"ubi\"\n",
            "mtd4: 01000000 00040000 \"kernel\"\nmtd5: 1d000000 00020000 \"ubi\"\n",
            "mtd4: 01000000 00020000 \"kernel\"\nmtd5: 1d001000 00020000 \"ubi\"\n",
        ] {
            assert_eq!(infer_compat_version(id, &parse_proc_mtd(bad)).0, None, "{bad}");
        }
        for bad in [
            "mtd4: 01000000 00010000 \"kernel\"\nmtd5: 0d500000 00010000 \"ubi\"\n",
            "mtd4: 01000000 00040000 \"kernel\"\nmtd5: 0d500000 00020000 \"ubi\"\n",
            "mtd4: 01000000 00020000 \"kernel\"\nmtd5: 0d100000 00020000 \"ubi\"\n",
        ] {
            assert_eq!(
                infer_compat_version("zte,g100p-17n3-256m", &parse_proc_mtd(bad)).0,
                None,
                "{bad}"
            );
        }
    }

    #[test]
    fn detects_g100s_464m_compat_2_0_and_normalizes_zxen() {
        let root = temp_root("g100s-20");
        fs::write(
            root.join("proc/device-tree/compatible"),
            b"zte,zxen-g100s-17n3\0zte,zx279133\0",
        )
        .unwrap();
        fs::write(
            root.join("proc/mtd"),
            "dev:    size   erasesize  name\n\
             mtd0: 00100000 00020000 \"u-boot\"\n\
             mtd4: 01000000 00020000 \"kernel\"\n\
             mtd5: 1d000000 00020000 \"ubi\"\n",
        )
        .unwrap();
        fs::write(
            root.join("proc/meminfo"),
            "MemTotal:        475136 kB\nMemFree:         200000 kB\nMemAvailable:    280000 kB\n",
        )
        .unwrap();

        let dev = detect_device(Some(&root));
        assert_eq!(dev.board, "zte,g100s-17n3");
        assert_eq!(dev.board_raw, "zte,zxen-g100s-17n3");
        assert_eq!(dev.compat_version.as_deref(), Some("2.0"));
        assert_eq!(dev.mem_available_bytes, 280_000 * 1024);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn detects_g100s_448m_rescue_compat_3_0() {
        let root = temp_root("g100s-30");
        fs::write(
            root.join("proc/device-tree/compatible"),
            b"zte,g100s-17n3\0zte,zx279133\0",
        )
        .unwrap();
        fs::write(
            root.join("proc/mtd"),
            "dev:    size   erasesize  name\n\
             mtd4: 01000000 00020000 \"kernel\"\n\
             mtd5: 01000000 00020000 \"rescue\"\n\
             mtd6: 1c000000 00020000 \"ubi\"\n",
        )
        .unwrap();

        let dev = detect_device(Some(&root));
        assert_eq!(dev.board, "zte,g100s-17n3");
        assert_eq!(dev.compat_version.as_deref(), Some("3.0"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn detects_g100p_and_f7715tv3_256m_compat_1_0_with_sysinfo_fallback() {
        let root_p = temp_root("g100p-10");
        // No /proc/device-tree/compatible -> falls back to /tmp/sysinfo/board_name
        fs::write(root_p.join("tmp/sysinfo/board_name"), "zte,g100p-17n3-256m\n").unwrap();
        fs::write(
            root_p.join("proc/mtd"),
            "dev:    size   erasesize  name\n\
             mtd4: 01000000 00020000 \"kernel\"\n\
             mtd5: 0d500000 00020000 \"ubi\"\n",
        )
        .unwrap();
        let dev_p = detect_device(Some(&root_p));
        assert_eq!(dev_p.board, "zte,g100p-17n3-256m");
        assert_eq!(dev_p.compat_version.as_deref(), Some("1.0"));
        let _ = fs::remove_dir_all(&root_p);

        let root_f = temp_root("f7715-10");
        fs::write(
            root_f.join("proc/device-tree/compatible"),
            b"zte,f7715tv3\0zte,zx279133\0",
        )
        .unwrap();
        fs::write(
            root_f.join("proc/mtd"),
            "dev:    size   erasesize  name\n\
             mtd4: 01000000 00020000 \"kernel\"\n\
             mtd5: 0d500000 00020000 \"ubi\"\n",
        )
        .unwrap();
        let dev_f = detect_device(Some(&root_f));
        assert_eq!(dev_f.board, "zte,f7715tv3");
        assert_eq!(dev_f.compat_version.as_deref(), Some("1.0"));
        let _ = fs::remove_dir_all(&root_f);
    }

    #[test]
    fn ram_guard_reserves_archive_and_extraction_plus_headroom() {
        let image_size = 35 * 1024 * 1024; // 35 MiB
        let required = 2 * image_size + RAM_GUARD_HEADROOM_BYTES; // 118 MiB

        let pass = evaluate_ram_guard(256 * 1024 * 1024, required, image_size);
        assert!(pass.enough_ram);
        assert_eq!(pass.required_bytes, required);

        let fail = evaluate_ram_guard(256 * 1024 * 1024, required - 1, image_size);
        assert!(!fail.enough_ram);
        assert!(fail.message.contains("48 MiB"));

        for total_gib in [1u64, 2, 4] {
            let total = total_gib * 1024 * 1024 * 1024;
            let avail = total / 2;
            let guard = evaluate_ram_guard(total, avail, image_size);
            assert!(guard.enough_ram, "{total_gib}G RAM should pass guard");
            assert_eq!(guard.mem_total_bytes, total);
        }
    }

    #[test]
    fn harmonized_256m_plus_ubi_and_sysfs_mtd_offsets() {
        // Unified 17N3 with 256M+ UBI (e.g. 0x0e000000 = 224 MiB, strictly > min_256m)
        // must be accepted (harmonized `>=` with zte-g100-image.sh).
        let root_256 = temp_root("17n3-256m-sysfs");
        fs::write(
            root_256.join("proc/device-tree/compatible"),
            b"zte,g100s-17n3\0zte,zx279133\0",
        )
        .unwrap();
        fs::write(
            root_256.join("proc/mtd"),
            "dev:    size   erasesize  name\n\
             mtd4: 01000000 00020000 \"kernel\"\n\
             mtd5: 0e000000 00020000 \"ubi\"\n",
        )
        .unwrap();
        fs::create_dir_all(root_256.join("sys/class/mtd/mtd4")).unwrap();
        fs::create_dir_all(root_256.join("sys/class/mtd/mtd5")).unwrap();
        fs::write(
            root_256.join("sys/class/mtd/mtd4/offset"),
            format!("{}\n", 0x0170_0000u64),
        )
        .unwrap();
        fs::write(
            root_256.join("sys/class/mtd/mtd5/offset"),
            format!("{}\n", 0x0270_0000u64),
        )
        .unwrap();

        let dev_256 = detect_device(Some(&root_256));
        assert_eq!(dev_256.compat_version.as_deref(), Some("2.0"));
        assert!(dev_256.layout_description.contains("224 MiB"));
        let _ = fs::remove_dir_all(&root_256);

        // Authoritative /sys/class/mtd/mtdX/offset = 0x01c00000 (512M+ layout) must
        // reject a 256M UBI even if preceding /proc/mtd entries don't sum to 0x01c00000.
        let root_512_bad = temp_root("17n3-512m-offset-mismatch");
        fs::write(
            root_512_bad.join("proc/device-tree/compatible"),
            b"zte,g100s-17n3\0zte,zx279133\0",
        )
        .unwrap();
        fs::write(
            root_512_bad.join("proc/mtd"),
            "dev:    size   erasesize  name\n\
             mtd4: 01000000 00040000 \"kernel\"\n\
             mtd5: 0d500000 00040000 \"ubi\"\n",
        )
        .unwrap();
        fs::create_dir_all(root_512_bad.join("sys/class/mtd/mtd4")).unwrap();
        fs::create_dir_all(root_512_bad.join("sys/class/mtd/mtd5")).unwrap();
        fs::write(
            root_512_bad.join("sys/class/mtd/mtd4/offset"),
            format!("{}\n", 0x01c0_0000u64),
        )
        .unwrap();
        fs::write(
            root_512_bad.join("sys/class/mtd/mtd5/offset"),
            format!("{}\n", 0x02c0_0000u64),
        )
        .unwrap();

        let dev_bad = detect_device(Some(&root_512_bad));
        assert_eq!(dev_bad.compat_version, None);
        assert_eq!(dev_bad.flash_topology, FlashTopology::Unsupported);
        let _ = fs::remove_dir_all(&root_512_bad);
    }

    #[test]
    fn syzygy_dual_ubi_g7615_and_g7615a_detection_and_brick_guards() {
        const SYZYGY_MTD: &str = "dev:    size   erasesize  name\n\
             mtd0: 00100000 00020000 \"u-boot\"\n\
             mtd4: 00c00000 00020000 \"kernel\"\n\
             mtd6: 06800000 00020000 \"rootfs\"\n\
             mtd7: 07d00000 00020000 \"rootfs_data\"\n";

        for (raw_compat, expected_norm, expected_label) in [
            ("zte,g7615", "zte,g7615", "ZTE ZXHN G7615 (ZX279132)"),
            ("zte,g7615-cu", "zte,g7615", "ZTE ZXHN G7615 (ZX279132)"),
            ("zte,g7615-ct", "zte,g7615", "ZTE ZXHN G7615 (ZX279132)"),
            ("zte,g7615a", "zte,g7615a", "ZTE ZXHN G7615A (ZX279132)"),
            ("zte,zxhn-g7615a", "zte,g7615a", "ZTE ZXHN G7615A (ZX279132)"),
        ] {
            let root = temp_root(&format!("syzygy-{}", raw_compat.replace(',', "_")));
            fs::write(
                root.join("proc/device-tree/compatible"),
                format!("{raw_compat}\0zte,zx279132\0"),
            )
            .unwrap();
            fs::write(root.join("proc/mtd"), SYZYGY_MTD).unwrap();
            fs::create_dir_all(root.join("sys/class/mtd/mtd4")).unwrap();
            fs::create_dir_all(root.join("sys/class/mtd/mtd6")).unwrap();
            fs::create_dir_all(root.join("sys/class/mtd/mtd7")).unwrap();
            fs::write(root.join("sys/class/mtd/mtd4/offset"), format!("{}\n", 0x00d0_0000u64)).unwrap();
            fs::write(root.join("sys/class/mtd/mtd6/offset"), format!("{}\n", 0x01a0_0000u64)).unwrap();
            fs::write(root.join("sys/class/mtd/mtd7/offset"), format!("{}\n", 0x0820_0000u64)).unwrap();

            let dev = detect_device(Some(&root));
            assert_eq!(dev.board, expected_norm);
            assert_eq!(dev.board_label, expected_label);
            assert_eq!(dev.compat_version.as_deref(), Some("1.0"));
            assert_eq!(dev.flash_topology, FlashTopology::SyzygyDualUbi104M);
            assert_eq!(dev.flash_topology.as_str(), "syzygy_dual_ubi_104m");
            assert!(!dev.flash_topology.supports_automatic_slot_rollback());
            assert_eq!(
                dev.flash_topology.kernel_partition_bytes(),
                SYZYGY_KERNEL_PARTITION_BYTES
            );
            assert_eq!(
                dev.flash_topology.fit_hard_limit_bytes(),
                SYZYGY_FIT_HARD_LIMIT_BYTES
            );

            let inv = validate_compat_invariant(&dev, expected_norm, "1.0", "ferroos-g7615-sysupgrade.bin")
                .expect("valid Syzygy compat invariant");
            assert_eq!(inv.kernel_partition_bytes, 12 * 1024 * 1024);
            assert_eq!(inv.fit_hard_limit_bytes, 11 * 1024 * 1024 + 512 * 1024);
            let _ = fs::remove_dir_all(&root);
        }

        // Syzygy brick-prevention guard: CMCC & HX5-FM1Pro MUST NOT normalize to zte,g7615!
        for blocked in ["zte,g7615-cmcc", "zte,hx5-fm1pro"] {
            assert_ne!(normalize_board(blocked), "zte,g7615");
            assert_eq!(
                infer_flash_topology(blocked, &parse_proc_mtd(SYZYGY_MTD)),
                FlashTopology::Unsupported
            );
        }

        // Reject legacy 8M+128M single-UBI layout on zte,g7615
        let legacy_8m = "mtd4: 00800000 00020000 \"kernel\"\nmtd5: 08000000 00020000 \"ubi\"\n";
        assert_eq!(
            infer_compat_version("zte,g7615", &parse_proc_mtd(legacy_8m)).0,
            None
        );
        assert_eq!(
            infer_flash_topology("zte,g7615", &parse_proc_mtd(legacy_8m)),
            FlashTopology::Unsupported
        );
    }

    #[test]
    fn g7715v5_217m_shared_ubi_compat_1_0_and_cross_board_guard() {
        let id = "zte,g7715v5";
        assert_eq!(normalize_board("zte,zxhn-g7715v5"), id);
        assert_eq!(normalize_board("zte,zx279133-g7715v5"), id);
        assert_eq!(normalize_board("ZTE_G7715V5"), id);
        assert_eq!(board_display_label(id), "ZTE ZXHN G7715V5 (256M)");

        let root = temp_root("g7715v5-217m");
        fs::write(
            root.join("proc/device-tree/compatible"),
            b"zte,zxhn-g7715v5\0zte,zx279133\0",
        )
        .unwrap();
        fs::write(
            root.join("proc/mtd"),
            "dev:    size   erasesize  name\n\
             mtd0: 00300000 00020000 \"u-boot\"\n\
             mtd6: 01000000 00020000 \"kernel\"\n\
             mtd7: 0d900000 00020000 \"ubi\"\n",
        )
        .unwrap();
        fs::create_dir_all(root.join("sys/class/mtd/mtd6")).unwrap();
        fs::create_dir_all(root.join("sys/class/mtd/mtd7")).unwrap();
        fs::write(
            root.join("sys/class/mtd/mtd6/offset"),
            format!("{}\n", 0x0170_0000u64),
        )
        .unwrap();
        fs::write(
            root.join("sys/class/mtd/mtd7/offset"),
            format!("{}\n", 0x0270_0000u64),
        )
        .unwrap();

        let dev = detect_device(Some(&root));
        assert_eq!(dev.board, id);
        assert_eq!(dev.compat_version.as_deref(), Some("1.0"));
        assert_eq!(dev.flash_topology, FlashTopology::SingleUbiNoRescue);
        assert!(dev.layout_description.contains("217 MiB"), "{}", dev.layout_description);

        // Matching board + compat_version 1.0 sysupgrade.bin passes invariant
        let ok = validate_compat_invariant(
            &dev,
            "zte,g7715v5",
            "1.0",
            "ferroos-6.1.1-zte_g7715v5-squashfs-sysupgrade.bin",
        )
        .unwrap();
        assert_eq!(ok.board, id);
        assert_eq!(ok.compat_version, "1.0");
        assert!(!ok.supports_automatic_slot_rollback);

        // Cross-board flashing from G100P-256M (same compat 1.0!) MUST be rejected
        assert!(validate_compat_invariant(
            &dev,
            "zte,g100p-17n3-256m",
            "1.0",
            "ferroos-6.1.1-zte_g100p-17n3-256m-squashfs-sysupgrade.bin",
        )
        .is_err());

        // RAM initramfs .itb MUST be rejected from OTA
        assert!(validate_compat_invariant(
            &dev,
            "zte,g7715v5",
            "1.0",
            "ferroos-6.1.1-zte_g7715v5-initramfs-kernel.itb",
        )
        .is_err());

        // Rescue partition or mismatched PEB rejected
        for bad in [
            "mtd6: 01000000 00020000 \"kernel\"\nmtd7: 0d900000 00020000 \"ubi\"\nmtd8: 01000000 00020000 \"rescue\"\n",
            "mtd6: 01000000 00040000 \"kernel\"\nmtd7: 0d900000 00020000 \"ubi\"\n",
            "mtd6: 01000000 00020000 \"kernel\"\nmtd7: 0d400000 00020000 \"ubi\"\n",
        ] {
            assert_eq!(infer_compat_version(id, &parse_proc_mtd(bad)).0, None, "{bad}");
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn g7716v6_217m_shared_ubi_compat_1_0_and_cross_board_guard() {
        let id = "zte,g7716v6";
        assert_eq!(normalize_board("zte,zxhn-g7716v6"), id);
        assert_eq!(normalize_board("zte,zx279133-g7716v6"), id);
        assert_eq!(normalize_board("ZTE_G7716V6"), id);
        assert_eq!(board_display_label(id), "ZTE ZXHN G7716V6 (256M)");

        let root = temp_root("g7716v6-217m");
        fs::write(
            root.join("proc/device-tree/compatible"),
            b"zte,g7716v6\0zte,zxhn-g7716v6\0zte,zx279133\0",
        )
        .unwrap();
        fs::write(
            root.join("proc/mtd"),
            "dev:    size   erasesize  name\n\
             mtd0: 00300000 00020000 \"u-boot\"\n\
             mtd6: 01000000 00020000 \"kernel\"\n\
             mtd7: 0d900000 00020000 \"ubi\"\n",
        )
        .unwrap();
        fs::create_dir_all(root.join("sys/class/mtd/mtd6")).unwrap();
        fs::create_dir_all(root.join("sys/class/mtd/mtd7")).unwrap();
        fs::write(
            root.join("sys/class/mtd/mtd6/offset"),
            format!("{}\n", 0x0170_0000u64),
        )
        .unwrap();
        fs::write(
            root.join("sys/class/mtd/mtd7/offset"),
            format!("{}\n", 0x0270_0000u64),
        )
        .unwrap();

        let dev = detect_device(Some(&root));
        assert_eq!(dev.board, id);
        assert_eq!(dev.compat_version.as_deref(), Some("1.0"));
        assert_eq!(dev.flash_topology, FlashTopology::SingleUbiNoRescue);
        assert!(dev.layout_description.contains("217 MiB"), "{}", dev.layout_description);

        let ok = validate_compat_invariant(
            &dev,
            "zte,g7716v6",
            "1.0",
            "ferroos-6.1.5-zte_g7716v6-squashfs-sysupgrade.bin",
        )
        .unwrap();
        assert_eq!(ok.board, id);
        assert_eq!(ok.compat_version, "1.0");
        assert!(!ok.supports_automatic_slot_rollback);

        // Cross-board flashing between G7715V5 and G7716V6 (same 217M layout/compat 1.0!) MUST be rejected
        for other in ["zte,g7715v5", "zte,g100p-17n3-256m"] {
            assert!(validate_compat_invariant(
                &dev,
                other,
                "1.0",
                &format!("ferroos-6.1.5-{}-squashfs-sysupgrade.bin", other.replace(',', "_")),
            )
            .is_err());
        }

        assert!(validate_compat_invariant(
            &dev,
            "zte,g7716v6",
            "1.0",
            "ferroos-6.1.5-zte_g7716v6-initramfs-kernel.itb",
        )
        .is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn detects_f7015tv3_230m_ubi_compat_1_0_and_enforces_cross_board_invariant() {
        assert_eq!(normalize_board("zte,zxhn-f7015tv3"), "zte,f7015tv3");
        assert_eq!(normalize_board("ZTE_F7015TV3"), "zte,f7015tv3");
        assert_eq!(board_display_label("zte,f7015tv3"), "ZTE ZXHN F7015TV3");

        let root = temp_root("f7015tv3-230m");
        fs::write(
            root.join("proc/device-tree/compatible"),
            b"zte,zxhn-f7015tv3\0zte,zx279133\0",
        )
        .unwrap();
        fs::write(
            root.join("proc/mtd"),
            "dev:    size   erasesize  name\n\
             mtd0: 00300000 00020000 \"u-boot\"\n\
             mtd1: 00200000 00020000 \"others\"\n\
             mtd2: 00400000 00020000 \"parameter tags\"\n\
             mtd3: 01000000 00020000 \"kernel\"\n\
             mtd4: 0e600000 00020000 \"ubi\"\n",
        )
        .unwrap();
        fs::create_dir_all(root.join("sys/class/mtd/mtd3")).unwrap();
        fs::create_dir_all(root.join("sys/class/mtd/mtd4")).unwrap();
        fs::write(
            root.join("sys/class/mtd/mtd3/offset"),
            format!("{}\n", 0x0090_0000u64),
        )
        .unwrap();
        fs::write(
            root.join("sys/class/mtd/mtd4/offset"),
            format!("{}\n", 0x0190_0000u64),
        )
        .unwrap();
        fs::write(
            root.join("proc/meminfo"),
            "MemTotal:        482752 kB\nMemFree:         350000 kB\nMemAvailable:    420000 kB\n",
        )
        .unwrap();

        let dev = detect_device(Some(&root));
        assert_eq!(dev.board, "zte,f7015tv3");
        assert_eq!(dev.board_label, "ZTE ZXHN F7015TV3");
        assert_eq!(dev.compat_version.as_deref(), Some("1.0"));
        assert_eq!(dev.flash_topology, FlashTopology::SingleUbiNoRescue);
        assert!(dev.layout_description.contains("230 MiB UBI"));

        // Matching board + compat 1.0 + sysupgrade.bin passes
        let inv = validate_compat_invariant(
            &dev,
            "zte,f7015tv3",
            "1.0",
            "ferroos-zte_f7015tv3-sysupgrade.bin",
        )
        .expect("matching F7015TV3 sysupgrade must pass");
        assert_eq!(inv.board, "zte,f7015tv3");
        assert_eq!(inv.compat_version, "1.0");
        assert!(!inv.supports_automatic_slot_rollback);

        // Cross-board (even with matching compat_version 1.0) and .itb transit must be rejected
        assert!(validate_compat_invariant(
            &dev,
            "zte,g100p-17n3-256m",
            "1.0",
            "ferroos-g100p-17n3-256m-sysupgrade.bin"
        )
        .is_err());
        assert!(validate_compat_invariant(
            &dev,
            "zte,f7015tv3",
            "2.0",
            "ferroos-zte_f7015tv3-sysupgrade.bin"
        )
        .is_err());
        assert!(validate_compat_invariant(
            &dev,
            "zte,f7015tv3",
            "1.0",
            "ferroos-zte_f7015tv3-transit.itb"
        )
        .is_err());

        // Wrong MTD offset or wrong UBI size must return None / Unsupported
        fs::write(
            root.join("sys/class/mtd/mtd3/offset"),
            format!("{}\n", 0x0170_0000u64),
        )
        .unwrap();
        let dev_bad_off = detect_device(Some(&root));
        assert_eq!(dev_bad_off.compat_version, None);
        assert_eq!(dev_bad_off.flash_topology, FlashTopology::Unsupported);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn detects_bpi_r4_without_proc_mtd_and_validates_fit_sysupgrade_invariants() {
        let root = temp_root("bpi-r4-fit");
        // BPI-R4 on eMMC/SD has NO /proc/mtd and NO ZTE partitions
        fs::write(
            root.join("proc/device-tree/compatible"),
            b"bananapi,bpi-r4\0mediatek,mt7988a\0",
        )
        .unwrap();
        fs::write(
            root.join("proc/meminfo"),
            "MemTotal:       4096000 kB\nMemAvailable:   3600000 kB\n",
        )
        .unwrap();

        let dev = detect_device(Some(&root));
        assert_eq!(dev.board, "bananapi,bpi-r4");
        assert_eq!(dev.board_label, "Banana Pi BPI-R4 (MT7988A)");
        assert_eq!(dev.compat_version.as_deref(), Some("1.1"));
        assert_eq!(dev.flash_topology, FlashTopology::FitSysupgrade);
        assert!(!dev.flash_topology.supports_automatic_slot_rollback());
        assert!(!dev.flash_topology.is_single_ubi());

        // Formal OpenWrt 25.12 BPI-R4 sysupgrade.itb image MUST pass invariant check
        let inv = validate_compat_invariant(
            &dev,
            "bananapi_bpi-r4",
            "1.1",
            "ferroos-mediatek-filogic-bananapi_bpi-r4-squashfs-sysupgrade.itb",
        )
        .expect("bpi-r4 sysupgrade.itb must be accepted");
        assert_eq!(inv.board, "bananapi,bpi-r4");
        assert_eq!(inv.compat_version, "1.1");
        assert_eq!(inv.flash_topology, FlashTopology::FitSysupgrade);

        // Recovery/initramfs/transit images and cross-board images MUST be rejected
        assert!(validate_compat_invariant(
            &dev,
            "bananapi,bpi-r4",
            "1.1",
            "openwrt-mediatek-filogic-bananapi_bpi-r4-initramfs-recovery.itb",
        )
        .is_err());
        assert!(validate_compat_invariant(
            &dev,
            "zte,g100s-17n3",
            "1.1",
            "ferroos-g100s-sysupgrade.bin",
        )
        .is_err());
        assert!(validate_compat_invariant(
            &dev,
            "bananapi,bpi-r4",
            "2.0",
            "ferroos-mediatek-filogic-bananapi_bpi-r4-squashfs-sysupgrade.itb",
        )
        .is_err());

        // PoE / 2.5GE variant normalizes cleanly
        assert_eq!(normalize_board("bananapi,bpi-r4-2g5"), "bananapi,bpi-r4-poe");
        assert_eq!(normalize_board("bananapi_bpi-r4-poe"), "bananapi,bpi-r4-poe");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn detects_generic_x86_64_dmi_without_mtd_or_devicetree_and_validates_ota_invariant() {
        let root = temp_root("x86-64-efi");
        let _ = fs::remove_dir_all(root.join("proc/device-tree"));
        fs::create_dir_all(root.join("sys/devices/virtual/dmi/id")).unwrap();
        fs::create_dir_all(root.join("sys/firmware/efi")).unwrap();
        fs::write(root.join("sys/devices/virtual/dmi/id/sys_vendor"), "QEMU\n").unwrap();
        fs::write(
            root.join("sys/devices/virtual/dmi/id/product_name"),
            "Standard PC (Q35 + ICH9, 2009)\n",
        )
        .unwrap();
        fs::write(
            root.join("tmp/sysinfo/board_name"),
            "qemu-standard-pc-q35-ich9-2009\n",
        )
        .unwrap();
        fs::write(
            root.join("proc/meminfo"),
            "MemTotal:        2097152 kB\nMemAvailable:    1800000 kB\n",
        )
        .unwrap();

        let dev = detect_device(Some(&root));
        assert_eq!(dev.board, "x86,generic");
        assert_eq!(dev.board_raw, "qemu-standard-pc-q35-ich9-2009");
        assert_eq!(dev.board_label, "QEMU Standard PC (Q35 + ICH9, 2009)");
        assert_eq!(dev.compat_version.as_deref(), Some("1.0"));
        assert_eq!(dev.flash_topology, FlashTopology::BlockImageEfi);
        assert!(dev.flash_topology.is_block_image());
        assert!(!dev.flash_topology.supports_automatic_slot_rollback());
        assert!(dev.layout_description.contains("UEFI GPT"));

        let inv = validate_compat_invariant(
            &dev,
            "x86,generic",
            "1.0",
            "ferroos-6.1.1-x86-64-generic-squashfs-combined-efi.img.gz",
        )
        .expect("x86_64 block image should satisfy OTA invariant");
        assert_eq!(inv.board, "x86,generic");
        assert_eq!(inv.flash_topology, FlashTopology::BlockImageEfi);

        // Cross-board flashing and .itb transit images remain strictly blocked
        assert!(validate_compat_invariant(
            &dev,
            "zte,g100s-17n3",
            "1.0",
            "ferroos-g100s-sysupgrade.bin"
        )
        .is_err());
        assert!(validate_compat_invariant(
            &dev,
            "x86,generic",
            "1.0",
            "ferroos-transit.itb"
        )
        .is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn taurus_fitblk_single_ubi_detects_ubi_device_and_enforces_48m_itb_16m_image_caps() {
        let root = temp_root("taurus-fitblk");
        fs::write(
            root.join("proc/device-tree/compatible"),
            b"tianyi,tyfza1-2p5g\0realtek,rtl9617c\0",
        )
        .unwrap();
        fs::write(
            root.join("proc/mtd"),
            "dev:    size   erasesize  name\n\
             mtd0: 00200000 00020000 \"boot\"\n\
             mtd1: 00040000 00020000 \"env\"\n\
             mtd2: 00040000 00020000 \"env2\"\n\
             mtd3: 00040000 00020000 \"static_conf\"\n\
             mtd4: 0f5c0000 00020000 \"ubi_device\"\n",
        )
        .unwrap();
        fs::write(
            root.join("proc/meminfo"),
            "MemTotal:        497664 kB\nMemAvailable:    380000 kB\n",
        )
        .unwrap();

        let dev = detect_device(Some(&root));
        assert_eq!(dev.board, "tianyi,tyfza1-2p5g");
        assert_eq!(dev.board_label, "Tianyi TYFZA1 2.5G (RTL9617C)");
        assert_eq!(dev.compat_version.as_deref(), Some("1.0"));
        assert_eq!(dev.flash_topology, FlashTopology::FitblkSingleUbi);
        assert_eq!(dev.flash_topology.as_str(), "fitblk_single_ubi");
        assert!(dev.flash_topology.is_single_ubi());
        assert!(dev.flash_topology.is_fitblk());
        assert!(!dev.flash_topology.supports_automatic_slot_rollback());
        assert_eq!(dev.flash_topology.fit_hard_limit_bytes(), 48 * 1024 * 1024);
        assert_eq!(dev.flash_topology.kernel_partition_bytes(), 16 * 1024 * 1024);

        // Formal Taurus sysupgrade.itb passes; recovery.itb / initramfs / cross-board fail
        let inv = validate_compat_invariant(
            &dev,
            "tianyi,tyfza1-2p5g",
            "1.0",
            "ferroos-taurus-tianyi_tyfza1_2p5g-squashfs-sysupgrade.itb",
        )
        .expect("formal fitblk sysupgrade.itb should validate");
        assert_eq!(inv.flash_topology, FlashTopology::FitblkSingleUbi);
        assert_eq!(inv.fit_hard_limit_bytes, TAURUS_ITB_HARD_LIMIT_BYTES);
        assert_eq!(inv.kernel_partition_bytes, TAURUS_KERNEL_IMAGE_LIMIT_BYTES);

        assert!(validate_compat_invariant(
            &dev,
            "tianyi,tyfza1-2p5g",
            "1.0",
            "ferroos-taurus-tianyi_tyfza1_2p5g-initramfs-recovery.itb",
        )
        .is_err());
        assert!(validate_compat_invariant(
            &dev,
            "youhua,pt1500-h10-2p5g",
            "1.0",
            "ferroos-taurus-youhua_pt1500_h10_2p5g-squashfs-sysupgrade.itb",
        )
        .is_err());

        // U-Boot RAM window size caps: .itb < 48 MiB, uncompressed Image < 16 MiB
        assert!(validate_taurus_fitblk_sizes(32 * 1024 * 1024, Some(12 * 1024 * 1024)).is_ok());
        assert!(validate_taurus_fitblk_sizes(48 * 1024 * 1024, Some(12 * 1024 * 1024)).is_err());
        assert!(validate_taurus_fitblk_sizes(32 * 1024 * 1024, Some(16 * 1024 * 1024)).is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn realtek_taurus_pt1500_pt1570_tyfca1_fitblk_ota_invariants() {
        const TAURUS_MTD: &str = "\
dev:    size   erasesize  name\n\
mtd0: 00200000 00020000 \"boot\"\n\
mtd1: 00040000 00020000 \"env\"\n\
mtd2: 00040000 00020000 \"env2\"\n\
mtd3: 00040000 00020000 \"static_conf\"\n\
mtd4: 0f5c0000 00020000 \"ubi_device\"\n";

        for (raw_compat, canonical, expected_label_part) in [
            ("youhua,pt1500-h10-2p5g", "youhua,pt1500-h10-2p5g", "PT1500-H10"),
            ("youhua,pt1500-h01-2p5g", "youhua,pt1500-h01-2p5g", "PT1500-H01"),
            ("youhua,pt1570-h10-ct-2p5g", "youhua,pt1570-h10-ct-2p5g", "PT1570-H10-CT"),
            ("youhua,pt1570-h10-cu-2p5g", "youhua,pt1570-h10-cu-2p5g", "PT1570-H10-CU"),
            ("youhua,pt1570-r10-4ge", "youhua,pt1570-r10-4ge", "PT1570-R10"),
            ("tianyi,tyfca1-2p5g", "tianyi,tyfca1-2p5g", "TYFCA1"),
        ] {
            let root = temp_root(canonical);
            fs::write(
                root.join("proc/device-tree/compatible"),
                format!("{raw_compat}\0realtek,rtl9617c\0"),
            )
            .unwrap();
            fs::write(root.join("proc/mtd"), TAURUS_MTD).unwrap();
            fs::create_dir_all(root.join("sys/class/mtd/mtd4")).unwrap();
            fs::write(
                root.join("sys/class/mtd/mtd4/offset"),
                format!("{}\n", 0x0034_0000u64),
            )
            .unwrap();

            let dev = detect_device(Some(&root));
            assert_eq!(dev.board, canonical);
            assert!(dev.board_label.contains(expected_label_part));
            assert_eq!(dev.compat_version.as_deref(), Some("1.0"));
            assert_eq!(dev.flash_topology, FlashTopology::FitblkSingleUbi);
            assert!(!dev.flash_topology.supports_automatic_slot_rollback());
            assert!(dev.layout_description.contains("245 MiB fitblk"));

            // Accepts formal *-sysupgrade.itb with 48 MiB FIT cap & 16 MiB kernel cap
            let inv = validate_compat_invariant(
                &dev,
                canonical,
                "1.0",
                "ferroos-6.1.1-taurus-generic-sysupgrade.itb",
            )
            .expect("sysupgrade.itb must pass on FitblkSingleUbi");
            assert_eq!(inv.fit_hard_limit_bytes, TAURUS_FIT_HARD_LIMIT_BYTES);
            assert_eq!(inv.kernel_partition_bytes, TAURUS_KERNEL_HARD_LIMIT_BYTES);

            // Rejects recovery/initramfs/transit .itb and plain .bin
            for bad_art in [
                "ferroos-6.1.1-taurus-recovery.itb",
                "ferroos-6.1.1-taurus-initramfs.itb",
                "ferroos-6.1.1-transit.itb",
                "ferroos-g100s-sysupgrade.bin",
            ] {
                assert!(
                    validate_compat_invariant(&dev, canonical, "1.0", bad_art).is_err(),
                    "must reject {bad_art} on {canonical}"
                );
            }

            // Cross-board flashing (e.g. PT1570 -> PT1500, TYFCA1 -> PT1570, G100S -> PT1500) blocked
            let other = if canonical == "tianyi,tyfca1-2p5g" {
                "youhua,pt1500-h10-2p5g"
            } else {
                "tianyi,tyfca1-2p5g"
            };
            assert!(
                validate_compat_invariant(
                    &dev,
                    other,
                    "1.0",
                    "ferroos-6.1.1-taurus-sysupgrade.itb",
                )
                .is_err()
            );
            assert!(
                validate_compat_invariant(
                    &dev,
                    "zte,g100s-17n3",
                    "2.0",
                    "ferroos-6.1.1-taurus-sysupgrade.itb",
                )
                .is_err()
            );

            let _ = fs::remove_dir_all(&root);
        }

        // Undersized ubi_device must be rejected
        let bad_mtd = "mtd4: 08000000 00020000 \"ubi_device\"\n";
        assert_eq!(
            infer_compat_version("youhua,pt1500-h10-2p5g", &parse_proc_mtd(bad_mtd)).0,
            None
        );
        assert_eq!(
            infer_flash_topology("tianyi,tyfca1-2p5g", &parse_proc_mtd(bad_mtd)),
            FlashTopology::Unsupported
        );
    }

    #[test]
    fn detects_tyfza1_fpga_and_asic_fitblk_ubi_and_blocks_cross_flash() {
        assert_eq!(normalize_board("chinatelecom,tyfza1-2p5g"), "tianyi,tyfza1-2p5g");
        assert_eq!(normalize_board("tianyi,tyfza1"), "tianyi,tyfza1-2p5g");
        assert_eq!(normalize_board("tianyi_tyfza1_2p5g"), "tianyi,tyfza1-2p5g");
        assert_eq!(
            normalize_board("tianyi_tyfza1_2p5g_asic"),
            "tianyi,tyfza1-2p5g-asic"
        );
        assert_eq!(
            normalize_board("chinatelecom,tyfza1-2p5g-asic"),
            "tianyi,tyfza1-2p5g-asic"
        );
        assert_eq!(normalize_board("tianyi,tyfza1-4ge"), "tianyi,tyfza1-4ge");
        assert_eq!(
            normalize_board("tianyi_tyfza1_4ge_asic"),
            "tianyi,tyfza1-4ge-asic"
        );
        assert_eq!(
            board_display_label("tianyi,tyfza1-2p5g"),
            "Tianyi TYFZA1 2.5G (RTL9617C)"
        );
        assert_eq!(
            board_display_label("tianyi,tyfza1-2p5g-asic"),
            "Tianyi TYFZA1 2.5G ASIC (RTL9617C)"
        );

        let tyfza1_mtd = "dev:    size   erasesize  name\n\
             mtd0: 00200000 00020000 \"boot\"\n\
             mtd1: 00040000 00020000 \"env\"\n\
             mtd2: 00040000 00020000 \"env2\"\n\
             mtd3: 00040000 00020000 \"static_conf\"\n\
             mtd4: 0f5c0000 00020000 \"ubi_device\"\n";

        for (tag, compat_raw, expected_norm, expected_label) in [
            (
                "tyfza1-fpga",
                "tianyi,tyfza1-2p5g\0realtek,rtl9617c\0",
                "tianyi,tyfza1-2p5g",
                "Tianyi TYFZA1 2.5G (RTL9617C)",
            ),
            (
                "tyfza1-ct-alias",
                "chinatelecom,tyfza1-2p5g\0realtek,rtl9617c\0",
                "tianyi,tyfza1-2p5g",
                "Tianyi TYFZA1 2.5G (RTL9617C)",
            ),
            (
                "tyfza1-asic",
                "tianyi,tyfza1-2p5g-asic\0realtek,rtl9617c\0",
                "tianyi,tyfza1-2p5g-asic",
                "Tianyi TYFZA1 2.5G ASIC (RTL9617C)",
            ),
        ] {
            let root = temp_root(tag);
            fs::write(root.join("proc/device-tree/compatible"), compat_raw.as_bytes()).unwrap();
            fs::write(root.join("proc/mtd"), tyfza1_mtd).unwrap();
            fs::create_dir_all(root.join("sys/class/mtd/mtd4")).unwrap();
            fs::write(
                root.join("sys/class/mtd/mtd4/offset"),
                format!("{}\n", 0x0034_0000u64),
            )
            .unwrap();
            fs::write(
                root.join("proc/meminfo"),
                "MemTotal:        495616 kB\nMemAvailable:    380000 kB\n",
            )
            .unwrap();

            let dev = detect_device(Some(&root));
            assert_eq!(dev.board, expected_norm);
            assert_eq!(dev.board_label, expected_label);
            assert_eq!(dev.compat_version.as_deref(), Some("1.0"));
            assert_eq!(dev.flash_topology, FlashTopology::FitblkSingleUbi);
            assert!(dev.flash_topology.is_single_ubi());
            assert!(!dev.flash_topology.supports_automatic_slot_rollback());
            assert!(dev.layout_description.contains("245 MiB"));

            let inv = validate_compat_invariant(
                &dev,
                expected_norm,
                "1.0",
                "ferroos-taurus-generic-tianyi_tyfza1_2p5g-squashfs-sysupgrade.itb",
            )
            .expect("valid sysupgrade.itb must pass");
            assert_eq!(inv.kernel_partition_bytes, TAURUS_KERNEL_IMAGE_LIMIT_BYTES);
            assert_eq!(inv.fit_hard_limit_bytes, TAURUS_FIT_HARD_LIMIT_BYTES);
            assert!(!inv.supports_automatic_slot_rollback);

            for bad_art in [
                "ferroos-taurus-generic-tianyi_tyfza1_2p5g-initramfs-recovery.itb",
                "ferroos-transit.itb",
                "tyfza1-factory.bin",
                "ferroos-g100s-squashfs-sysupgrade.bin",
            ] {
                assert!(
                    validate_compat_invariant(&dev, expected_norm, "1.0", bad_art).is_err(),
                    "{bad_art} must be rejected on FitblkSingleUbi"
                );
            }

            let other_variant = if expected_norm == "tianyi,tyfza1-2p5g" {
                "tianyi,tyfza1-2p5g-asic"
            } else {
                "tianyi,tyfza1-2p5g"
            };
            assert!(validate_compat_invariant(
                &dev,
                other_variant,
                "1.0",
                "ferroos-taurus-sysupgrade.itb"
            )
            .is_err());
            assert!(validate_compat_invariant(
                &dev,
                "tianyi,tyfza1-4ge",
                "1.0",
                "ferroos-taurus-sysupgrade.itb"
            )
            .is_err());
            assert!(validate_compat_invariant(
                &dev,
                "zte,g100s-17n3",
                "2.0",
                "ferroos-taurus-sysupgrade.itb"
            )
            .is_err());

            let _ = fs::remove_dir_all(&root);
        }

        for bad_mtd in [
            "mtd0: 00200000 00020000 \"boot\"\nmtd4: 075c0000 00020000 \"ubi_device\"\n",
            "mtd0: 00100000 00020000 \"boot\"\nmtd4: 0f5c0000 00020000 \"ubi_device\"\n",
            "mtd0: 00200000 00020000 \"boot\"\nmtd4: 0f5c1000 00020000 \"ubi_device\"\n",
        ] {
            let parts = parse_proc_mtd(bad_mtd);
            assert_eq!(infer_compat_version("tianyi,tyfza1-2p5g", &parts).0, None);
            assert_eq!(
                infer_flash_topology("tianyi,tyfza1-2p5g", &parts),
                FlashTopology::Unsupported
            );
        }
    }

    #[test]
    fn detects_gl_mt6000_emmc_gpt_without_proc_mtd_and_enforces_invariants() {
        let root = temp_root("gl-mt6000-emmc");
        fs::write(
            root.join("proc/device-tree/compatible"),
            b"glinet,gl-mt6000\0mediatek,mt7986a\0",
        )
        .unwrap();
        fs::write(
            root.join("proc/meminfo"),
            "MemTotal:       1048576 kB\nMemAvailable:    820000 kB\n",
        )
        .unwrap();

        let dev = detect_device(Some(&root));
        assert_eq!(dev.board, "glinet,gl-mt6000");
        assert_eq!(dev.board_label, "GL.iNet GL-MT6000 Flint 2 (MT7986A)");
        assert_eq!(dev.compat_version.as_deref(), Some("1.0"));
        assert_eq!(dev.flash_topology, FlashTopology::EmmcGpt);
        assert_eq!(dev.flash_topology.as_str(), "emmc_gpt");
        assert!(!dev.flash_topology.supports_automatic_slot_rollback());
        assert!(!dev.flash_topology.is_single_ubi());

        let inv = validate_compat_invariant(
            &dev,
            "glinet_gl-mt6000",
            "1.0",
            "ferroos-mediatek-filogic-glinet_gl-mt6000-squashfs-sysupgrade.bin",
        )
        .expect("gl-mt6000 squashfs-sysupgrade.bin must be accepted");
        assert_eq!(inv.board, "glinet,gl-mt6000");
        assert_eq!(inv.compat_version, "1.0");
        assert_eq!(inv.flash_topology, FlashTopology::EmmcGpt);

        for bad in [
            "openwrt-mediatek-filogic-glinet_gl-mt6000-squashfs-factory.bin",
            "openwrt-mediatek-filogic-glinet_gl-mt6000-initramfs-kernel.bin",
            "ferroos-mediatek-filogic-xiaomi_redmi-router-ax6000-ubootmod-squashfs-sysupgrade.itb",
            "ferroos-gl-mt6000-transit.itb",
            "mt7986-bl31-uboot.fip",
        ] {
            assert!(
                validate_compat_invariant(&dev, "glinet,gl-mt6000", "1.0", bad).is_err(),
                "must reject {bad}"
            );
        }
        assert!(validate_compat_invariant(
            &dev,
            "xiaomi,redmi-router-ax6000-ubootmod",
            "1.0",
            "ferroos-mediatek-filogic-glinet_gl-mt6000-squashfs-sysupgrade.bin",
        )
        .is_err());
        assert!(validate_compat_invariant(
            &dev,
            "glinet,gl-mt6000",
            "2.0",
            "ferroos-mediatek-filogic-glinet_gl-mt6000-squashfs-sysupgrade.bin",
        )
        .is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn detects_redmi_ax6000_ubootmod_fit_sysupgrade_and_guards_against_stock_layout() {
        let root = temp_root("redmi-ax6000-ubootmod");
        fs::write(
            root.join("proc/device-tree/compatible"),
            b"xiaomi,redmi-router-ax6000-ubootmod\0mediatek,mt7986a\0",
        )
        .unwrap();
        fs::write(
            root.join("proc/mtd"),
            "dev:    size   erasesize  name\n\
             mtd0: 00100000 00020000 \"BL2\"\n\
             mtd1: 00040000 00020000 \"Nvram\"\n\
             mtd2: 00040000 00020000 \"Bdata\"\n\
             mtd3: 00200000 00020000 \"Factory\"\n\
             mtd4: 00200000 00020000 \"FIP\"\n\
             mtd5: 07a80000 00020000 \"ubi\"\n",
        )
        .unwrap();
        fs::write(
            root.join("proc/meminfo"),
            "MemTotal:        524288 kB\nMemAvailable:    390000 kB\n",
        )
        .unwrap();

        let dev = detect_device(Some(&root));
        assert_eq!(dev.board, "xiaomi,redmi-router-ax6000-ubootmod");
        assert_eq!(dev.board_label, "Redmi Router AX6000 U-Boot Mod (MT7986A)");
        assert_eq!(dev.compat_version.as_deref(), Some("1.0"));
        assert_eq!(dev.flash_topology, FlashTopology::FitSysupgrade);
        assert_eq!(dev.flash_topology.as_str(), "fit_sysupgrade");
        assert!(!dev.flash_topology.supports_automatic_slot_rollback());
        assert!(!dev.flash_topology.is_single_ubi());

        let inv = validate_compat_invariant(
            &dev,
            "xiaomi_redmi-router-ax6000-ubootmod",
            "1.0",
            "ferroos-mediatek-filogic-xiaomi_redmi-router-ax6000-ubootmod-squashfs-sysupgrade.itb",
        )
        .expect("ax6000-ubootmod sysupgrade.itb must be accepted");
        assert_eq!(inv.board, "xiaomi,redmi-router-ax6000-ubootmod");
        assert_eq!(inv.flash_topology, FlashTopology::FitSysupgrade);

        for bad in [
            "openwrt-mediatek-filogic-xiaomi_redmi-router-ax6000-ubootmod-initramfs-recovery.itb",
            "openwrt-mediatek-filogic-xiaomi_redmi-router-ax6000-ubootmod-initramfs-factory.ubi",
            "openwrt-mediatek-filogic-xiaomi_redmi-router-ax6000-stock-squashfs-sysupgrade.bin",
            "ferroos-mediatek-filogic-glinet_gl-mt6000-squashfs-sysupgrade.bin",
        ] {
            assert!(
                validate_compat_invariant(
                    &dev,
                    "xiaomi,redmi-router-ax6000-ubootmod",
                    "1.0",
                    bad,
                )
                .is_err(),
                "must reject {bad}"
            );
        }

        assert_eq!(
            normalize_board("xiaomi,redmi-router-ax6000-stock"),
            "xiaomi,redmi-router-ax6000-stock"
        );
        assert!(validate_compat_invariant(
            &dev,
            "xiaomi,redmi-router-ax6000-stock",
            "1.0",
            "ferroos-mediatek-filogic-xiaomi_redmi-router-ax6000-ubootmod-squashfs-sysupgrade.itb",
        )
        .is_err());

        let root_stock_mtd = temp_root("redmi-ax6000-stock-mtd");
        fs::write(
            root_stock_mtd.join("proc/device-tree/compatible"),
            b"xiaomi,redmi-router-ax6000-ubootmod\0mediatek,mt7986a\0",
        )
        .unwrap();
        fs::write(
            root_stock_mtd.join("proc/mtd"),
            "dev:    size   erasesize  name\n\
             mtd7: 01e00000 00020000 \"ubi\"\n\
             mtd8: 01e00000 00020000 \"ubi1\"\n\
             mtd9: 03200000 00020000 \"overlay\"\n",
        )
        .unwrap();
        let dev_bad = detect_device(Some(&root_stock_mtd));
        assert_eq!(dev_bad.compat_version, None);
        assert_eq!(dev_bad.flash_topology, FlashTopology::Unsupported);

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&root_stock_mtd);
    }

    #[test]
    fn detects_filogic_wifi7_duo_bt8_stock_ubootmod_and_gl_mt3600be_anti_brick_guards() {
        let root_bt8 = temp_root("zenwifi-bt8-stock");
        fs::write(
            root_bt8.join("proc/device-tree/compatible"),
            b"asus,zenwifi-bt8\0mediatek,mt7988a\0",
        )
        .unwrap();
        fs::write(
            root_bt8.join("proc/mtd"),
            "dev:    size   erasesize  name\n\
             mtd0: 00400000 00020000 \"Bootloader\"\n\
             mtd1: 07c00000 00020000 \"UBI_DEV\"\n",
        )
        .unwrap();
        fs::write(
            root_bt8.join("proc/meminfo"),
            "MemTotal:       1015808 kB\nMemAvailable:    820000 kB\n",
        )
        .unwrap();

        let dev_bt8 = detect_device(Some(&root_bt8));
        assert_eq!(dev_bt8.board, "asus,zenwifi-bt8");
        assert_eq!(dev_bt8.board_label, "ASUS ZenWiFi BT8 (MT7988D)");
        assert_eq!(dev_bt8.compat_version.as_deref(), Some("1.0"));
        assert_eq!(dev_bt8.flash_topology, FlashTopology::SingleUbiNoRescue);
        assert!(dev_bt8.layout_description.contains("124 MiB"));
        assert!(validate_compat_invariant(
            &dev_bt8,
            "asus_zenwifi-bt8",
            "1.0",
            "ferroos-mediatek-filogic-asus_zenwifi-bt8-squashfs-sysupgrade.bin",
        )
        .is_ok());
        assert!(validate_compat_invariant(
            &dev_bt8,
            "asus,zenwifi-bt8",
            "1.0",
            "openwrt-mediatek-filogic-asus_zenwifi-bt8-factory.bin",
        )
        .is_err());
        assert!(validate_compat_invariant(
            &dev_bt8,
            "asus,zenwifi-bt8",
            "1.0",
            "ferroos-mediatek-filogic-asus_zenwifi-bt8-ubootmod-squashfs-sysupgrade.itb",
        )
        .is_err());
        assert!(validate_compat_invariant(
            &dev_bt8,
            "asus,zenwifi-bt8-ubootmod",
            "1.0",
            "ferroos-mediatek-filogic-asus_zenwifi-bt8-squashfs-sysupgrade.bin",
        )
        .is_err());
        let _ = fs::remove_dir_all(&root_bt8);

        let root_ubm = temp_root("zenwifi-bt8-ubootmod");
        fs::write(
            root_ubm.join("proc/device-tree/compatible"),
            b"asus,zenwifi-bt8-ubootmod\0mediatek,mt7988a\0",
        )
        .unwrap();
        fs::write(
            root_ubm.join("proc/mtd"),
            "dev:    size   erasesize  name\n\
             mtd0: 00200000 00020000 \"bl2\"\n\
             mtd1: 07e00000 00020000 \"UBI_DEV\"\n",
        )
        .unwrap();
        let dev_ubm = detect_device(Some(&root_ubm));
        assert_eq!(dev_ubm.board, "asus,zenwifi-bt8-ubootmod");
        assert_eq!(dev_ubm.compat_version.as_deref(), Some("1.0"));
        assert_eq!(dev_ubm.flash_topology, FlashTopology::FitSysupgrade);
        assert!(dev_ubm.layout_description.contains("126 MiB"));
        assert!(validate_compat_invariant(
            &dev_ubm,
            "asus_zenwifi-bt8-ubootmod",
            "1.0",
            "ferroos-mediatek-filogic-asus_zenwifi-bt8-ubootmod-squashfs-sysupgrade.itb",
        )
        .is_ok());
        assert!(validate_compat_invariant(
            &dev_ubm,
            "asus,zenwifi-bt8-ubootmod",
            "1.0",
            "openwrt-mediatek-filogic-asus_zenwifi-bt8-ubootmod-initramfs-recovery.itb",
        )
        .is_err());
        assert!(validate_compat_invariant(
            &dev_ubm,
            "asus,zenwifi-bt8-ubootmod",
            "1.0",
            "ferroos-mediatek-filogic-asus_zenwifi-bt8-squashfs-sysupgrade.bin",
        )
        .is_err());
        assert!(validate_compat_invariant(
            &dev_ubm,
            "asus,zenwifi-bt8",
            "1.0",
            "ferroos-mediatek-filogic-asus_zenwifi-bt8-ubootmod-squashfs-sysupgrade.itb",
        )
        .is_err());
        let _ = fs::remove_dir_all(&root_ubm);

        let root_mt = temp_root("gl-mt3600be");
        fs::write(
            root_mt.join("proc/device-tree/compatible"),
            b"glinet,gl-mt3600be\0mediatek,mt7987a\0mediatek,mt7987\0",
        )
        .unwrap();
        fs::write(
            root_mt.join("proc/mtd"),
            "dev:    size   erasesize  name\n\
             mtd0: 00100000 00020000 \"BL2\"\n\
             mtd1: 00080000 00020000 \"u-boot-env\"\n\
             mtd2: 00400000 00020000 \"Factory\"\n\
             mtd3: 00200000 00020000 \"FIP\"\n\
             mtd4: 00040000 00020000 \"log\"\n\
             mtd5: 00040000 00020000 \"CFG\"\n\
             mtd6: 1d800000 00020000 \"ubi\"\n",
        )
        .unwrap();
        fs::write(
            root_mt.join("proc/meminfo"),
            "MemTotal:        503808 kB\nMemAvailable:    380000 kB\n",
        )
        .unwrap();

        let dev_mt = detect_device(Some(&root_mt));
        assert_eq!(dev_mt.board, "glinet,gl-mt3600be");
        assert_eq!(dev_mt.board_label, "GL.iNet GL-MT3600BE (MT7987A)");
        assert_eq!(dev_mt.compat_version.as_deref(), Some("1.0"));
        assert_eq!(dev_mt.flash_topology, FlashTopology::SingleUbiNoRescue);
        assert!(dev_mt.layout_description.contains("472 MiB"));
        assert!(validate_compat_invariant(
            &dev_mt,
            "glinet_gl-mt3600be",
            "1.0",
            "ferroos-mediatek-filogic-glinet_gl-mt3600be-squashfs-sysupgrade.bin",
        )
        .is_ok());
        assert!(validate_compat_invariant(
            &dev_mt,
            "glinet,gl-mt3600be",
            "1.0",
            "ferroos-mediatek-filogic-glinet_gl-mt3600be-initramfs-kernel.itb",
        )
        .is_err());
        assert!(validate_compat_invariant(
            &dev_mt,
            "asus,zenwifi-bt8",
            "1.0",
            "ferroos-mediatek-filogic-asus_zenwifi-bt8-squashfs-sysupgrade.bin",
        )
        .is_err());
        let _ = fs::remove_dir_all(&root_mt);
    }

    #[test]
    fn detects_nanopi_r6s_r6c_r5s_block_image_sd_emmc_without_proc_mtd_and_enforces_invariants() {
        for (dt_compat, target_slug, expected_label, mem_kb, valid_img) in [
            (
                b"friendlyarm,nanopi-r6s\0rockchip,rk3588s\0".as_slice(),
                "friendlyarm_nanopi-r6s",
                "FriendlyElec NanoPi R6S (RK3588S)",
                8_192_000u64,
                "ferroos-rockchip-armv8-friendlyarm_nanopi-r6s-squashfs-sysupgrade.img.gz",
            ),
            (
                b"friendlyarm,nanopi-r6c\0rockchip,rk3588s\0".as_slice(),
                "friendlyarm_nanopi-r6c",
                "FriendlyElec NanoPi R6C (RK3588S)",
                4_096_000u64,
                "ferroos-rockchip-armv8-friendlyarm_nanopi-r6c-squashfs-sysupgrade.img.gz",
            ),
            (
                b"friendlyarm,nanopi-r5s\0rockchip,rk3568\0".as_slice(),
                "friendlyarm_nanopi-r5s",
                "FriendlyElec NanoPi R5S (RK3568)",
                4_096_000u64,
                "ferroos-rockchip-armv8-friendlyarm_nanopi-r5s-squashfs-sysupgrade.img.gz",
            ),
        ] {
            let root = temp_root(target_slug);
            fs::write(root.join("proc/device-tree/compatible"), dt_compat).unwrap();
            fs::write(
                root.join("proc/cmdline"),
                "console=ttyS2,1500000 root=/dev/mmcblk1p2 rootwait\n",
            )
            .unwrap();
            fs::create_dir_all(root.join("sys/block/mmcblk1")).unwrap();
            fs::write(
                root.join("proc/meminfo"),
                format!("MemTotal:       {mem_kb} kB\nMemAvailable:   {} kB\n", mem_kb * 3 / 4),
            )
            .unwrap();

            let dev = detect_device(Some(&root));
            assert_eq!(dev.board, normalize_board(target_slug));
            assert_eq!(dev.board_label, expected_label);
            assert_eq!(dev.compat_version.as_deref(), Some("1.0"));
            assert_eq!(dev.flash_topology, FlashTopology::BlockImageSdEmmc);
            assert_eq!(dev.flash_topology.as_str(), "block_image_sd_emmc");
            assert!(dev.flash_topology.is_block_image());
            assert!(!dev.flash_topology.is_single_ubi());
            assert!(!dev.flash_topology.supports_automatic_slot_rollback());
            assert!(dev.layout_description.contains("mmcblk1p2"));

            let inv = validate_compat_invariant(&dev, target_slug, "1.0", valid_img)
                .expect("formal Rockchip squashfs-sysupgrade.img.gz must be accepted");
            assert_eq!(inv.board, dev.board);
            assert_eq!(inv.compat_version, "1.0");
            assert_eq!(inv.flash_topology, FlashTopology::BlockImageSdEmmc);
            assert_eq!(inv.kernel_partition_bytes, ROCKCHIP_BOOT_PARTITION_BYTES);

            for bad_img in [
                "ferroos-rockchip-armv8-friendlyarm_nanopi-r6s-ext4-sysupgrade.img.gz",
                "ferroos-rockchip-armv8-friendlyarm_nanopi-r6s-initramfs-kernel.bin",
                "ferroos-rockchip-armv8-friendlyarm_nanopi-r6s-transit.itb",
                "ferroos-g100s-17n3-squashfs-sysupgrade.bin",
            ] {
                assert!(
                    validate_compat_invariant(&dev, target_slug, "1.0", bad_img).is_err(),
                    "expected {bad_img} to be rejected on {target_slug}"
                );
            }

            let other_board = if target_slug == "friendlyarm_nanopi-r6s" {
                "friendlyarm_nanopi-r5s"
            } else {
                "friendlyarm_nanopi-r6s"
            };
            assert!(validate_compat_invariant(&dev, other_board, "1.0", valid_img).is_err());
            assert!(validate_compat_invariant(&dev, "zte,g100s-17n3", "1.0", valid_img).is_err());
            assert!(validate_compat_invariant(&dev, target_slug, "2.0", valid_img).is_err());

            let _ = fs::remove_dir_all(&root);
        }
    }
}
