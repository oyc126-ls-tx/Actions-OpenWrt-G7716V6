// SPDX-License-Identifier: GPL-2.0-only
//! Declarative board profile registry for ZTE ZX279133 / ZX279132 hardware.

/// SoC family supported by FerroOS / ZWRT-OS HAL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocFamily {
    Zx279133,
    Zx279132,
    RealtekRtl9617c,
    RealtekRtl9607dm,
}

impl SocFamily {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Zx279133 => "zx279133",
            Self::Zx279132 => "zx279132",
            Self::RealtekRtl9617c => "realtek_rtl9617c",
            Self::RealtekRtl9607dm => "realtek_rtl9607dm",
        }
    }

    pub const fn cpu_cores(self) -> u8 {
        match self {
            Self::Zx279133 => 2,
            Self::Zx279132 | Self::RealtekRtl9617c | Self::RealtekRtl9607dm => 4,
        }
    }

    pub const fn is_realtek_taurus(self) -> bool {
        matches!(self, Self::RealtekRtl9617c | Self::RealtekRtl9607dm)
    }
}

/// Logical default role of a physical network port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortRole {
    Wan,
    Lan,
    LanOrWan,
    Pon,
    MiniOlt,
    Conduit,
}

impl PortRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Wan => "wan",
            Self::Lan => "lan",
            Self::LanOrWan => "lan_or_wan",
            Self::Pon => "pon",
            Self::MiniOlt => "mini_olt",
            Self::Conduit => "conduit",
        }
    }
}

/// Maximum negotiated link speed of a port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortSpeed {
    Mbps1000,
    Mbps2500,
    Mbps10000,
}

impl PortSpeed {
    pub const fn mbps(self) -> u32 {
        match self {
            Self::Mbps1000 => 1000,
            Self::Mbps2500 => 2500,
            Self::Mbps10000 => 10000,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Mbps1000 => "1G",
            Self::Mbps2500 => "2.5G",
            Self::Mbps10000 => "10G",
        }
    }
}

/// Hardware specification of one network interface/port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortSpec {
    pub ifname: &'static str,
    pub panel_label: &'static str,
    pub default_role: PortRole,
    pub max_speed: PortSpeed,
    pub phy_name: &'static str,
    pub hw_port_id: u8,
    pub companion_tagged: bool,
}

/// SPI-NAND flash and UBI partition layout metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlashLayout {
    pub flash_mb: u32,
    pub ubi_mb: u32,
    pub kernel_mb: u32,
    pub kernel_offset: u32,
    pub ubi_offset: u32,
    pub peb_kib: u32,
    pub compat_version: &'static str,
    pub paramtag_mtd: &'static str,
    pub wlan_mtd: &'static str,
}

/// Upstream PON BOSA and optional downstream FTTR Mini-OLT optical bus routing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpticalBusSpec {
    pub upstream_i2c_bus: u8,
    pub upstream_bosa_chip: &'static str,
    pub upstream_i2c_addr: u8,
    pub txp_gpio: &'static str,
    pub pon_power_gpio: Option<&'static str>,
    pub fttr_i2c_bus: Option<u8>,
    pub fttr_bosa_chip: Option<&'static str>,
    pub fttr_i2c_addr: Option<u8>,
    pub fttr_cal_file: Option<&'static str>,
    pub companion_chip: Option<&'static str>,
    pub companion_spi_bus: Option<&'static str>,
}

/// Wi-Fi radio chipset, caldata routing, and WOE/MLO offload capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WifiSpec {
    pub chipset: &'static str,
    pub standard: &'static str,
    pub pci_id: &'static str,
    pub caldata_source: &'static str,
    pub eeprom_file: &'static str,
    pub woe_supported: bool,
    pub woe_tcf_supported: bool,
    pub woe_ext_desc_32b: bool,
    pub mlo_supported: bool,
    pub max_24g_bw_mhz: u16,
    pub max_5g_bw_mhz: u16,
}

/// CPU OPP safety and thermal envelope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThermalCpuSpec {
    pub hwmon_name: &'static str,
    pub fixed_vcore_rail: bool,
    pub min_cpu_mhz: u32,
    pub max_cpu_mhz: u32,
    pub blocked_mhz: &'static [u32],
    pub throttle_temp_c: u32,
    pub critical_temp_c: u32,
}

/// Complete declarative hardware abstraction profile for one board.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoardProfile {
    pub compatible: &'static str,
    pub aliases: &'static [&'static str],
    pub model: &'static str,
    pub board_vid: u16,
    pub soc: SocFamily,
    pub ram_mb: u32,
    pub flash: FlashLayout,
    pub optical: OpticalBusSpec,
    pub wifi: WifiSpec,
    pub thermal_cpu: ThermalCpuSpec,
    pub ports: &'static [PortSpec],
    pub has_usb2: bool,
    pub has_usb3: bool,
}

static BLOCKED_1300_1400: &[u32] = &[1300, 1400];
static BLOCKED_ZX279132: &[u32] = &[1200, 1300, 1400];
static BLOCKED_TAURUS_RTL9617C: &[u32] = &[];
static BLOCKED_TAURUS_RTL9607DM: &[u32] = &[1100, 1150, 1200];

static TAURUS_2P5G_3GE_PORTS: &[PortSpec] = &[
    PortSpec {
        ifname: "pon0",
        panel_label: "PON (10G-EPON/XG-PON)",
        default_role: PortRole::Pon,
        max_speed: PortSpeed::Mbps10000,
        phy_name: "Realtek-RTL9617C-BOSA@I2C0:0x51",
        hw_port_id: 7,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "lan1",
        panel_label: "LAN1-2.5G",
        default_role: PortRole::LanOrWan,
        max_speed: PortSpeed::Mbps2500,
        phy_name: "RTL8221B@MDIO:6/SerDes-P6",
        hw_port_id: 6,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "lan2",
        panel_label: "LAN2",
        default_role: PortRole::Lan,
        max_speed: PortSpeed::Mbps1000,
        phy_name: "Taurus-GPHY@MDIO:2",
        hw_port_id: 1,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "lan3",
        panel_label: "LAN3",
        default_role: PortRole::Lan,
        max_speed: PortSpeed::Mbps1000,
        phy_name: "Taurus-GPHY@MDIO:3",
        hw_port_id: 2,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "lan4",
        panel_label: "LAN4",
        default_role: PortRole::Lan,
        max_speed: PortSpeed::Mbps1000,
        phy_name: "Taurus-GPHY@MDIO:4",
        hw_port_id: 3,
        companion_tagged: false,
    },
];

static TAURUS_4GE_PORTS: &[PortSpec] = &[
    PortSpec {
        ifname: "pon0",
        panel_label: "PON (10G-EPON/XG-PON)",
        default_role: PortRole::Pon,
        max_speed: PortSpeed::Mbps10000,
        phy_name: "Realtek-RTL9617C-BOSA@I2C0:0x51",
        hw_port_id: 7,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "lan1",
        panel_label: "LAN1",
        default_role: PortRole::LanOrWan,
        max_speed: PortSpeed::Mbps1000,
        phy_name: "Taurus-GPHY@MDIO:4",
        hw_port_id: 3,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "lan2",
        panel_label: "LAN2",
        default_role: PortRole::Lan,
        max_speed: PortSpeed::Mbps1000,
        phy_name: "Taurus-GPHY@MDIO:3",
        hw_port_id: 2,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "lan3",
        panel_label: "LAN3",
        default_role: PortRole::Lan,
        max_speed: PortSpeed::Mbps1000,
        phy_name: "Taurus-GPHY@MDIO:2",
        hw_port_id: 1,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "lan4",
        panel_label: "LAN4",
        default_role: PortRole::Lan,
        max_speed: PortSpeed::Mbps1000,
        phy_name: "Taurus-GPHY@MDIO:1",
        hw_port_id: 0,
        companion_tagged: false,
    },
];

static TYFCA1_2P5G_1GE_PORTS: &[PortSpec] = &[
    PortSpec {
        ifname: "pon0",
        panel_label: "PON (GPON/EPON)",
        default_role: PortRole::Pon,
        max_speed: PortSpeed::Mbps2500,
        phy_name: "Realtek-RTL9607DM-BOSA@I2C0:0x51",
        hw_port_id: 7,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "lan1",
        panel_label: "LAN1-2.5G",
        default_role: PortRole::LanOrWan,
        max_speed: PortSpeed::Mbps2500,
        phy_name: "RTL8221B-VB@MDIO:7/SerDes-P4",
        hw_port_id: 4,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "lan2",
        panel_label: "LAN2",
        default_role: PortRole::Lan,
        max_speed: PortSpeed::Mbps1000,
        phy_name: "Taurus-GPHY@MDIO:1",
        hw_port_id: 0,
        companion_tagged: false,
    },
];

static G100_PORTS: &[PortSpec] = &[
    PortSpec {
        ifname: "pon",
        panel_label: "PON",
        default_role: PortRole::Pon,
        max_speed: PortSpeed::Mbps10000,
        phy_name: "GN28L95-XGPON",
        hw_port_id: 0,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "lan1",
        panel_label: "LAN1-2.5G",
        default_role: PortRole::LanOrWan,
        max_speed: PortSpeed::Mbps2500,
        phy_name: "RTL8221B@MDIO0:1/ZX279201:XMAC3",
        hw_port_id: 57,
        companion_tagged: true,
    },
    PortSpec {
        ifname: "lan2",
        panel_label: "LAN2",
        default_role: PortRole::Lan,
        max_speed: PortSpeed::Mbps1000,
        phy_name: "ZX279133-GE@MDIO0:0xb",
        hw_port_id: 1,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "lan3",
        panel_label: "LAN3",
        default_role: PortRole::Lan,
        max_speed: PortSpeed::Mbps1000,
        phy_name: "ZX279133-GE@MDIO0:0xc",
        hw_port_id: 2,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "lan4",
        panel_label: "LAN4",
        default_role: PortRole::Lan,
        max_speed: PortSpeed::Mbps1000,
        phy_name: "ZX279133-GE@MDIO0:0xd",
        hw_port_id: 3,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "lan5",
        panel_label: "LAN5",
        default_role: PortRole::Lan,
        max_speed: PortSpeed::Mbps1000,
        phy_name: "ZX279133-GE@MDIO0:0xa",
        hw_port_id: 0,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "eth0",
        panel_label: "CONDUIT-10G",
        default_role: PortRole::Conduit,
        max_speed: PortSpeed::Mbps10000,
        phy_name: "ZX279133-XMAC0/ZX279201-XMAC0",
        hw_port_id: 5,
        companion_tagged: true,
    },
];

static QUAD_PORT_2P5G_PORTS: &[PortSpec] = &[
    PortSpec {
        ifname: "pon",
        panel_label: "PON",
        default_role: PortRole::Pon,
        max_speed: PortSpeed::Mbps10000,
        phy_name: "GN28L97-XGPON",
        hw_port_id: 0,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "lan1",
        panel_label: "LAN1-2.5G",
        default_role: PortRole::LanOrWan,
        max_speed: PortSpeed::Mbps2500,
        phy_name: "RTL8221B@MDIO0:1",
        hw_port_id: 5,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "lan2",
        panel_label: "LAN2",
        default_role: PortRole::Lan,
        max_speed: PortSpeed::Mbps1000,
        phy_name: "ZX279133-GE@MDIO0:0xb",
        hw_port_id: 1,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "lan3",
        panel_label: "LAN3",
        default_role: PortRole::Lan,
        max_speed: PortSpeed::Mbps1000,
        phy_name: "ZX279133-GE@MDIO0:0xc",
        hw_port_id: 2,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "lan4",
        panel_label: "LAN4",
        default_role: PortRole::Lan,
        max_speed: PortSpeed::Mbps1000,
        phy_name: "ZX279133-GE@MDIO0:0xd",
        hw_port_id: 3,
        companion_tagged: false,
    },
];

static G7715V5_PORTS: &[PortSpec] = &[
    PortSpec {
        ifname: "pon",
        panel_label: "PON",
        default_role: PortRole::Pon,
        max_speed: PortSpeed::Mbps10000,
        phy_name: "GN28L97-XGPON",
        hw_port_id: 0,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "lan1",
        panel_label: "LAN1-2.5G",
        default_role: PortRole::LanOrWan,
        max_speed: PortSpeed::Mbps2500,
        phy_name: "RTL8221B@MDIO0:1/ZX279201:XMAC3",
        hw_port_id: 57,
        companion_tagged: true,
    },
    PortSpec {
        ifname: "lan2",
        panel_label: "LAN2",
        default_role: PortRole::Lan,
        max_speed: PortSpeed::Mbps1000,
        phy_name: "ZX279133-GE@MDIO0:0xd",
        hw_port_id: 3,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "lan3",
        panel_label: "LAN3",
        default_role: PortRole::Lan,
        max_speed: PortSpeed::Mbps1000,
        phy_name: "ZX279133-GE@MDIO0:0xc",
        hw_port_id: 2,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "lan4",
        panel_label: "LAN4",
        default_role: PortRole::Lan,
        max_speed: PortSpeed::Mbps1000,
        phy_name: "ZX279133-GE@MDIO0:0xb",
        hw_port_id: 1,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "eth0",
        panel_label: "CONDUIT-10G",
        default_role: PortRole::Conduit,
        max_speed: PortSpeed::Mbps10000,
        phy_name: "ZX279133-XMAC0/ZX279201-XMAC0",
        hw_port_id: 5,
        companion_tagged: true,
    },
];

static G7716V6_PORTS: &[PortSpec] = &[
    PortSpec {
        ifname: "pon",
        panel_label: "PON",
        default_role: PortRole::Pon,
        max_speed: PortSpeed::Mbps10000,
        phy_name: "GN28L97-XGPON",
        hw_port_id: 0,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "lan1",
        panel_label: "LAN1-2.5G",
        default_role: PortRole::LanOrWan,
        max_speed: PortSpeed::Mbps2500,
        phy_name: "RTL8226@MDIO1:1/ZX279201:XMAC3",
        hw_port_id: 57,
        companion_tagged: true,
    },
    PortSpec {
        ifname: "lan2",
        panel_label: "LAN2",
        default_role: PortRole::Lan,
        max_speed: PortSpeed::Mbps1000,
        phy_name: "ZX279133-GE@MDIO0:0xd",
        hw_port_id: 3,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "lan3",
        panel_label: "LAN3",
        default_role: PortRole::Lan,
        max_speed: PortSpeed::Mbps1000,
        phy_name: "ZX279133-GE@MDIO0:0xc",
        hw_port_id: 2,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "lan4",
        panel_label: "LAN4",
        default_role: PortRole::Lan,
        max_speed: PortSpeed::Mbps1000,
        phy_name: "ZX279133-GE@MDIO0:0xb",
        hw_port_id: 1,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "eth0",
        panel_label: "CONDUIT-10G",
        default_role: PortRole::Conduit,
        max_speed: PortSpeed::Mbps10000,
        phy_name: "ZX279133-XMAC0/ZX279201-XMAC0",
        hw_port_id: 5,
        companion_tagged: true,
    },
];

pub const BOARD_G100S_17N3: BoardProfile = BoardProfile {
    compatible: "zte,g100s-17n3",
    aliases: &["zte,zxen-g100s-17n3", "g100s-17n3"],
    model: "ZTE ZXEN G100S-17N3",
    board_vid: 14,
    soc: SocFamily::Zx279133,
    ram_mb: 512,
    flash: FlashLayout {
        flash_mb: 512,
        ubi_mb: 464,
        kernel_mb: 16,
        kernel_offset: 0x01c0_0000,
        ubi_offset: 0x02c0_0000,
        peb_kib: 256,
        compat_version: "2.0",
        paramtag_mtd: "parameter tags",
        wlan_mtd: "wlan",
    },
    optical: OpticalBusSpec {
        upstream_i2c_bus: 0,
        upstream_bosa_chip: "GN28L95",
        upstream_i2c_addr: 0x50,
        txp_gpio: "gpio2.2",
        pon_power_gpio: Some("gpio2.4"),
        fttr_i2c_bus: Some(1),
        fttr_bosa_chip: Some("UX3326S"),
        fttr_i2c_addr: Some(0x60),
        fttr_cal_file: Some("/bob_ux3326s.bin"),
        companion_chip: Some("ZX279201"),
        companion_spi_bus: Some("ssp0.0"),
    },
    wifi: WifiSpec {
        chipset: "MT7993",
        standard: "Wi-Fi 7 BE3600",
        pci_id: "14c3:7993",
        caldata_source: "jffs2:mtd:wlan:/caldata",
        eeprom_file: "mediatek/mt7996/g100s-17n3-eeprom.bin",
        woe_supported: true,
        woe_tcf_supported: true,
        woe_ext_desc_32b: false,
        mlo_supported: true,
        max_24g_bw_mhz: 40,
        max_5g_bw_mhz: 160,
    },
    thermal_cpu: ThermalCpuSpec {
        hwmon_name: "zx279133_pvt",
        fixed_vcore_rail: true,
        min_cpu_mhz: 500,
        max_cpu_mhz: 1200,
        blocked_mhz: BLOCKED_1300_1400,
        throttle_temp_c: 85,
        critical_temp_c: 100,
    },
    ports: G100_PORTS,
    has_usb2: true,
    has_usb3: true,
};

pub const BOARD_G100P_17N3_256M: BoardProfile = BoardProfile {
    compatible: "zte,g100p-17n3-256m",
    aliases: &["zte,zxen-g100p-17n3-256m", "g100p-17n3-256m", "g100p-17n3"],
    model: "ZTE ZXEN G100P-17N3 (256 MiB NAND)",
    board_vid: 10,
    soc: SocFamily::Zx279133,
    ram_mb: 512,
    flash: FlashLayout {
        flash_mb: 256,
        ubi_mb: 213,
        kernel_mb: 16,
        kernel_offset: 0x0170_0000,
        ubi_offset: 0x0270_0000,
        peb_kib: 128,
        compat_version: "1.0",
        paramtag_mtd: "parameter tags",
        wlan_mtd: "wlan",
    },
    optical: OpticalBusSpec {
        upstream_i2c_bus: 0,
        upstream_bosa_chip: "GN28L95",
        upstream_i2c_addr: 0x50,
        txp_gpio: "gpio2.2",
        pon_power_gpio: Some("gpio2.4"),
        fttr_i2c_bus: Some(1),
        fttr_bosa_chip: Some("UX3326S"),
        fttr_i2c_addr: Some(0x60),
        fttr_cal_file: Some("/bob_ux3326s.bin"),
        companion_chip: Some("ZX279201"),
        companion_spi_bus: Some("ssp0.0"),
    },
    wifi: WifiSpec {
        chipset: "MT7993",
        standard: "Wi-Fi 7 BE3600",
        pci_id: "14c3:7993",
        caldata_source: "jffs2:mtd:wlan:/caldata",
        eeprom_file: "mediatek/mt7996/g100s-17n3-eeprom.bin",
        woe_supported: true,
        woe_tcf_supported: false,
        woe_ext_desc_32b: false,
        mlo_supported: true,
        max_24g_bw_mhz: 40,
        max_5g_bw_mhz: 160,
    },
    thermal_cpu: ThermalCpuSpec {
        hwmon_name: "zx279133_pvt",
        fixed_vcore_rail: true,
        min_cpu_mhz: 500,
        max_cpu_mhz: 1200,
        blocked_mhz: BLOCKED_1300_1400,
        throttle_temp_c: 85,
        critical_temp_c: 100,
    },
    ports: G100_PORTS,
    has_usb2: true,
    has_usb3: true,
};

pub const BOARD_F7715TV3: BoardProfile = BoardProfile {
    compatible: "zte,f7715tv3",
    aliases: &["zte,zxhn-f7715tv3", "f7715tv3"],
    model: "ZTE ZXHN F7715TV3",
    board_vid: 6,
    soc: SocFamily::Zx279133,
    ram_mb: 512,
    flash: FlashLayout {
        flash_mb: 256,
        ubi_mb: 213,
        kernel_mb: 16,
        kernel_offset: 0x0170_0000,
        ubi_offset: 0x0270_0000,
        peb_kib: 128,
        compat_version: "1.0",
        paramtag_mtd: "parameter tags",
        wlan_mtd: "wlan",
    },
    optical: OpticalBusSpec {
        upstream_i2c_bus: 0,
        upstream_bosa_chip: "GN28L95",
        upstream_i2c_addr: 0x50,
        txp_gpio: "gpio2.2",
        pon_power_gpio: Some("gpio2.4"),
        fttr_i2c_bus: None,
        fttr_bosa_chip: None,
        fttr_i2c_addr: None,
        fttr_cal_file: None,
        companion_chip: None,
        companion_spi_bus: None,
    },
    wifi: WifiSpec {
        chipset: "MT7993",
        standard: "Wi-Fi 7 BE3600",
        pci_id: "14c3:7993",
        caldata_source: "jffs2:mtd:wlan:/caldata",
        eeprom_file: "mediatek/mt7996/f7715tv3-eeprom.bin",
        woe_supported: true,
        woe_tcf_supported: false,
        woe_ext_desc_32b: false,
        mlo_supported: true,
        max_24g_bw_mhz: 40,
        max_5g_bw_mhz: 160,
    },
    thermal_cpu: ThermalCpuSpec {
        hwmon_name: "zx279133_pvt",
        fixed_vcore_rail: true,
        min_cpu_mhz: 500,
        max_cpu_mhz: 1200,
        blocked_mhz: BLOCKED_1300_1400,
        throttle_temp_c: 85,
        critical_temp_c: 100,
    },
    ports: QUAD_PORT_2P5G_PORTS,
    has_usb2: true,
    has_usb3: true,
};

pub const BOARD_G100P_17N6: BoardProfile = BoardProfile {
    compatible: "zte,g100p-17n6",
    aliases: &["zte,zxen-g100p-17n6", "g100p-17n6"],
    model: "ZTE ZXEN G100P-17N6",
    board_vid: 11,
    soc: SocFamily::Zx279133,
    ram_mb: 512,
    flash: BOARD_G100S_17N3.flash,
    // Downstream FTTR hardware parity with G100S-17N3 matches zx279133-zte-g100p-17n6.dts
    // (UX3326S on I2C-1 @ 0x60 with /bob_ux3326s.bin calibration from mtd3).
    optical: OpticalBusSpec {
        upstream_i2c_bus: 0,
        upstream_bosa_chip: "GN28L96",
        upstream_i2c_addr: 0x50,
        txp_gpio: "gpio2.2",
        pon_power_gpio: Some("gpio2.4"),
        fttr_i2c_bus: Some(1),
        fttr_bosa_chip: Some("UX3326S"),
        fttr_i2c_addr: Some(0x60),
        fttr_cal_file: Some("/bob_ux3326s.bin"),
        companion_chip: Some("ZX279201"),
        companion_spi_bus: Some("ssp0.0"),
    },
    wifi: WifiSpec {
        chipset: "MT7993",
        standard: "Wi-Fi 7 BE3600",
        pci_id: "14c3:7993",
        caldata_source: "jffs2:mtd:wlan:/caldata",
        eeprom_file: "mediatek/mt7996/g100p-17n6-eeprom.bin",
        woe_supported: true,
        woe_tcf_supported: false,
        woe_ext_desc_32b: false,
        mlo_supported: true,
        max_24g_bw_mhz: 40,
        max_5g_bw_mhz: 160,
    },
    thermal_cpu: ThermalCpuSpec {
        hwmon_name: "zx279133_pvt",
        fixed_vcore_rail: true,
        min_cpu_mhz: 500,
        max_cpu_mhz: 1200,
        blocked_mhz: BLOCKED_1300_1400,
        throttle_temp_c: 85,
        critical_temp_c: 100,
    },
    ports: G100_PORTS,
    has_usb2: true,
    has_usb3: true,
};

pub const BOARD_G7615V2: BoardProfile = BoardProfile {
    compatible: "zte,g7615v2",
    aliases: &["zte,zxhn-g7615v2", "g7615v2"],
    model: "ZTE ZXHN G7615V2",
    board_vid: 77,
    soc: SocFamily::Zx279133,
    ram_mb: 512,
    flash: FlashLayout {
        flash_mb: 256,
        ubi_mb: 216,
        kernel_mb: 16,
        kernel_offset: 0x0170_0000,
        ubi_offset: 0x0270_0000,
        peb_kib: 128,
        compat_version: "1.0",
        paramtag_mtd: "parameter tags",
        wlan_mtd: "wlan",
    },
    optical: OpticalBusSpec {
        upstream_i2c_bus: 0,
        upstream_bosa_chip: "GN28L97",
        upstream_i2c_addr: 0x50,
        txp_gpio: "gpio2.2",
        pon_power_gpio: None,
        fttr_i2c_bus: Some(1),
        fttr_bosa_chip: Some("UX3326"),
        fttr_i2c_addr: Some(0x60),
        fttr_cal_file: None,
        companion_chip: None,
        companion_spi_bus: None,
    },
    wifi: WifiSpec {
        chipset: "MT7916",
        standard: "Wi-Fi 6 AX3000 DBDC",
        pci_id: "14c3:7906",
        caldata_source: "jffs2:mtd:wlan:/MT7916_EEPROM.bin",
        eeprom_file: "mediatek/mt7916_eeprom.bin",
        woe_supported: true,
        woe_tcf_supported: false,
        woe_ext_desc_32b: false,
        mlo_supported: false,
        max_24g_bw_mhz: 40,
        max_5g_bw_mhz: 160,
    },
    thermal_cpu: ThermalCpuSpec {
        hwmon_name: "zx279133_pvt",
        fixed_vcore_rail: true,
        min_cpu_mhz: 500,
        max_cpu_mhz: 1200,
        blocked_mhz: BLOCKED_1300_1400,
        throttle_temp_c: 85,
        critical_temp_c: 100,
    },
    ports: QUAD_PORT_2P5G_PORTS,
    has_usb2: true,
    has_usb3: true,
};

pub const BOARD_G7715V5: BoardProfile = BoardProfile {
    compatible: "zte,g7715v5",
    aliases: &["zte,zxhn-g7715v5", "zte,zx279133-g7715v5", "g7715v5"],
    model: "ZTE ZXHN G7715V5",
    board_vid: 115,
    soc: SocFamily::Zx279133,
    ram_mb: 512,
    flash: FlashLayout {
        flash_mb: 256,
        ubi_mb: 217,
        kernel_mb: 16,
        kernel_offset: 0x0170_0000,
        ubi_offset: 0x0270_0000,
        peb_kib: 128,
        compat_version: "1.0",
        paramtag_mtd: "parameter tags",
        wlan_mtd: "wlan",
    },
    optical: OpticalBusSpec {
        upstream_i2c_bus: 0,
        upstream_bosa_chip: "GN28L97",
        upstream_i2c_addr: 0x50,
        txp_gpio: "gpio2.2",
        pon_power_gpio: None,
        fttr_i2c_bus: Some(1),
        fttr_bosa_chip: Some("UX3326"),
        fttr_i2c_addr: Some(0x60),
        fttr_cal_file: None,
        companion_chip: Some("ZX279201"),
        companion_spi_bus: Some("ssp0.0"),
    },
    wifi: WifiSpec {
        chipset: "QCN9224",
        standard: "Wi-Fi 7 BE5000",
        pci_id: "17cb:1109",
        caldata_source: "jffs2:mtd:wlan:/caldata",
        eeprom_file: "ath12k/QCN9274/hw2.0/board-2.bin",
        woe_supported: true,
        woe_tcf_supported: false,
        woe_ext_desc_32b: true,
        mlo_supported: true,
        max_24g_bw_mhz: 40,
        max_5g_bw_mhz: 160,
    },
    thermal_cpu: ThermalCpuSpec {
        hwmon_name: "zx279133_pvt",
        fixed_vcore_rail: true,
        min_cpu_mhz: 500,
        max_cpu_mhz: 1200,
        blocked_mhz: BLOCKED_1300_1400,
        throttle_temp_c: 85,
        critical_temp_c: 125,
    },
    ports: G7715V5_PORTS,
    has_usb2: true,
    has_usb3: true,
};

// ZTE ZXHN G7716V6: same ZX279133 + ZX279201 + QCN9224 platform as G7715V5 but
// 1024 MiB RAM, RTL8226 2.5G PHY on MDIO1@1 (g7715v5 uses RTL8221B on MDIO0@1),
// 15 panel LEDs, 3 gpio-keys, 48 MiB kernel1 slot (mtd6 @0x01700000, KERNEL_SIZE 16 MiB FIT
// container) and 217 MiB ubi (mtd7 @0x02700000, 0x0d900000). The OEM `middle` mtd contains
// `vid=3 ... mem=1024M` for this model, but FerroOS `board_vid` is a FerroOS capability-revision
// fingerprint (G7715V5=115) unrelated to the OEM vid table, so G7716V6 gets its own value 116.
pub const BOARD_G7716V6: BoardProfile = BoardProfile {
    compatible: "zte,g7716v6",
    aliases: &["zte,zxhn-g7716v6", "zte,zx279133-g7716v6", "g7716v6"],
    model: "ZTE ZXHN G7716V6",
    board_vid: 116,
    soc: SocFamily::Zx279133,
    ram_mb: 1024,
    flash: FlashLayout {
        flash_mb: 256,
        ubi_mb: 217,
        kernel_mb: 16,
        kernel_offset: 0x0170_0000,
        ubi_offset: 0x0270_0000,
        peb_kib: 128,
        compat_version: "1.0",
        paramtag_mtd: "parameter tags",
        wlan_mtd: "wlan",
    },
    optical: OpticalBusSpec {
        upstream_i2c_bus: 0,
        upstream_bosa_chip: "GN28L97",
        upstream_i2c_addr: 0x50,
        txp_gpio: "gpio2.2",
        pon_power_gpio: None,
        fttr_i2c_bus: Some(1),
        fttr_bosa_chip: Some("UX3326"),
        fttr_i2c_addr: Some(0x60),
        fttr_cal_file: None,
        companion_chip: Some("ZX279201"),
        companion_spi_bus: Some("ssp0.0"),
    },
    wifi: WifiSpec {
        chipset: "QCN9224",
        standard: "Wi-Fi 7 BE5000",
        pci_id: "17cb:1109",
        caldata_source: "jffs2:mtd:wlan:/caldata",
        eeprom_file: "ath12k/QCN9274/hw2.0/board-2.bin",
        woe_supported: true,
        woe_tcf_supported: false,
        woe_ext_desc_32b: true,
        mlo_supported: true,
        max_24g_bw_mhz: 40,
        max_5g_bw_mhz: 160,
    },
    thermal_cpu: ThermalCpuSpec {
        hwmon_name: "zx279133_pvt",
        fixed_vcore_rail: true,
        min_cpu_mhz: 500,
        max_cpu_mhz: 1200,
        blocked_mhz: BLOCKED_1300_1400,
        throttle_temp_c: 85,
        critical_temp_c: 115,
    },
    ports: G7716V6_PORTS,
    has_usb2: true,
    has_usb3: true,
};

static G7615_132_PORTS: &[PortSpec] = &[
    PortSpec {
        ifname: "pon",
        panel_label: "PON",
        default_role: PortRole::Pon,
        max_speed: PortSpeed::Mbps10000,
        phy_name: "GN28L96-XGPON",
        hw_port_id: 0,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "lan1",
        panel_label: "LAN1-2.5G",
        default_role: PortRole::LanOrWan,
        max_speed: PortSpeed::Mbps2500,
        phy_name: "RTL8221B@MDIO0:1",
        hw_port_id: 6,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "lan2",
        panel_label: "LAN2",
        default_role: PortRole::Lan,
        max_speed: PortSpeed::Mbps1000,
        phy_name: "ZX279132-GE@MDIO0:0xb",
        hw_port_id: 1,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "lan3",
        panel_label: "LAN3",
        default_role: PortRole::Lan,
        max_speed: PortSpeed::Mbps1000,
        phy_name: "ZX279132-GE@MDIO0:0xc",
        hw_port_id: 2,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "lan4",
        panel_label: "LAN4",
        default_role: PortRole::Lan,
        max_speed: PortSpeed::Mbps1000,
        phy_name: "ZX279132-GE@MDIO0:0xd",
        hw_port_id: 3,
        companion_tagged: false,
    },
];

static G7615A_132_PORTS: &[PortSpec] = &[
    PortSpec {
        ifname: "pon",
        panel_label: "PON",
        default_role: PortRole::Pon,
        max_speed: PortSpeed::Mbps10000,
        phy_name: "GN28L95/GN25L95-Combo",
        hw_port_id: 0,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "lan1",
        panel_label: "LAN1-2.5G",
        default_role: PortRole::LanOrWan,
        max_speed: PortSpeed::Mbps2500,
        phy_name: "RTL8221B@MDIO0:1",
        hw_port_id: 6,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "lan2",
        panel_label: "LAN2",
        default_role: PortRole::Lan,
        max_speed: PortSpeed::Mbps1000,
        phy_name: "ZX279132-GE@MDIO0:0xb",
        hw_port_id: 1,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "lan3",
        panel_label: "LAN3",
        default_role: PortRole::Lan,
        max_speed: PortSpeed::Mbps1000,
        phy_name: "ZX279132-GE@MDIO0:0xc",
        hw_port_id: 2,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "lan4",
        panel_label: "LAN4",
        default_role: PortRole::Lan,
        max_speed: PortSpeed::Mbps1000,
        phy_name: "ZX279132-GE@MDIO0:0xd",
        hw_port_id: 3,
        companion_tagged: false,
    },
];

pub const BOARD_G7615_132: BoardProfile = BoardProfile {
    compatible: "zte,g7615",
    // Preserve Syzygy brick-prevention guard: NEVER include zte,g7615-cmcc or zte,hx5-fm1pro.
    aliases: &["zte,g7615-cu", "zte,g7615-ct", "g7615"],
    model: "ZTE ZXHN G7615 (ZX279132)",
    board_vid: 57,
    soc: SocFamily::Zx279132,
    ram_mb: 512,
    flash: FlashLayout {
        flash_mb: 256,
        ubi_mb: 104,
        kernel_mb: 12,
        kernel_offset: 0x00d0_0000,
        ubi_offset: 0x01a0_0000,
        peb_kib: 128,
        compat_version: "1.0",
        paramtag_mtd: "parameter tags",
        wlan_mtd: "wlan",
    },
    optical: OpticalBusSpec {
        upstream_i2c_bus: 0,
        upstream_bosa_chip: "GN28L96",
        upstream_i2c_addr: 0x50,
        txp_gpio: "gpio2.2",
        pon_power_gpio: None,
        fttr_i2c_bus: None,
        fttr_bosa_chip: None,
        fttr_i2c_addr: None,
        fttr_cal_file: None,
        companion_chip: None,
        companion_spi_bus: None,
    },
    wifi: WifiSpec {
        chipset: "MT7916",
        standard: "Wi-Fi 6 AX3000 DBDC",
        pci_id: "14c3:7906",
        caldata_source: "jffs2:mtd:wlan|wlan_ext:/MT7916_EEPROM.bin",
        eeprom_file: "mediatek/mt7916_eeprom.bin",
        woe_supported: false,
        woe_tcf_supported: false,
        woe_ext_desc_32b: false,
        mlo_supported: false,
        max_24g_bw_mhz: 40,
        max_5g_bw_mhz: 160,
    },
    thermal_cpu: ThermalCpuSpec {
        hwmon_name: "zx279132_pvt",
        fixed_vcore_rail: true,
        min_cpu_mhz: 250,
        max_cpu_mhz: 1100,
        blocked_mhz: BLOCKED_ZX279132,
        throttle_temp_c: 85,
        critical_temp_c: 100,
    },
    ports: G7615_132_PORTS,
    has_usb2: true,
    has_usb3: true,
};

pub const BOARD_G7615A_132: BoardProfile = BoardProfile {
    compatible: "zte,g7615a",
    aliases: &["zte,zxhn-g7615a", "g7615a"],
    model: "ZTE ZXHN G7615A (ZX279132)",
    board_vid: 139,
    soc: SocFamily::Zx279132,
    ram_mb: 512,
    flash: FlashLayout {
        flash_mb: 256,
        ubi_mb: 104,
        kernel_mb: 12,
        kernel_offset: 0x00d0_0000,
        ubi_offset: 0x01a0_0000,
        peb_kib: 128,
        compat_version: "1.0",
        paramtag_mtd: "parameter tags",
        wlan_mtd: "wlan",
    },
    optical: OpticalBusSpec {
        upstream_i2c_bus: 0,
        upstream_bosa_chip: "GN28L95",
        upstream_i2c_addr: 0x50,
        txp_gpio: "gpio2.2",
        pon_power_gpio: None,
        fttr_i2c_bus: None,
        fttr_bosa_chip: None,
        fttr_i2c_addr: None,
        fttr_cal_file: None,
        companion_chip: None,
        companion_spi_bus: None,
    },
    wifi: WifiSpec {
        chipset: "MT7916",
        standard: "Wi-Fi 6 AX3000 DBDC",
        pci_id: "14c3:7906",
        caldata_source: "jffs2:mtd:wlan|wlan_ext:/MT7916_EEPROM.bin",
        eeprom_file: "mediatek/mt7916_eeprom.bin",
        woe_supported: false,
        woe_tcf_supported: false,
        woe_ext_desc_32b: false,
        mlo_supported: false,
        max_24g_bw_mhz: 40,
        max_5g_bw_mhz: 160,
    },
    thermal_cpu: ThermalCpuSpec {
        hwmon_name: "zx279132_pvt",
        fixed_vcore_rail: true,
        min_cpu_mhz: 250,
        max_cpu_mhz: 1100,
        blocked_mhz: BLOCKED_ZX279132,
        throttle_temp_c: 85,
        critical_temp_c: 100,
    },
    ports: G7615A_132_PORTS,
    has_usb2: true,
    has_usb3: true,
};

pub const BOARD_F7015TV3: BoardProfile = BoardProfile {
    compatible: "zte,f7015tv3",
    aliases: &["zte,zxhn-f7015tv3", "f7015tv3"],
    model: "ZTE ZXHN F7015TV3",
    board_vid: 1,
    soc: SocFamily::Zx279133,
    ram_mb: 512,
    flash: FlashLayout {
        flash_mb: 256,
        ubi_mb: 230,
        kernel_mb: 16,
        kernel_offset: 0x0090_0000,
        ubi_offset: 0x0190_0000,
        peb_kib: 128,
        compat_version: "1.0",
        paramtag_mtd: "parameter tags",
        wlan_mtd: "",
    },
    optical: OpticalBusSpec {
        upstream_i2c_bus: 0,
        upstream_bosa_chip: "GN28L97",
        upstream_i2c_addr: 0x50,
        txp_gpio: "gpio2.2",
        pon_power_gpio: None,
        fttr_i2c_bus: None,
        fttr_bosa_chip: None,
        fttr_i2c_addr: None,
        fttr_cal_file: None,
        companion_chip: None,
        companion_spi_bus: None,
    },
    wifi: WifiSpec {
        chipset: "none",
        standard: "none",
        pci_id: "",
        caldata_source: "",
        eeprom_file: "",
        woe_supported: false,
        woe_tcf_supported: false,
        woe_ext_desc_32b: false,
        mlo_supported: false,
        max_24g_bw_mhz: 0,
        max_5g_bw_mhz: 0,
    },
    thermal_cpu: ThermalCpuSpec {
        hwmon_name: "zx279133_pvt",
        fixed_vcore_rail: true,
        min_cpu_mhz: 500,
        max_cpu_mhz: 1200,
        blocked_mhz: BLOCKED_1300_1400,
        throttle_temp_c: 85,
        critical_temp_c: 100,
    },
    ports: QUAD_PORT_2P5G_PORTS,
    has_usb2: false,
    has_usb3: false,
};

pub const BOARD_YOUHUA_PT1500_H10: BoardProfile = BoardProfile {
    compatible: "youhua,pt1500-h10-2p5g",
    aliases: &[
        "youhua_pt1500_h10_2p5g",
        "youhua,pt1500-h10",
        "pt1500-h10-2p5g",
        "pt1500-h10",
        "pt1500",
    ],
    model: "Youhua PT1500-H10 2.5G (RTL9617C)",
    board_vid: 0,
    soc: SocFamily::RealtekRtl9617c,
    ram_mb: 512,
    flash: FlashLayout {
        flash_mb: 256,
        ubi_mb: 245,
        kernel_mb: 16,
        kernel_offset: 0x0034_0000,
        ubi_offset: 0x0034_0000,
        peb_kib: 128,
        compat_version: "1.0",
        paramtag_mtd: "ubi:factory",
        wlan_mtd: "",
    },
    optical: OpticalBusSpec {
        upstream_i2c_bus: 0,
        upstream_bosa_chip: "RTL9617C-10G-BOSA",
        upstream_i2c_addr: 0x51,
        txp_gpio: "gpio_bank0.15",
        pon_power_gpio: None,
        fttr_i2c_bus: None,
        fttr_bosa_chip: None,
        fttr_i2c_addr: None,
        fttr_cal_file: None,
        companion_chip: None,
        companion_spi_bus: None,
    },
    wifi: WifiSpec {
        chipset: "none",
        standard: "Wired-Only (PE0+PE1 free)",
        pci_id: "",
        caldata_source: "",
        eeprom_file: "",
        woe_supported: false,
        woe_tcf_supported: false,
        woe_ext_desc_32b: false,
        mlo_supported: false,
        max_24g_bw_mhz: 0,
        max_5g_bw_mhz: 0,
    },
    thermal_cpu: ThermalCpuSpec {
        hwmon_name: "cpu_thermal",
        fixed_vcore_rail: true,
        min_cpu_mhz: 400,
        max_cpu_mhz: 1200,
        blocked_mhz: BLOCKED_TAURUS_RTL9617C,
        throttle_temp_c: 105,
        critical_temp_c: 120,
    },
    ports: TAURUS_2P5G_3GE_PORTS,
    has_usb2: false,
    has_usb3: false,
};

pub const BOARD_YOUHUA_PT1500_H01: BoardProfile = BoardProfile {
    compatible: "youhua,pt1500-h01-2p5g",
    aliases: &["youhua_pt1500_h01_2p5g", "youhua,pt1500-h01", "pt1500-h01-2p5g", "pt1500-h01"],
    model: "Youhua PT1500-H01 2.5G (RTL9617C)",
    ..BOARD_YOUHUA_PT1500_H10
};

pub const BOARD_YOUHUA_PT1570_H10_CT: BoardProfile = BoardProfile {
    compatible: "youhua,pt1570-h10-ct-2p5g",
    aliases: &[
        "youhua_pt1570_h10_ct_2p5g",
        "youhua,pt1570-h10-ct",
        "pt1570-h10-ct-2p5g",
        "pt1570-h10-ct",
        "pt1570-h10",
        "pt1570",
    ],
    model: "Youhua PT1570-H10-CT 2.5G (RTL9617C)",
    board_vid: 0,
    soc: SocFamily::RealtekRtl9617c,
    ram_mb: 512,
    flash: FlashLayout {
        flash_mb: 256,
        ubi_mb: 245,
        kernel_mb: 16,
        kernel_offset: 0x0034_0000,
        ubi_offset: 0x0034_0000,
        peb_kib: 128,
        compat_version: "1.0",
        paramtag_mtd: "ubi:factory",
        wlan_mtd: "ubi:factory",
    },
    optical: OpticalBusSpec {
        upstream_i2c_bus: 0,
        upstream_bosa_chip: "RTL9617C-10G-BOSA",
        upstream_i2c_addr: 0x51,
        txp_gpio: "gpio_bank0.15",
        pon_power_gpio: None,
        fttr_i2c_bus: None,
        fttr_bosa_chip: None,
        fttr_i2c_addr: None,
        fttr_cal_file: None,
        companion_chip: None,
        companion_spi_bus: None,
    },
    wifi: WifiSpec {
        chipset: "RTL8852CE+RTL8192XBE",
        standard: "Wi-Fi 6 AX3000 (rtw89+WFO)",
        pci_id: "10ec:c852+10ec:0192",
        caldata_source: "nvmem:ubi:factory@0x2000,0x3000",
        eeprom_file: "rtw89/rtw8852c_fw.bin",
        woe_supported: false,
        woe_tcf_supported: false,
        woe_ext_desc_32b: false,
        mlo_supported: false,
        max_24g_bw_mhz: 40,
        max_5g_bw_mhz: 160,
    },
    thermal_cpu: ThermalCpuSpec {
        hwmon_name: "cpu_thermal",
        fixed_vcore_rail: true,
        min_cpu_mhz: 400,
        max_cpu_mhz: 1200,
        blocked_mhz: BLOCKED_TAURUS_RTL9617C,
        throttle_temp_c: 105,
        critical_temp_c: 120,
    },
    ports: TAURUS_2P5G_3GE_PORTS,
    has_usb2: true,
    has_usb3: true,
};

pub const BOARD_YOUHUA_PT1570_H10_CU: BoardProfile = BoardProfile {
    compatible: "youhua,pt1570-h10-cu-2p5g",
    aliases: &[
        "youhua_pt1570_h10_cu_2p5g",
        "youhua,pt1570-h10-cu",
        "pt1570-h10-cu-2p5g",
        "pt1570-h10-cu",
    ],
    model: "Youhua PT1570-H10-CU 2.5G (RTL9617C)",
    ..BOARD_YOUHUA_PT1570_H10_CT
};

pub const BOARD_YOUHUA_PT1570_R10_4GE: BoardProfile = BoardProfile {
    compatible: "youhua,pt1570-r10-4ge",
    aliases: &[
        "youhua_pt1570_r10_4ge",
        "youhua,pt1570-r10",
        "pt1570-r10-4ge",
        "pt1570-r10",
    ],
    model: "Youhua PT1570-R10 4GE (RTL9617C)",
    ports: TAURUS_4GE_PORTS,
    has_usb2: true,
    has_usb3: false,
    ..BOARD_YOUHUA_PT1570_H10_CT
};

pub const BOARD_TIANYI_TYFCA1_2P5G: BoardProfile = BoardProfile {
    compatible: "tianyi,tyfca1-2p5g",
    aliases: &[
        "tianyi_tyfca1_2p5g",
        "chinatelecom,tyfca1-2p5g",
        "tianyi,tyfca1",
        "tyfca1-2p5g",
        "tyfca1",
    ],
    model: "Tianyi TYFCA1 2.5G (RTL9607DM)",
    board_vid: 0,
    soc: SocFamily::RealtekRtl9607dm,
    ram_mb: 512,
    flash: FlashLayout {
        flash_mb: 256,
        ubi_mb: 245,
        kernel_mb: 16,
        kernel_offset: 0x0034_0000,
        ubi_offset: 0x0034_0000,
        peb_kib: 128,
        compat_version: "1.0",
        paramtag_mtd: "ubi:factory",
        wlan_mtd: "ubi:factory",
    },
    optical: OpticalBusSpec {
        upstream_i2c_bus: 0,
        upstream_bosa_chip: "RTL9607DM-GPON-BOSA",
        upstream_i2c_addr: 0x51,
        txp_gpio: "gpio_bank4.11",
        pon_power_gpio: None,
        fttr_i2c_bus: None,
        fttr_bosa_chip: None,
        fttr_i2c_addr: None,
        fttr_cal_file: None,
        companion_chip: None,
        companion_spi_bus: None,
    },
    wifi: WifiSpec {
        chipset: "RTL8852CE+RTL8192XBE",
        standard: "Wi-Fi 6 AX3000 (rtw89+WFO)",
        pci_id: "10ec:c852+10ec:0192",
        caldata_source: "nvmem:ubi:factory@0x2000,0x3000",
        eeprom_file: "rtw89/rtw8852c_fw.bin",
        woe_supported: false,
        woe_tcf_supported: false,
        woe_ext_desc_32b: false,
        mlo_supported: false,
        max_24g_bw_mhz: 40,
        max_5g_bw_mhz: 160,
    },
    thermal_cpu: ThermalCpuSpec {
        hwmon_name: "cpu_thermal",
        fixed_vcore_rail: true,
        min_cpu_mhz: 400,
        max_cpu_mhz: 1050,
        blocked_mhz: BLOCKED_TAURUS_RTL9607DM,
        throttle_temp_c: 105,
        critical_temp_c: 120,
    },
    ports: TYFCA1_2P5G_1GE_PORTS,
    has_usb2: false,
    has_usb3: false,
};

/// Canonical registry of all supported ZTE ZX279133 / ZX279132 and Realtek Taurus boards.
pub static ALL_BOARDS: &[BoardProfile] = &[
    BOARD_G100S_17N3,
    BOARD_G100P_17N3_256M,
    BOARD_F7015TV3,
    BOARD_F7715TV3,
    BOARD_G100P_17N6,
    BOARD_G7615V2,
    BOARD_G7715V5,
    BOARD_G7716V6,
    BOARD_G7615_132,
    BOARD_G7615A_132,
    BOARD_F7015TV3,
    BOARD_YOUHUA_PT1500_H10,
    BOARD_YOUHUA_PT1500_H01,
    BOARD_YOUHUA_PT1570_H10_CT,
    BOARD_YOUHUA_PT1570_H10_CU,
    BOARD_YOUHUA_PT1570_R10_4GE,
    BOARD_TIANYI_TYFCA1_2P5G,
];

impl BoardProfile {
    /// Returns true if this board carries Wi-Fi radio hardware.
    pub fn has_wifi(&self) -> bool {
        !self.wifi.chipset.is_empty() && !self.wifi.chipset.eq_ignore_ascii_case("none")
    }

    /// Returns true if this board carries a downstream FTTR Mini-OLT optical bus.
    pub const fn has_fttr_miniolt(&self) -> bool {
        self.optical.fttr_i2c_bus.is_some() && self.optical.companion_chip.is_some()
    }

    /// Returns true if this board carries an upstream optical PON transceiver.
    pub const fn has_pon(&self) -> bool {
        !self.optical.upstream_bosa_chip.is_empty()
    }

    /// Returns true if `compat` matches the board's canonical compatible string or any alias.
    pub fn matches_id(&self, compat: &str) -> bool {
        let needle = compat.trim();
        if self.compatible.eq_ignore_ascii_case(needle) {
            return true;
        }
        self.aliases
            .iter()
            .any(|alias| alias.eq_ignore_ascii_case(needle))
    }

    /// Returns the default user LAN ports (excluding PON and internal conduit).
    pub fn default_lan_ports(&self) -> Vec<&'static PortSpec> {
        self.ports
            .iter()
            .filter(|p| matches!(p.default_role, PortRole::Lan | PortRole::LanOrWan))
            .collect()
    }

    /// Returns ports eligible for WAN assignment (PON + 2.5G/GbE user ports).
    pub fn wan_capable_ports(&self) -> Vec<&'static PortSpec> {
        self.ports
            .iter()
            .filter(|p| !matches!(p.default_role, PortRole::Conduit | PortRole::MiniOlt))
            .collect()
    }

    /// Look up a port specification by Linux netdev name.
    pub fn port(&self, ifname: &str) -> Option<&'static PortSpec> {
        self.ports.iter().find(|p| p.ifname == ifname)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ports::optical_bus_routing;

    #[test]
    fn p007_17n6_and_17n3_boards_match_fttr_dts_fields() {
        assert!(BOARD_G100P_17N6.has_fttr_miniolt());
        assert_eq!(BOARD_G100P_17N6.optical.fttr_i2c_bus, Some(1));
        assert_eq!(BOARD_G100P_17N6.optical.fttr_bosa_chip, Some("UX3326S"));
        assert_eq!(BOARD_G100P_17N6.optical.fttr_i2c_addr, Some(0x60));
        assert_eq!(BOARD_G100P_17N6.optical.fttr_cal_file, Some("/bob_ux3326s.bin"));
        assert_eq!(BOARD_G100P_17N6.optical.upstream_bosa_chip, "GN28L96");

        let routing_n6 = optical_bus_routing(&BOARD_G100P_17N6);
        assert!(routing_n6.fttr_supported);
        assert_eq!(routing_n6.fttr_i2c_dev.as_deref(), Some("/dev/i2c-1"));
        assert_eq!(routing_n6.fttr_bosa_chip, Some("UX3326S"));
        assert_eq!(routing_n6.fttr_i2c_addr, Some(0x60));
        assert_eq!(routing_n6.fttr_cal_file, Some("/bob_ux3326s.bin"));

        assert!(BOARD_G100S_17N3.has_fttr_miniolt());
        assert_eq!(BOARD_G100S_17N3.optical.fttr_i2c_bus, Some(1));
        assert_eq!(BOARD_G100S_17N3.optical.fttr_bosa_chip, Some("UX3326S"));

        assert!(BOARD_G100P_17N3_256M.has_fttr_miniolt());
        assert_eq!(BOARD_G100P_17N3_256M.optical.fttr_i2c_bus, Some(1));
        assert_eq!(BOARD_G100P_17N3_256M.optical.fttr_bosa_chip, Some("UX3326S"));
    }

    #[test]
    fn zx279132_g7615_and_g7615a_profiles_match_syzygy_hw_spec() {
        for (board, expected_vid, expected_compat) in [
            (&BOARD_G7615_132, 57u16, "zte,g7615"),
            (&BOARD_G7615A_132, 139u16, "zte,g7615a"),
        ] {
            assert_eq!(board.compatible, expected_compat);
            assert_eq!(board.board_vid, expected_vid);
            assert_eq!(board.soc, SocFamily::Zx279132);
            assert_eq!(board.soc.cpu_cores(), 4);
            assert!(!board.has_fttr_miniolt());
            assert_eq!(board.flash.kernel_mb, 12);
            assert_eq!(board.flash.kernel_offset, 0x00d0_0000);
            assert_eq!(board.flash.ubi_mb, 104);
            assert_eq!(board.flash.ubi_offset, 0x01a0_0000);
            assert_eq!(board.flash.peb_kib, 128);
            assert_eq!(board.wifi.chipset, "MT7916");
            assert!(!board.wifi.mlo_supported);
            assert!(!board.wifi.woe_supported);
            assert_eq!(board.thermal_cpu.hwmon_name, "zx279132_pvt");
            assert_eq!(board.thermal_cpu.max_cpu_mhz, 1100);
            assert_eq!(board.default_lan_ports().len(), 4);
            assert_eq!(board.port("lan1").unwrap().hw_port_id, 6);
            assert_eq!(board.port("lan1").unwrap().max_speed, PortSpeed::Mbps2500);
            assert!(board.port("lan5").is_none());
            assert!(board.port("pon").is_some());
        }
        assert!(BOARD_G7615_132.matches_id("zte,g7615-cu"));
        assert!(BOARD_G7615_132.matches_id("zte,g7615-ct"));
        // Syzygy brick-prevention guard: CMCC/HX5-FM1Pro must NEVER match G7615!
        assert!(!BOARD_G7615_132.matches_id("zte,g7615-cmcc"));
        assert!(!BOARD_G7615_132.matches_id("zte,hx5-fm1pro"));
        assert!(BOARD_G7615A_132.matches_id("zte,zxhn-g7615a"));
        assert_eq!(crate::find_board("zte,g7615a").map(|b| b.board_vid), Some(139));
    }

    #[test]
    fn g7715v5_profile_matches_dts_flash_ports_fttr_and_ath12k_wifi7() {
        assert_eq!(BOARD_G7715V5.board_vid, 115);
        assert_eq!(BOARD_G7715V5.flash.flash_mb, 256);
        assert_eq!(BOARD_G7715V5.flash.ubi_mb, 217);
        assert_eq!(BOARD_G7715V5.flash.kernel_mb, 16);
        assert_eq!(BOARD_G7715V5.flash.kernel_offset, 0x0170_0000);
        assert_eq!(BOARD_G7715V5.flash.ubi_offset, 0x0270_0000);
        assert_eq!(BOARD_G7715V5.wifi.chipset, "QCN9224");
        assert_eq!(BOARD_G7715V5.wifi.pci_id, "17cb:1109");
        assert!(BOARD_G7715V5.wifi.woe_ext_desc_32b);
        assert!(BOARD_G7715V5.wifi.mlo_supported);
        assert!(BOARD_G7715V5.has_fttr_miniolt());
        assert_eq!(BOARD_G7715V5.optical.companion_chip, Some("ZX279201"));
        assert_eq!(BOARD_G7715V5.optical.fttr_bosa_chip, Some("UX3326"));
        let lan_ports = BOARD_G7715V5.default_lan_ports();
        assert_eq!(lan_ports.len(), 4);
        assert_eq!(
            lan_ports.iter().map(|p| p.ifname).collect::<Vec<_>>(),
            vec!["lan1", "lan2", "lan3", "lan4"]
        );
        assert_eq!(BOARD_G7715V5.port("lan1").unwrap().max_speed, PortSpeed::Mbps2500);
        assert_eq!(BOARD_G7715V5.port("eth0").unwrap().default_role, PortRole::Conduit);
        assert!(BOARD_G7715V5.port("lan5").is_none());
    }

    #[test]
    fn g7716v6_profile_matches_dts_flash_ports_fttr_and_ath12k_wifi7() {
        assert_eq!(BOARD_G7716V6.compatible, "zte,g7716v6");
        assert_eq!(BOARD_G7716V6.board_vid, 116);
        assert_eq!(BOARD_G7716V6.ram_mb, 1024);
        assert_eq!(BOARD_G7716V6.soc, SocFamily::Zx279133);
        assert_eq!(BOARD_G7716V6.flash.flash_mb, 256);
        assert_eq!(BOARD_G7716V6.flash.ubi_mb, 217);
        assert_eq!(BOARD_G7716V6.flash.kernel_mb, 16);
        assert_eq!(BOARD_G7716V6.flash.kernel_offset, 0x0170_0000);
        assert_eq!(BOARD_G7716V6.flash.ubi_offset, 0x0270_0000);
        assert_eq!(BOARD_G7716V6.flash.compat_version, "1.0");
        assert_eq!(BOARD_G7716V6.wifi.chipset, "QCN9224");
        assert_eq!(BOARD_G7716V6.wifi.pci_id, "17cb:1109");
        assert!(BOARD_G7716V6.wifi.woe_ext_desc_32b);
        assert!(BOARD_G7716V6.wifi.mlo_supported);
        assert!(BOARD_G7716V6.has_fttr_miniolt());
        assert_eq!(BOARD_G7716V6.optical.companion_chip, Some("ZX279201"));
        assert_eq!(BOARD_G7716V6.optical.fttr_bosa_chip, Some("UX3326"));
        assert_eq!(BOARD_G7716V6.optical.upstream_bosa_chip, "GN28L97");
        assert_eq!(BOARD_G7716V6.thermal_cpu.critical_temp_c, 115);
        let lan_ports = BOARD_G7716V6.default_lan_ports();
        assert_eq!(lan_ports.len(), 4);
        assert_eq!(
            lan_ports.iter().map(|p| p.ifname).collect::<Vec<_>>(),
            vec!["lan1", "lan2", "lan3", "lan4"]
        );
        assert_eq!(BOARD_G7716V6.port("lan1").unwrap().max_speed, PortSpeed::Mbps2500);
        assert_eq!(BOARD_G7716V6.port("eth0").unwrap().default_role, PortRole::Conduit);
        assert!(BOARD_G7716V6.port("lan5").is_none());
        assert!(crate::find_board("zte,zxhn-g7716v6").is_some());
        assert!(crate::find_board("zte,zx279133-g7716v6").is_some());
        // Guard: G7715V5 and G7716V6 must never alias each other
        assert!(!BOARD_G7716V6.matches_id("zte,g7715v5"));
        assert!(!BOARD_G7715V5.matches_id("zte,g7716v6"));
    }
}
