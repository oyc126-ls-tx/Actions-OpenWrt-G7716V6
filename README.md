# G7716V6 Hyfy 固件构建

面向 **ZTE ZXHN G7716V6**（ZX279133，1 GiB RAM，QCN9224 Wi-Fi 7，GPON + FTTR）的 `immortalwrt-Hyfy` 定制固件。

## 基线（二进制增量，不动内核与驱动）

- 固定基线：`base/zte_g7716v6-allkmods-sysupgrade.bin`
  - ImmortalWrt SNAPSHOT `r44174+1-4f0f60faef`，Linux 6.18.66，`zx279133/generic`，apk 包管理
  - 216 个基础包，含 `kmod-ath12k` + QCN9274 固件、`luci-app-zx279133-hw`（硬件信息页）、94 个内核模块、Airoha PON、USB/文件系统
  - FIT 内核（`sysupgrade-zte_g7716v6/kernel`）与 `CONTROL` 原样保留；只扩展 squashfs rootfs
- 基线 DTB 分区：`u-boot`、`others`、`parameter tags`、`wlan`、`usercfg` 只读；`middle` 不带只读属性（本构建不写入）。`kernel1` **48 MiB** @`0x1700000` 只读，`kernel2` UBI **185 MiB** @`0x4700000` 可写。保留逐机 Wi-Fi/光口校准，不把 BootWeb 视为绝对防砖保证。
- 与设备当前 GWRT 7.4.0 的 `ubi` @`0x2700000`（217 MiB）不同；切换时须在 BootWeb 重建 UBI，原厂 11 分区备份可兜底

## 新增服务

| 类别 | 内容 |
|---|---|
| 组网 | **XXMesh**（`xxxpush/xxmesh` 1.1.0-r10 + `xxmesh-agent` 1.2.0-r8，预编译 `aarch64_cortex-a53` apk）：`zmeshd`、`zmeshd-ir`（全 7 协议模块）、`zmesh-ctl`、`luci-app-zmesh` 中文界面，跨品牌混组 + 802.11k/v/r 漫游；默认启用控制器、有线回程，并同步现有 Wi-Fi SSID/密钥 |
| 主题 | MaoFan v1.3.4（`luci-theme-maofan`、`luci-app-maofan`、`maofan-data`、`maofan-stun`），默认启用 |
| IPTV/组播备用 | `igmpproxy`、`udpxy`，**默认关闭**，不改动现有网络 |
| NAS/USB | Samba4 + LuCI、autosamba、block-mount（内核已自带 ext4/exfat/ntfs3/vfat/UAS） |
| 订阅代理 | mihomo v1.19.36 + 固定 MetaCubeXD 静态面板 + LuCI 配置页。开机待命，填 HTTPS Clash YAML 订阅后下载并校验；仅公网 IPv4 TCP REDIRECT，IPv6/UDP/QUIC 直连，DNS 维持原设置。仅导入节点，不导入远程 DNS/监听端口/规则；默认公网 TCP 走所选节点。 |
| 管理/工具 | ttyd、htop、nano、tcpdump、bash、curl、apk 包管理器 |

> 未集成 PassWall：基线内核未编入 `kmod-nft-tproxy`/`kmod-nft-socket`，透明代理核心无法工作；不做"装了但不能用"的假集成。硬件信息页基线已自带。

## 构建

```bash
sudo apt-get install -y squashfs-tools qemu-user-static
sudo bash build-g7716v6.sh /tmp/g7716v6-work
```

GitHub Actions `G7716V6 Hyfy Builder` 自动产出 `immortalwrt-Hyfy-G7716V6-<run>`，内含 `immortalwrt-Hyfy-zte_zx279133-zte_g7716v6-squashfs-sysupgrade.bin` 与校验文件。

## 刷机

1. 备份原厂分区（已有 `F0-7A-55-18-44-14/` 完整 11 分区备份）。
2. 进入 BootWeb（`http://192.168.1.1/`，或按住 WiFi/LED 键上电）；从 GWRT 切换过来时需点「重建 UBI」。
3. 上传 `immortalwrt-Hyfy-zte_zx279133-zte_g7716v6-squashfs-sysupgrade.bin`，刷完重启。
