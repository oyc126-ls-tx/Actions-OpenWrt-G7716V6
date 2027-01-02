# G7716V6 Hyfy 固件构建

面向 **ZTE ZXHN G7716V6**（ZX279133，1 GiB RAM，QCN9224 Wi-Fi 7，GPON + FTTR）的 `immortalwrt-Hyfy` 定制固件。

## 基线（二进制增量，不动内核与驱动）

- 固定基线：`base/zte_g7716v6-allkmods-sysupgrade.bin`
  - ImmortalWrt SNAPSHOT `r44179-6e7296e07c`，Linux `6.18.66~8e5bc642ad67469d5d578d03f602cd13-r1`，`zx279133/generic`，apk 包管理
  - sha256 `b3d432fd8862ce5c3fb7ab3a7134cba37c62e35f316a9ec35c5c5afde99ae2a4`（`base/BASE.sha256`）
  - 217 个基础包（world），含 `kmod-ath12k` + QCN9274 固件、`luci-app-zx279133-hw`（硬件信息页）、Airoha PON、**IPTV 四件套**（`luci-app-iptv`、`luci-app-udpxy`、`luci-app-omcproxy`、`igmpproxy`）、USB/文件系统
  - FIT 内核（`sysupgrade-zte_g7716v6/kernel`）与 `CONTROL` 原样保留；只扩展 squashfs rootfs
- 基线 DTB 分区：`u-boot`、`others`、`parameter tags`、`wlan`、`usercfg` 只读；`middle` 不带只读属性（本构建不写入）。`kernel1` **48 MiB** @`0x1700000` 只读，`kernel2` UBI **185 MiB** @`0x4700000` 可写。保留逐机 Wi-Fi/光口校准，不把 BootWeb 视为绝对防砖保证。
- 与设备当前 GWRT 7.4.0 的 `ubi` @`0x2700000`（217 MiB）不同；切换时须在 BootWeb 重建 UBI，原厂 11 分区备份可兜底

## 本次更新：2.5G / PON 运营商 / IPTV

三项都由新基线承担，构建脚本只做门禁（`verify-g7716v6-hyfy.py`），不改内核、不改 DTB。

### 1. 2.5G（lan1）修复

- 新基线内核重新编译：FIT 内 `kernel-1` 7,007,036 B / sha256 `b59cab97…`（旧 7,009,171 B / `955ce899…`）；`fdt-1` 仍 12,503 B / sha256 `7ba6151a…`，**两版 DTB 逐字节相同**
- 2.5G 不再挂在 ZX279201 交换芯片上，而是 SoC MAC 直连：`lan1` 为 `phy-mode = "2500base-x"`、`zte,is-xmac`、`zte,np-port = 5`、`zte,mac-id = 0`、`zte,miniolt-tpid = 0x0703`，PHY 走 `mdio1/ethernet-phy@1`（`ethernet-phy-ieee802.3-c22`，不再是 C45）
- GE 口同步为 `lan2`↔np-port 4/mac-id 3（`gephy3`）、`lan3`↔3/2（`gephy2`）、`lan4`↔2/1（`gephy1`），全部 `gmii`
- 复位由 `&eth phy-reset-gpios = <&gpio0 16>`、`chip201-reset-gpios = <&gpio0 35>` 统一管理，`mdio1` 不再单独持 `reset-gpios`
- `board-allkmods/zx279133-g7716v6.dts` 是你这次给的板级源码（`#include "zx279133.dtsi"` 风格，8,724 B）。它与基线 DTB 属同一套绑定，但我们**不自己编译**它：DTB 由基线内核提供，`0xzz` 上的 `&gpio0 zte,pinmux-init` 第 5 值是 `0x00000f25`（DTS 写 `0x00000f05`），以基线 DTB 为准

### 2. PON 运营商分开

- `usr/sbin/airoha-pond` 升级到 0.3.0（217,195 B，旧 477,619 B），`usr/sbin/ponctl` 精简到 90,193 B（旧 321,947 B）
- OMCI 与 EPON OAM 两条注册栈彻底分开：`operator = ctc|ieee`、`ctc_version`/`ctc_versions`/`ctc_oui`、`OMCI CTC LOID authentication`、`ieee-oam` 各自独立状态机，日志与 `ponctl status --json` 分开上报
- `luci-app-pon` 配置页分 Authentication / ONU identity / Compatibility 三页：OMCI 段（`LOID`、`LOID padding`、`LOID password` 仅 `operator=ctc` 可见、`Operator ID`、`OMCC version` 0x86/0xa0…、`Disable enhanced security`、`Alloc-ID wait timeout`）与 EPON 段（`OAM profile` = IEEE 802.3ah / IEEE 802.3ah + CTC、`LOID`、`loid_password`）互不干扰
- 新增 PON 光模块状态面板 `view/status/include/26_pon.js`（读 `ponctl --device ponX status --json`：Line mode / Line state / ONU state / 收发功率 / 模块温度）
- `etc/config/pon` 沿用旧值（`operator 'ctc'`、`ctc_oui '111111'`、`ctc_versions '21 30'`、`loid_padding 'leading'`、`ge_ports '1'`），**不预置任何运营商模板**：电信/联通/移动差异通过界面上 OAM profile + LOID/密码 + OMCC 版本选

### 3. IPTV

- `apk world` 新增 9 项：`luci-app-iptv`、`luci-app-udpxy`、`luci-app-omcproxy`、`luci-i18n-iptv-zh-cn`、`luci-i18n-udpxy-zh-cn`、`luci-i18n-omcproxy-zh-cn`、`udpxy`、`omcproxy`、`igmpproxy`
- 菜单 `admin/network/iptv`（IPTV 专用口 / 上行设备默认 `pon0` / 业务 VLAN / 组播 VLAN / IGMP 上行 VLAN / 机顶盒独占口），`/usr/libexec/iptv-apply` 校验 ifname 与 VLAN 1–4094 后生成 `/etc/iptv.nft`，并把该口从 `br-lan` 及各接口/桥 VLAN 上摘除
- `udpxy`（端口 4022）、`omcproxy`（wan 上联 / lan 下联）、`igmpproxy`（wan 上联 / lan 下联，`altnet 0.0.0.0/0`）全部默认关闭；Hyfy 首次启动脚本额外关掉 `udpxy`/`omcproxy`/`igmpproxy` 的 rc.d 链接，`iptv` 服务保留自启但被 `enabled '0'` 挡住

### 新基线相对上一版的回归（已知）

- 移除 `kmod-nf-conntrack-netlink`、`libnetfilter-conntrack3`、`libnfnetlink0`、`libnettle8`、`libgmp10` 与 `/sbin/devmem` 链接；因此**不安装依赖 conntrack-netlink 的工具**（`conntrack`、部分 PassWall 组件），本构建的包清单里也没有这类依赖
- 95 个内核模块全部重新编译（哈希变化），内核包名变为 `6.18.66~8e5bc642ad67469d5d578d03f602cd13-r1`；构建脚本仍用「kernel/kmod 包集合前后必须一致」的断言兜底

## 新增服务

| 类别 | 内容 |
|---|---|
| 组网 | **XXMesh**（`xxxpush/xxmesh` 1.1.0-r10 + `xxmesh-agent` 1.2.0-r8）：`zmeshd`、`zmeshd-ir`（全协议模块）、`zmesh-ctl`、`luci-app-zmesh` 中文界面。默认 **Mesh 关闭**、`auto_adopt_fttr=0`，不复制现有 Wi-Fi SSID/密钥、不强制有线回程；角色与配网需在界面中手动开启 |
| 主题 | MaoFan v1.3.4（`luci-theme-maofan`、`luci-app-maofan`、`maofan-data`、`maofan-stun`），默认启用 |
| IPTV/组播备用 | `luci-app-iptv`（IPTV 专用口 + 业务/组播/IGMP VLAN 桥接，`/usr/libexec/iptv-apply` 生成 `/etc/iptv.nft`）、`udpxy`+LuCI、`omcproxy`+LuCI、`igmpproxy`，含中文包。`/etc/config/iptv` 默认 `enabled '0'`、`uplink 'pon0'`、`lan_port`/VLAN 全空，**默认关闭**，开机不改动现有网络 |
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

### 全量源码构建（固定 ZWRT 770b9f0 + 固定 XXMesh）

`full-build-g7716v6.sh` 在一台大磁盘 Linux 主机/runner 上从源码完整构建，不再基于二进制基线：

```bash
bash full-build-g7716v6.sh /path/to/empty-workdir
# env: JOBS=4 | DL_CACHE=/path/to/dl | ALL_KMODS=1 | HYFY_APPS=0
```

它只做源码准备与编译，**不刷写、不动 U-Boot、不重建 UBI**：

1. 浅取三个钉死提交：ZWRT `770b9f0ccf`、xxmesh `dfa7abb8bd`、xxmesh-agent `a5181cd4c2`（HEAD 与干净工作区逐项校验）；
2. `prepare-g7716v6-xxmesh.py` → `apply-g7716v6-board.py` → `patch-g7716v6-platform.py`（写锁分支，`sh -n` 校验后回写 `platform.sh`）→ `patch-g7716v6-fttr.py`（给 `luci-app-zte-fttr` 的 1490nm 下行发光读数加 -3 ~ +2 dBm 标称范围标注，纯显示）；
3. 把 `files/`、MaoFan 三个 IPK、`maofan-stun`、mihomo v1.19.36 与 MetaCubeXD 面板铺进 `target/linux/zte/base-files/`，随镜像进入 rootfs；
4. `feeds update -a && feeds install -a`（`feeds.conf.default` 四个 feed 均 `^sha` 钉死）；
5. 写入 `.config` 种子：三行 target + `CONFIG_IMAGEOPT=y` + `CONFIG_VERSIONOPT=y` + `CONFIG_VERSION_DIST="immortalwrt-Hyfy"` + FTTR/GPON/XXMesh/Wi-Fi/用户态包清单，`make defconfig` 后逐条 `grep -qxF` 门禁，并拒绝任何 `prplmesh`/`zmesh-backhaul` 的实启行；
6. 在真实树上跑 `check-g7716v6-board.py`、`check-g7716v6-fttr-frontend.py`、`check-g7716v6-mesh-selection.py`；
7. `make download` → `make -j$JOBS V=s`；
8. 产物校验：镜像名以 `immortalwrt-hyfy-` 开头、`build_dir` 里存在编译出的 `image-zx279133-zte-g7716v6.dtb`（>4 KiB）与 FIT `zte_g7716v6.itb`（含 `config-1`）、用 `sudo unsquashfs`（或 `-ignore-errors` 兜底）解包 rootfs 后逐项检查 `DISTRIB_ID='immortalwrt-Hyfy'`、FTTR 三包文件、XXMesh 文件、`zx279201.ko`/`spi-zx279133-ssp.ko`/`npu.ko`/`ath12k.ko`、`etc/zte/UX3326.ini`、mihomo 与面板；结果和 `SHA256SUMS` 落在 `<workdir>/out/`。

GitHub Actions `G7716V6 Hyfy Full Source Build`（`.github/workflows/build-g7716v6-full.yml`，`workflow_dispatch` + 定向 `push`）执行同一脚本：先用 `rm` 清掉 runner 预装工具链、换掉 swap，再优先选用空间更大的 `/mnt` 卷作为构建目录，`timeout-minutes: 360`，成功上传 `immortalwrt-hyfy-g7716v6-full-<run>`（镜像 + `.config` + `SHA256SUMS` + `firmware-list.txt`），失败也会上传 `g7716v6-full-logs-<run>`（`defconfig/download/build` 日志 gz + 尾部 500 行）。
发行版名来自 `CONFIG_VERSION_DIST="immortalwrt-Hyfy"`（`include/version.mk`），会写入 `openwrt_release`、`os-release` 与 ZTE 固件头；镜像文件名前缀因 `sanitize` 规则为小写 `immortalwrt-hyfy-`。三级门控链 `IMAGEOPT` → `VERSIONOPT` → `VERSION_DIST` 缺一不可，否则 `make defconfig` 会丢弃发行版名。

**已在 Actions 上真实跑通（run `52683436501` / commit `8bcd67b`，2026-12-30 06:14Z，success）**：
- 固件 `immortalwrt-hyfy-25.12-snapshot-r0-770b9f0-zte-zx279133-zte_g7716v6-squashfs-sysupgrade.bin`，**38,369,566 B**，sha256 `d46315cd39f5c23913e965c4a84467eeb5a20ef9f420860ca579d7dc04c96795`（与 `SHA256SUMS` 一致）；另产出 `*-initramfs.itb`。
- DTS 经 `dtc` 编译为 `image-zx279133-zte-g7716v6.dtb`（24,394 B），进入 FIT `zte_g7716v6.itb` 的 `config-1`；内核 `7.3.10`，target `zte/zx279133`，metadata `supported_devices=["zte,g7716v6","zte,zxhn-g7716v6"]`、`"dist": "immortalwrt-Hyfy"`；`/etc/openwrt_release` 中 `DISTRIB_ID='immortalwrt-Hyfy'`、`DISTRIB_DESCRIPTION='immortalwrt-Hyfy 25.12-SNAPSHOT r0-770b9f0'`。
- 真实装进 rootfs 的 17 项校验全 `ok`：FTTR 三包（`zte-fttrd 1.0.0-r35`、`luci-app-zte-fttr 1.0.0-r13`、`kmod-zte-zx279201`）、XXMesh（`zmeshd`/`zmeshd-ir`/`zmesh-ctl 1.1.0-r10`、`zmesh-agent 1.2.0-r8`、`luci-app-zmesh 1.1.0-r7`）、`libzmeshd_ir.so`、`usr/lib/zmesh/modules/mod_*.so`、`ath12k.ko` / `npu.ko` / `spi-zx279133-ssp.ko`、`etc/zte/UX3326.ini`；`.config` 中 `prplmesh*`、`zmesh-backhaul` 均为未启用。

**run6 的已知缺陷（该镜像不作为交付）**：run `52683436501` 的 GitHub Actions `push` 事件中，`HYFY_APPS: "${{ inputs.hyfy_apps == false && '0' || '1' }}"` 被误求值为 `0`，导致 `=== Hyfy userspace overlay skipped (HYFY_APPS=0)`。因此 run6 固件**不含** MaoFan 主题、MaoFan「主页」（`admin/dashboard` → `maofan/overview`）、硬件信息页（`admin/status/zx279133-hw`）、`99-g7716v6-hyfy-defaults` 与 `G7716V6-Hyfy` 品牌/hostname；LuCI 左上角显示的是 ZWRT 默认 hostname，并非发行版变成了 ZWRT（`/etc/openwrt_release` 与 metadata 仍是 `immortalwrt-Hyfy`）。

**修复与后续构建**：commit `9113e6e` 把 workflow 改为 `HYFY_APPS: "${{ github.event_name == 'workflow_dispatch' && inputs.hyfy_apps == false && '0' || '1' }}"`，将 `luci-app-zx279133-hw` 作为本地 `src-link hyfy` feed 纳入源码编译并开启 `CONFIG_PACKAGE_luci-app-zx279133-hw=y`，在 `99-g7716v6-hyfy-defaults` 中同时设置 `system.@system[0].hostname='G7716V6-Hyfy'` 与 `maofan.main.brand_title='G7716V6-Hyfy'`，并扩充 verify 检查 MaoFan 主页与硬件信息页。run7（`52710600497`）确认 `HYFY_APPS: 1`，但在 overlay 阶段因 `base-files/usr/bin` 不存在而失败；commit `f7f68d8` 补 `mkdir -p -- "$OVERLAY/usr/bin"` 并把 `packages/**` 加入 push paths。

**当前交付构建（run `52711269515` / commit `65f6eee`，2026-12-30 08:24Z→09:49Z，约 86 min，success）**：
- 固件 `immortalwrt-hyfy-25.12-snapshot-r0-770b9f0-zte-zx279133-zte_g7716v6-squashfs-sysupgrade.bin`，**58,419,486 B**，sha256 `117a827985bdc80cb9403b00562f2fca521330ce5cead252ea95ea597e2b051d`（与 `SHA256SUMS` 一致）；另产出 `*-initramfs.itb`。
- `HYFY_APPS: 1`；`.config` 中 `CONFIG_IMAGEOPT=y`、`CONFIG_VERSIONOPT=y`、`CONFIG_VERSION_DIST="immortalwrt-Hyfy"`、`CONFIG_PACKAGE_luci-app-zx279133-hw=y` 全在，`prplmesh*` / `zmesh-backhaul` 均未启用。
- DTB `image-zx279133-zte-g7716v6.dtb`（24,394 B），FIT、内核 `7.3.10`、`/etc/openwrt_release` `DISTRIB_ID='immortalwrt-Hyfy'`、metadata `"dist":"immortalwrt-Hyfy"` 均一致。
- 28 项 rootfs 校验全 `ok`：run6 的 17 项 + 硬件信息页（`usr/share/luci/menu.d/luci-app-zx279133-hw.json`、`usr/share/rpcd/ucode/zx279133-hw.uc`、`www/luci-static/resources/view/zx279133-hw/status.js`，构建日志显示 `luci-app-zx279133-hw (1.1.0-r1)` 与 `luci-i18n-zx279133-hw-zh-cn` 已安装）+ Hyfy overlay（`usr/bin/mihomo`、`usr/bin/maofan-stun`、`etc/init.d/hyfy-mihomo`、`usr/share/mihomo/ui/index.html`、`www/luci-static/maofan`、`www/luci-static/resources/view/maofan/overview.js`、`usr/share/luci/menu.d/zzz-luci-app-maofan.json`、`etc/uci-defaults/99-g7716v6-hyfy-defaults`）。
- 默认品牌：`99-g7716v6-hyfy-defaults` 同时设 `system.@system[0].hostname='G7716V6-Hyfy'` 与 `maofan.main.brand_title='G7716V6-Hyfy'`，并把 `luci.main.mediaurlbase` 设为 `/luci-static/maofan`；MaoFan 主题注册 `luci.themes.Maofan=/luci-static/maofan`。因此左上角不再显示 `ZWRT`，MaoFan「主页」与硬件信息页均恢复。

## 源码级 XXMesh 准备（不等同于固件已集成）

固定三个提交：ZWRT `770b9f0`、xxmesh `dfa7abb`、xxmesh-agent `a5181cd`。在干净的 ZWRT checkout 上运行：

```bash
python prepare-g7716v6-xxmesh.py <zwrt-checkout> <xxmesh-checkout> <xxmesh-agent-checkout>
```

- 仅替换 `package/fxfall/zmesh`、`package/fxfall/zmesh-agent` 两个同名包目录，原包移至 `.hyfy-original-packages/`，写入 `sources.json`。
- 保留上游 `zmesh-agent.init` 原样（控制器/agent 互斥与 prplMesh 让出逻辑已在上游实现），仅在 `zmesh.config` 追加 `auto_adopt_fttr '0'`。
- 与 ZWRT 内置版的差异：固定 XXMesh 不含 RoomPON 模块与 LuCI 页面，`zmesh-backhaul` 也不属于该版本；不能承诺原厂 TYFCA1 的完整管理/配网兼容。

## 板级文件（候选，尚未进构建）

`board/` 下是本项目自己的 G7716V6 板级输入，派生自上游 `fxfall/ZWRT@ab0cf14f`，**唯一结构性改写是 `&spifc` 分区表**：

| 文件 | 内容 |
|---|---|
| `board/zx279133-zte-g7716v6.dts` | 目标路径 `target/linux/zte/files/arch/arm64/boot/dts/zte/`。1 GiB memory、15 LED/3 key、`i2c-fttr-bob`(gpio0 9/10)、`&ssp0` 下 `zte,zx279201`（`zte,miniolt-enable` + `zte,fttr-i2c` + `zte,fttr-bob = "ux3326s"`）、`&nppt` companion-miniolt/fttr、`&pon_port reset-gpios = <&zx279201 6>`（GN28L97）、`&pcie0` 三项 Wi-Fi GPIO、WOE 关闭。分区保留 allkmods 布局：`middle` **不带**只读、`kernel1` 48 MiB@`0x1700000` 只读、`kernel2` 185 MiB UBI@`0x4700000` |
| `board/zte_g7716v6.mk` | 目标路径 `target/linux/zte/image/boards/community/`。继承 `Device/zte-xgpon-onu-nand-ubi`，`KERNEL_SIZE := 16384k`，`DEVICE_PACKAGES` 为 FTTR 三包（`kmod-zte-zx279201`、`zte-fttrd`、`luci-app-zte-fttr`）+ `kmod-ath12k`/`ath12k-firmware-qcn9274`/`wpad-openssl` + XXMesh 五包，**不展开** `$(ZTE_WIFI_MESH_PACKAGES)` |

```bash
python check-g7716v6-board.py                 # 静态核查 DTS/.mk 与锁定树 dtsi、参考 DTB
python apply-g7716v6-board.py <zwrt-checkout> # 复制进固定 checkout（HEAD 须为 770b9f0；--force 会留 .hyfy-bak）
```

- `check-g7716v6-board.py` 用 `--layout {allkmods,gwrt}` 切换期望分区表；当前默认 `allkmods`，同时交叉比对 `.inspect/g7716v6-allkmods-dtb.clean.txt` 的逐分区 label/offset/size/只读/ubi。
- `check-g7716v6-fttr-frontend.py` 检查锁定树 `package/zte/luci-app-zte-fttr` 不依赖 ZWRT 自家 `luci.zmesh`：全包只有 `api.js` 一处 `luci.zmesh.get_dashboard`（仅用于补全从光猫名称/地址），且包在 `L.resolveDefault(..., null)` 里，对象不存在时返回 null 继续渲染；rpcd ucode 不碰 zmesh、方法表与 ACL/api.js 一致、三个菜单视图文件齐全。
- `patch-g7716v6-fttr.py <pkg-dir>` 在构建时给锁定树的 `luci-app-zte-fttr` 打显示补丁（幂等，锚点失配即退出）：`api.js` 增加 `oltTxTone/oltTxLabel/oltTxRange`（-3 ~ +2 dBm 内 `ok`、-6~-3 或 +2~+5 `warn`、更远 `err`、-40 dBm 哨兵 `muted`），概览页“下行 1490nm 激光器”卡与光模块页“1490nm 连续发光功率”卡加范围徽章与“标称 -3 ~ +2 dBm”副行，光模块页注明 `OLT 突发收光 (0x03022d)` 是 `ux3326_sample_burst_rssi_dbm()` 固定 -40 dBm 的占位采样（前端按无效值显示 `--`）。不改硬件行为、不加 rpcd 方法/ACL/菜单。
- **该 DTS 已由真实全量源码构建验证**：`dtc` 编译出 `image-zx279133-zte-g7716v6.dtb`（24,394 B）并进入 FIT `config-1`（run `52683436501`）；但 FTTR 板级接线仍以代码/上游参考为依据，未经示波器或实机确认。

### 下行 BoB 是 UX3326S（`zte,fttr-bob`，源自原厂备份取证）

- 对原厂 11 分区只读备份做 JFFS2 解析：`usercfg`（mtd4）里的 `bob_ux3326s.bin` 两段重组后正好 **5744 B**，尾部 CRC32 LE `0x3e002003` 与内容一致，文件头含 `ZTE_GSPON_OLT_RA` / `UX3326S` / `20251108X`；`parameter tags`（mtd2）有同名 dirent 但只存了前 4096 B 段。整机没有 1344 B 的 `bob_ux3326.bin`，也没有 `UX3326.ini` 文本表。
- `zte-fttrd` 的 `ux3326_detect_chip()` 读 DT `zte,fttr-bob`：**缺失或 `"ux3326"` 都按 UX3326 处理**（找 1344 B 校准，本机不存在，最后落到 rootfs 的 OEM 通用 `UX3326.ini` 默认值）；只有 `"ux3326s"` 才走 UX3326S 驱动、5744 B 校准与 `mtd_parts`（含 `usercfg`、`parameter tags`）挂载查找。
- 因此 DTS 的 `zx279201` 节点显式写入 `zte,fttr-bob = "ux3326s";`（与锁定树 G7606V6、G100S 写法一致）；`check-g7716v6-board.py` 强制该属性**恰好声明一次且值为 `ux3326s`**。`ux3326-reset-gpios` 仍禁止声明（ZX279201 GPIO6 在这块板子上是上行 GN28L97 的复位）。

### 激光安全（若 `zte-fttrd` 异常退出）

- 用户态：`uloop` 的 SIGTERM/SIGINT 处理让 `uloop_run()` 正常返回，主进程随后无条件 `zx201_olt_set_laser(false)` + `ZX201_REG_GPIO_OUT = 0` + 清 `fttr_onu_mask`；init 脚本 `stop_service` 先发 `ubus zte.fttr action '{"cmd":"laser_off"}'`，再 `quiesce_hw()`（必要时 `--stop-hw`，并把 `miniolt_power`、`fttr_enable` 归零）。
- 内核兜底：`zte-fttrd` 每 1 s 通过 ioctl 续期内核 **TX 安全租约（5000 ms）**；进程被 `SIGKILL`/卡死后租约过期，**内核自行关断 1490 nm**，daemon 若还活着会记录 `laser_forced_off` 并丢弃 ONU 再重锁重亮。该兜底能力取决于 `kmod-zte-zx279201` 是否实现租约 ioctl——锁定树只有 `zte-fttrd` 侧代码、没有该内核驱动源码，**是否生效须在装好后的机器上看 `ubus call zte.fttr status` 的 `laser_guard` / `laser_guard_error` 字段确认**；若为 `unsupported`，则只剩用户态关断这一层。

## 当前边界（重要）

- 全量构建流水线已在 Actions 上成功跑完（当前交付 run `52711269515` / `65f6eee`，28 项 rootfs 校验全过，含 MaoFan 主页、硬件信息页与 Hyfy overlay），但这只证明**源码可编译、包与元数据齐备**；**尚未刷机、未 RAM-boot 验收**，FTTR/激光/硬件的实际行为须上机确认。
- 分区布局仍需你最终裁决：候选默认走 allkmods（`kernel1 48 MiB` 只读 + `kernel2 185 MiB` UBI）；上游用 `kernel 16 MiB + ubi 217 MiB` 并声称已把 `zwrt-uboot` 刷进 `mtd0`。**未获授权，不动 U-Boot、不重建 UBI。**
- 实际升级入口已加硬性写锁：`zte_g7716v6_do_upgrade()` 直接返回失败，须先完成 RAM 启动验收后才解除。不要手动重建 UBI 或改写分区表。
- **更正**：上游 `luci-app-zte-fttr` 与 ZWRT `luci.zmesh` 的耦合只有一处可选调用（`get_dashboard`，用于补全 ONU 名称/IP），已用 `L.resolveDefault` 降级；固定树中不存在 `topology_store` 之类 RPC。因此 FTTR 页面在 XXMesh 构建下可独立加载，但「从光猫显示为 Mesh 节点名称/地址」这一增强项会缺失；此结论来自静态检查，尚未在浏览器实测。

## 测试

| 文件 | 覆盖 | 性质 |
|---|---|---|
| `test-g7716v6-xxmesh.py` | 11 项：真实上游 `zmesh-agent.init` 在 mock 的 uci/pidof/procd 下的启动分支 | 主机 Bash/mock，非 ash/procd 实机 |
| `test-g7716v6-platform.py` | 16 项：升级镜像检查与写锁分支 | 主机回归 |
| `test-g7716v6-mesh-selection.py` | 13 项：`.config` 与板级 `.mk` 的 XXMesh 选择/排除检查 | 主机回归 |
| `test-g7716v6-board.py` | 24 项：候选 DTS 分区/引脚/LED/key/标签引用/`zte,fttr-bob` 取值与唯一性的变异测试 + `.mk` 包清单/模板/平台同步 + 参考 DTB dump 解析 | 主机回归，不含 dtc 编译 |
| `test-g7716v6-fttr-frontend.py` | 8 项：FTTR 前端对 `luci.zmesh` 解耦、ACL/ucode/菜单一致性的变异测试（在临时副本上改） | 主机静态，非浏览器实测 |
| `test-g7716v6-fttr-hints.py` | 3 项：`patch-g7716v6-fttr.py` 的施加/幂等/锚点失配、以及 `oltTxTone/oltTxLabel/oltTxRange` 的 node 实算 | 主机回归（需上游包夹具） |

合计 75 项。`test-g7716v6-xxmesh.py` 需先 `XXMESH_AGENT_SOURCE=<xxmesh-agent checkout>`（固定 `a5181cd`）。

`check-g7716v6-mesh-selection.py <build/.config> [--board-mk <board.mk>]`：要求 `zmeshd`、`zmeshd-ir`、`zmesh-ctl`、`zmesh-agent`、`luci-app-zmesh` 全部 `=y`，拒绝任何 `prplmesh*`、`zmesh-backhaul`、`$(ZTE_WIFI_MESH_PACKAGES)` 及固定树未定义的 `zmesh*` 包名。
