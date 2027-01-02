#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Build G7716V6 Hyfy on top of the pinned zte_g7716v6-allkmods-sysupgrade.bin.
# The kernel FIT (DTB + drivers) and sysupgrade CONTROL are kept byte-identical;
# only the squashfs rootfs is extended with Hyfy services.
#
# Pinned base: ImmortalWrt SNAPSHOT r44179-6e7296e07c, kernel 6.18.66~8e5bc642.
# That base already carries the three things this update is about, and we only
# gate them so a regression cannot slip through:
#   * 2.5G fix      - lan1 stays a SoC 2500base-x xMAC port (np-port 5, mac-id 0,
#                     miniolt-tpid 0x0703) with phy_2p5g on mdio1 as a C22 PHY;
#   * PON operators - new airoha-pond 0.3.0 (CTC LOID / IEEE 802.3ah split) and
#                     luci-app-pon with OMCI + EPON per-operator sections;
#   * IPTV          - luci-app-iptv + udpxy + omcproxy + igmpproxy, shipped off.
set -euo pipefail
[ "$#" -eq 1 ] || { echo "Usage: $0 <workdir>" >&2; exit 2; }
HERE="$(cd -- "$(dirname -- "$0")" && pwd)"
WORK="$(realpath -m -- "$1")"

for cmd in unsquashfs mksquashfs tar sha256sum chroot; do
  command -v "$cmd" >/dev/null || { echo "Missing tool: $cmd" >&2; exit 1; }
done
[ -x /usr/bin/qemu-aarch64-static ] || { echo "Missing /usr/bin/qemu-aarch64-static" >&2; exit 1; }

BASE="$HERE/base/zte_g7716v6-allkmods-sysupgrade.bin"
[ -f "$BASE" ] || { echo "Missing base image: $BASE" >&2; exit 1; }
if [ -f "$HERE/base/BASE.sha256" ]; then
  (cd "$HERE/base" && sha256sum -c BASE.sha256)
fi

# Never erase a caller-supplied directory. Require a fresh build workspace.
[ "$WORK" != / ] && [ "$WORK" != "$HERE" ] || {
  echo "Unsafe build directory: $WORK" >&2; exit 1;
}
if [ -e "$WORK" ]; then
  [ -d "$WORK" ] && [ ! -L "$WORK" ] || {
    echo "Build path must be a real directory: $WORK" >&2; exit 1;
  }
  [ -z "$(find "$WORK" -mindepth 1 -maxdepth 1 -print -quit)" ] || {
    echo "Refusing non-empty build directory: $WORK" >&2; exit 1;
  }
fi
mkdir -p -- "$WORK"
tar -xf "$BASE" -C "$WORK"
TDIR="$WORK/sysupgrade-zte_g7716v6"
[ -f "$TDIR/CONTROL" ] && [ -f "$TDIR/kernel" ] && [ -f "$TDIR/root" ] || {
  echo "Unexpected base sysupgrade layout" >&2; exit 1;
}
grep -q 'BOARD=zte_g7716v6' "$TDIR/CONTROL" || { echo "Wrong board in CONTROL" >&2; exit 1; }

ROOTFS="$WORK/rootfs"
unsquashfs -q -d "$ROOTFS" "$TDIR/root"
[ -x "$ROOTFS/usr/bin/apk" ] || { echo "Base rootfs has no apk" >&2; exit 1; }

# Target-architecture emulation so apk runs its own post-install scripts natively.
install -m 0755 /usr/bin/qemu-aarch64-static "$ROOTFS/usr/bin/qemu-aarch64-static"
rm -f "$ROOTFS/etc/resolv.conf"
cp /etc/resolv.conf "$ROOTFS/etc/resolv.conf"

apk_chroot() {
  chroot "$ROOTFS" /usr/bin/qemu-aarch64-static /usr/bin/apk --no-cache "$@"
}

# Re-create the base image's package database state if needed, then install
# additional userspace services from the ImmortalWrt snapshot feeds.
REQUIRED_PKGS=(
  samba4-server luci-app-samba4 luci-i18n-samba4-zh-cn
  autosamba block-mount
  luci-app-ttyd luci-i18n-ttyd-zh-cn
  htop nano tcpdump bash curl
  igmpproxy udpxy omcproxy
  luci-app-iptv luci-i18n-iptv-zh-cn
  luci-app-udpxy luci-i18n-udpxy-zh-cn
  luci-app-omcproxy luci-i18n-omcproxy-zh-cn
  luci-app-package-manager
)
OPTIONAL_PKGS=(
  luci-app-diskman luci-i18n-diskman-zh-cn
  coreutils-timeout shadow
  luci-i18n-ttyd-zh-cn
)
apk_chroot update

# Toolchain runtime packages are in target feeds, not the generic base feed.
# Install only the pinned same-architecture userspace library; never add a
# foreign target repository (which could replace kernel modules or libc).
mkdir -p "$ROOTFS/hyfy-runtime"
cp "$HERE"/packages/runtime/*.apk "$ROOTFS/hyfy-runtime/"
runtime_pkgs=()
for p in "$ROOTFS"/hyfy-runtime/*.apk; do runtime_pkgs+=("${p#"$ROOTFS"}"); done
apk_chroot add --allow-untrusted "${runtime_pkgs[@]}"
rm -rf "$ROOTFS/hyfy-runtime"
# Keep installed kernel packages pinned: userspace additions must not replace them.
cp "$ROOTFS/lib/apk/db/installed" "$WORK/apk-installed.before"

for p in "${REQUIRED_PKGS[@]}"; do
  echo "[apk] required: $p"
  apk_chroot add "$p" || { echo "FAILED to install required package: $p" >&2; exit 1; }
done
for p in "${OPTIONAL_PKGS[@]}"; do
  echo "[apk] optional: $p"
  apk_chroot add "$p" || echo "WARN: optional package unavailable: $p" >&2
done

# XXMesh (xxxpush/xxmesh 1.1.0-r10 + xxmesh-agent 1.2.0-r8, snapshot aarch64_cortex-a53)
mkdir -p "$ROOTFS/hyfy-pkgs/xxmesh"
cp "$HERE"/packages/xxmesh/*.apk "$ROOTFS/hyfy-pkgs/xxmesh/"
echo "[apk] installing XXMesh local packages"
xxmesh_pkgs=()
for p in "$ROOTFS"/hyfy-pkgs/xxmesh/*.apk; do xxmesh_pkgs+=("${p#"$ROOTFS"}"); done
apk_chroot add --allow-untrusted "${xxmesh_pkgs[@]}" || {
  echo "FAILED to install XXMesh packages" >&2; exit 1;
}
rm -rf -- "$ROOTFS/hyfy-pkgs"

# MaoFan theme (v1.3.4 release IPKs are gzip tar archives; maofan-stun is static aarch64)
for ipk in "$HERE"/packages/maofan/*.ipk; do
  name="$(basename "$ipk")"
  tmp="$WORK/ipk-$name"
  rm -rf -- "$tmp"; mkdir -p -- "$tmp"
  tar -xzf "$ipk" -C "$tmp"
  [ -f "$tmp/data.tar.gz" ] || { echo "Bad IPK: $name" >&2; exit 1; }
  tar -xzf "$tmp/data.tar.gz" -C "$ROOTFS"
  echo "[ipk] installed $name"
done
install -m 0755 "$HERE/packages/maofan/maofan-stun-linux-arm64" "$ROOTFS/usr/bin/maofan-stun"

# Pinned static mihomo and offline dashboard. No runtime UI download needed.
gzip -dc "$HERE/packages/mihomo/mihomo-linux-arm64-v1.19.36.gz" > "$ROOTFS/usr/bin/mihomo"
chmod 0755 "$ROOTFS/usr/bin/mihomo"
mkdir -p "$ROOTFS/usr/share/mihomo/ui"
tar -xzf "$HERE/packages/mihomo/metacubexd-a05df2b.tar.gz" --strip-components=1 -C "$ROOTFS/usr/share/mihomo/ui"
[ -s "$ROOTFS/usr/share/mihomo/ui/index.html" ]
chroot "$ROOTFS" /usr/bin/qemu-aarch64-static /usr/bin/mihomo -v
# Verify that ICU and Samba really load against the pinned userspace runtime.
chroot "$ROOTFS" /usr/bin/qemu-aarch64-static /usr/sbin/smbd -V

# Hyfy rootfs overlay (defaults, scripts, configs)
cp -a "$HERE/files/." "$ROOTFS/"
find "$ROOTFS/etc/uci-defaults" "$ROOTFS/etc/init.d" -type f 2>/dev/null | while read -r s; do
  case "$s" in *99-g7716v6-hyfy-defaults|*hyfy-wifi-defaults|*hyfy-mihomo) chmod 0755 "$s";; esac
done

chmod 0755 "$ROOTFS/usr/libexec/hyfy-mihomo"
ln -sf ../init.d/hyfy-mihomo "$ROOTFS/etc/rc.d/S99hyfy-mihomo"

# Default to MaoFan theme and Chinese UI
if [ -f "$ROOTFS/etc/config/luci" ]; then
  sed -i "s|option mediaurlbase '/luci-static/bootstrap'|option mediaurlbase '/luci-static/maofan'|" "$ROOTFS/etc/config/luci"
  sed -i "s|option lang 'auto'|option lang 'zh_cn'|" "$ROOTFS/etc/config/luci"
fi

# Drop the base image's private "hyfy" package feed. That directory is not
# published on any public mirror (mirrors.vsean.net -> mirror.nju.edu.cn, and
# downloads.immortalwrt.org both return 404 for .../aarch64_cortex-a53/hyfy/),
# so `apk update` in LuCI fails with "wget: exited with error 8" and
# "1 unavailable, 0 stale" even though the other feeds load fine. Only the
# dead feed line is removed; the remaining feeds stay untouched.
for f in "$ROOTFS/etc/apk/repositories.d/distfeeds.list" "$ROOTFS/etc/apk/repositories.d/distfeeds.list.bak"; do
  [ -f "$f" ] || continue
  sed -i '/\/hyfy\/packages\.adb[[:space:]]*$/d' "$f"
done
if [ -f "$ROOTFS/etc/apk/repositories.d/distfeeds.list" ]; then
  if grep -q '/hyfy/packages\.adb' "$ROOTFS/etc/apk/repositories.d/distfeeds.list"; then
    echo "Dead hyfy package feed still present in distfeeds.list" >&2
    exit 1
  fi
  grep -q '/base/packages\.adb' "$ROOTFS/etc/apk/repositories.d/distfeeds.list"
fi

# Stamp actual userspace identity, not just hostname or output filename.
# Keep release version, revision, target, architecture and kernel ABI unchanged.
python3 - "$ROOTFS" <<'PY'
import re
import sys
from pathlib import Path
root = Path(sys.argv[1])
identity = 'immortalwrt-Hyfy'
release = root / 'etc/openwrt_release'
text = release.read_text(encoding='utf-8')
if len(re.findall(r'^DISTRIB_ID=', text, re.M)) != 1:
    raise SystemExit('Expected one DISTRIB_ID in openwrt_release')
text = re.sub(r'^DISTRIB_ID=.*$', "DISTRIB_ID='" + identity + "'", text, flags=re.M)
text = re.sub(r"^(DISTRIB_DESCRIPTION=)(['\"]?)(.*)$",
              lambda m: m[1] + m[2] + re.sub(r'^ImmortalWrt\b', identity, m[3]),
              text, flags=re.M)
release.write_text(text, encoding='utf-8')
osrelease = root / 'etc/os-release'
# /etc/os-release may point to /usr/lib/os-release inside the target root.
if osrelease.is_symlink():
    target = osrelease.readlink()
    osrelease = (root / str(target).lstrip('/')) if target.is_absolute() else osrelease.parent / target
    osrelease = osrelease.resolve()
    if not osrelease.is_relative_to(root.resolve()):
        raise SystemExit('os-release symlink escapes target root')
if not osrelease.is_file():
    raise SystemExit('Missing os-release identity file')
text = osrelease.read_text(encoding='utf-8')
for key, value in (('NAME', identity), ('ID', 'immortalwrt-hyfy')):
    if len(re.findall(r'^' + key + '=', text, re.M)) != 1:
        raise SystemExit('Expected one ' + key + ' in os-release')
    text = re.sub(r'^' + key + '=.*$', key + '="' + value + '"', text, flags=re.M)
text = re.sub(r'^(PRETTY_NAME=)([\'\"]?)(.*)$',
              lambda m: m[1] + m[2] + re.sub(r'^ImmortalWrt\b', identity, m[3]),
              text, flags=re.M)
# rpcd's `system board` (and therefore LuCI's "Firmware Version" / MaoFan brand)
# takes release.description from OPENWRT_RELEASE here, not from
# DISTRIB_DESCRIPTION in /etc/openwrt_release. Leaving it as "ImmortalWrt ..."
# makes LuCI show the bare upstream name even though DISTRIB_ID is patched.
if len(re.findall(r'^OPENWRT_RELEASE=', text, re.M)) != 1:
    raise SystemExit('Expected one OPENWRT_RELEASE in os-release')
text = re.sub(r'^(OPENWRT_RELEASE=)([\'\"]?)(.*)$',
              lambda m: m[1] + m[2] + re.sub(r'^ImmortalWrt\b', identity, m[3]),
              text, flags=re.M)
osrelease.write_text(text, encoding='utf-8')
banner = root / 'etc/banner'
if banner.is_file():
    banner.write_text(banner.read_text(encoding='utf-8').replace('ImmortalWrt', identity), encoding='utf-8')
assert "DISTRIB_ID='immortalwrt-Hyfy'" in release.read_text(encoding='utf-8')
assert 'NAME="immortalwrt-Hyfy"' in osrelease.read_text(encoding='utf-8')
print('Userspace identity stamped; version/revision/target retained')
PY

# Gate the three update items (2.5G DTB, PON operator split, IPTV stack) plus
# the Hyfy identity/XXMesh/MaoFan layer before anything is repacked.
echo "[verify] rootfs + kernel FIT gate"
python3 "$HERE/verify-g7716v6-hyfy.py" "$ROOTFS" "$TDIR/kernel"

# Clean up before repacking
rm -f "$ROOTFS/usr/bin/qemu-aarch64-static" "$ROOTFS/etc/resolv.conf"
ln -s /tmp/resolv.conf.d/resolv.conf.auto "$ROOTFS/etc/resolv.conf"
rm -rf "$ROOTFS/var/cache/apk" "$ROOTFS/tmp"/*
mkdir -p "$ROOTFS/tmp"

# Refuse changes to the installed kernel/module package set.
python3 - "$WORK/apk-installed.before" "$ROOTFS/lib/apk/db/installed" <<'PY'
import sys
from pathlib import Path
def modules(p):
    result = {}
    for stanza in Path(p).read_text().split('\n\n'):
        f = dict(line.split(':', 1) for line in stanza.splitlines() if ':' in line)
        name = f.get('P', '')
        if name == 'kernel' or name.startswith('kmod-'):
            result[name] = (f.get('V'), f.get('C'))
    return result
assert modules(sys.argv[1]) == modules(sys.argv[2]), 'Kernel/module packages changed'
PY
# Repack squashfs (same compression/block size as the base image)
NEWROOT="$WORK/root.new"
mksquashfs "$ROOTFS" "$NEWROOT" -comp xz -b 262144 -noappend -no-xattrs >/dev/null
mv -f "$NEWROOT" "$TDIR/root"

# TAR must stay uncompressed (BootWeb expects the raw sysupgrade tar)
OUT="$HERE/output"
mkdir -p "$OUT"
IMG="$OUT/immortalwrt-Hyfy-zte_zx279133-zte_g7716v6-squashfs-sysupgrade.bin"
rm -f "$IMG"
tar -cf "$IMG" -C "$WORK" sysupgrade-zte_g7716v6

# `tar -cf` writes a fresh archive and drops the fwtool metadata trailer that the
# pinned base image carries after its tar end. r44179 platform.sh sets
# REQUIRE_IMAGE_METADATA=1, so fwtool_check_image() would reject a repacked image
# without it ("Image metadata not present"). Copy the base trailer verbatim
# (8 zero pad bytes + metadata JSON + "\nFWx0" + 12-byte trailer whose big-endian
# size field counts the whole block) so that supported_devices, compat_version
# and the trailer checksum stay exactly as the upstream build wrote them.
python3 - "$BASE" "$IMG" <<'PY'
import json
import sys
from pathlib import Path

base = Path(sys.argv[1]).read_bytes()
img_path = Path(sys.argv[2])
img = img_path.read_bytes()

magic_at = base.rfind(b'\nFWx0')
if magic_at < 0:
    raise SystemExit('Base image has no fwtool metadata trailer')
version_at = base.rfind(b'metadata_version', 0, magic_at)
start = base.rfind(b'{', 0, version_at) if version_at > 0 else -1
if start < 8:
    raise SystemExit('Base fwtool metadata block not found')
# The trailer size field (last 2 bytes, big-endian) spans the zero pad too.
block = base[start - 8:]
json_part = block.split(b'\nFWx0', 1)[0].lstrip(b'\x00')
meta = json.loads(json_part.decode('utf-8'))
if 'zte,g7716v6' not in meta.get('supported_devices', []):
    raise SystemExit('Base metadata does not list zte,g7716v6: %r' % (meta.get('supported_devices'),))
if meta.get('compat_version') != '1.0':
    raise SystemExit('Unexpected compat_version in base metadata: %r' % (meta.get('compat_version'),))
if base[start - 8:start] != b'\x00' * 8:
    raise SystemExit('Base metadata is not preceded by 8 zero pad bytes')
if int.from_bytes(block[-2:], 'big') != len(block):
    raise SystemExit('Base trailer size field does not match metadata block length')
if len(img) % 512:
    raise SystemExit('Repacked tar is not 512-byte aligned: %d bytes' % len(img))
if b'metadata_version' in img[-1024:] or b'\nFWx0' in img[-32:]:
    raise SystemExit('Repacked image unexpectedly already carries fwtool metadata')

img_path.write_bytes(img + block)

out = img_path.read_bytes()
if len(out) != len(img) + len(block) or out[-len(block):] != block:
    raise SystemExit('Metadata block was not appended verbatim')
if out.rfind(b'\nFWx0') != len(out) - 17:
    raise SystemExit('Metadata trailer is not at EOF')
print('fwtool metadata restored: %d bytes, json=%d, supported_devices=%s, compat=%s'
      % (len(block), len(json_part), meta['supported_devices'], meta['compat_version']))
PY

(cd "$OUT" && sha256sum "$(basename "$IMG")" > "$(basename "$IMG").sha256")
echo "Built: $IMG ($(stat -c %s "$IMG") bytes)"
(cd "$OUT" && sha256sum -c "$(basename "$IMG").sha256")
