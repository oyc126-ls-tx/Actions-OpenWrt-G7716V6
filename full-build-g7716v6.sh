#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Full source build of immortalwrt-Hyfy for the ZTE ZXHN G7716V6 on the pinned
# ZWRT tree (fxfall/ZWRT 7881a42bb6e7, Linux 7.3 / ZX279133).
#
# Scope (unchanged boundaries):
#   * source preparation + compilation only: no flashing, no U-Boot work, no
#     UBI rebuild, no device access;
#   * the sysupgrade entry injected by patch-g7716v6-platform.py stays locked
#     (zte_g7716v6_do_upgrade() returns 1 until RAM-boot acceptance);
#   * XXMesh stays the pinned xxxpush/xxmesh + xxmesh-agent selection, never
#     prplMesh / zmesh-backhaul.
#
# Usage: full-build-g7716v6.sh <workdir>
#
# Environment:
#   JOBS       parallel make jobs                       (default: nproc)
#   DL_CACHE   shared download cache, symlinked to dl/   (optional)
#   ALL_KMODS  1 = also set CONFIG_ALL_KMODS=y           (default: 0)
#   HYFY_APPS  0 = skip the maofan/mihomo rootfs overlay (default: 1)
#
# The work directory must be empty or absent; nothing outside it and this
# script's own repository checkout is written, except nothing at all.
set -euo pipefail

usage() {
  cat >&2 <<'EOF'
Full source build of immortalwrt-Hyfy for the ZTE ZXHN G7716V6 (pinned ZWRT).

Source only: no flashing, no U-Boot work, no UBI rebuild, no device access.
The sysupgrade entry stays locked (zte_g7716v6_do_upgrade() returns 1).

Usage: full-build-g7716v6.sh <workdir>

Env: JOBS (nproc) | DL_CACHE (optional) | ALL_KMODS=1 | HYFY_APPS=0
EOF
}

[ "$#" -eq 1 ] || { usage; exit 2; }
HERE="$(cd -- "$(dirname -- "$0")" && pwd)"
WORK="$(realpath -m -- "$1")"

ZWRT_REPO="${ZWRT_REPO:-https://github.com/fxfall/ZWRT.git}"
ZWRT_SHA="${ZWRT_SHA:-7881a42bb6e71e46e6e44636008aa8ec60dc94bf}"
XXMESH_REPO="${XXMESH_REPO:-https://github.com/xxxpush/xxmesh.git}"
XXMESH_SHA="${XXMESH_SHA:-dfa7abb8bd021463d7dbf68a1e1638ce18e42a71}"
AGENT_REPO="${AGENT_REPO:-https://github.com/xxxpush/xxmesh-agent.git}"
AGENT_SHA="${AGENT_SHA:-a5181cd4c22c9b7c99aff51b7a6cb4f208ca4377}"
JOBS="${JOBS:-$(nproc)}"
ALL_KMODS="${ALL_KMODS:-0}"
HYFY_APPS="${HYFY_APPS:-1}"

Z="$WORK/src/zwrt"
X="$WORK/src/xxmesh"
A="$WORK/src/xxmesh-agent"
OUT="$WORK/out"
CHK="$WORK/verify"

log() { printf '\n=== %s\n' "$*"; }
die() { printf 'FATAL: %s\n' "$*" >&2; exit 1; }
need_tool() { command -v "$1" >/dev/null 2>&1 || die "missing host tool: $1"; }

for tool in git python3 tar gzip sha256sum realpath find unsquashfs sh; do
  need_tool "$tool"
done

# Never wipe a caller-supplied tree, and never build inside this repository.
[ "$WORK" != "/" ] && [ "$WORK" != "$HERE" ] || die "unsafe build directory: $WORK"
case "$WORK/" in
  "$HERE"/*) die "build directory must live outside the repository: $WORK" ;;
esac
if [ -e "$WORK" ]; then
  [ -d "$WORK" ] && [ ! -L "$WORK" ] || die "build path must be a real directory: $WORK"
  [ -z "$(find "$WORK" -mindepth 1 -maxdepth 1 -print -quit)" ] ||
    die "refusing non-empty build directory: $WORK"
fi
mkdir -p -- "$WORK" "$WORK/src" "$OUT"

log "host"
printf 'bash %s\n' "${BASH_VERSION}"
printf 'jobs %s\n' "$JOBS"
printf 'work %s\n' "$WORK"
df -h --output=avail "$WORK" | tail -n1 | awk '{printf "free %s KiB\n", $1}'

# ---------------------------------------------------------------------------
# pinned sources
# ---------------------------------------------------------------------------
fetch_pinned() {
  local name="$1" url="$2" sha="$3" dir="$4" head
  log "fetch $name @ ${sha:0:12}"
  mkdir -p -- "$dir"
  git -C "$dir" init -q
  git -C "$dir" remote add origin "$url"
  git -C "$dir" fetch -q --depth 1 origin "$sha"
  git -C "$dir" checkout -q --detach FETCH_HEAD
  head="$(git -C "$dir" rev-parse HEAD)"
  [ "$head" = "$sha" ] || die "$name: HEAD $head is not pinned $sha"
  [ -z "$(git -C "$dir" status --porcelain)" ] || die "$name: checkout is dirty"
  printf '%s %s\n' "$name" "$head"
}

fetch_pinned zwrt   "$ZWRT_REPO"   "$ZWRT_SHA"   "$Z"
fetch_pinned xxmesh "$XXMESH_REPO" "$XXMESH_SHA" "$X"
fetch_pinned agent  "$AGENT_REPO"  "$AGENT_SHA"  "$A"

if [ -n "${DL_CACHE:-}" ]; then
  mkdir -p -- "$DL_CACHE"
  rm -rf -- "$Z/dl"
  ln -sfn -- "$DL_CACHE" "$Z/dl"
  log "download cache symlinked: $Z/dl -> $DL_CACHE"
fi

# ---------------------------------------------------------------------------
# source preparation: packages first (prepare refuses a dirty checkout), then
# board files, then the guarded sysupgrade branch.
# ---------------------------------------------------------------------------
log "replace package/fxfall/{zmesh,zmesh-agent} with pinned XXMesh"
python3 "$HERE/prepare-g7716v6-xxmesh.py" "$Z" "$X" "$A"

log "install G7716V6 board DTS + device profile"
# ZWRT 7881a42 ships expanded G7716V6 board files of its own; the probe keeps
# the Hyfy-tested board definition so the pin delta stays the only variable
# (upstream originals are kept next to them as *.hyfy-bak by the installer).
python3 "$HERE/apply-g7716v6-board.py" "$Z" --force

# ZWRT's luci-app-zte-fttr prints the master gateway's 1490nm downstream TX
# power as a bare number, so a healthy reading such as -2.11 dBm reads like a
# fault. Annotate it at build time with its -3 .. +2 dBm window (display only).
log "annotate luci-app-zte-fttr 1490nm TX window hints"
python3 "$HERE/patch-g7716v6-fttr.py" "$Z/package/zte/luci-app-zte-fttr"

# Local LuCI package source that is not part of the pinned ZWRT tree.
# Register it as a src-link feed so `./scripts/feeds install -a` links it into
# package/feeds/hyfy/ and CONFIG_PACKAGE_luci-app-zx279133-hw survives defconfig.
log "register local luci-app-zx279133-hw feed"
mkdir -p -- "$Z/package/hyfy"
cp -a "$HERE/packages/luci-app-zx279133-hw" "$Z/package/hyfy/luci-app-zx279133-hw"
printf 'src-link hyfy %s\n' "$Z/package/hyfy" >> "$Z/feeds.conf.default"

# The feed above exists only so `feeds install -a` links luci-app-zx279133-hw.
# ZWRT's FeedSourcesAppendAPK writes one distfeeds.list line per enabled feed,
# so the local "hyfy" feed also becomes
#   https://downloads.immortalwrt.org/releases/25.12-SNAPSHOT/packages/
#   aarch64_cortex-a53/hyfy/packages.adb
# a directory no mirror publishes (404). apk then aborts with
# "wget: exited with error 8" / "1 unavailable" in LuCI -> Software, exactly
# the update error we saw on the running G7716V6. Keep the package, drop the
# dead repository URL from the generated list.
FEEDS_MK="$Z/include/feeds.mk"
[ -f "$FEEDS_MK" ] || die "missing include/feeds.mk in $Z"
log "keep the unpublished hyfy feed out of /etc/apk/repositories.d/distfeeds.list"
sed -i 's/\$(foreach feed,\$(FEEDS_AVAILABLE),/$(foreach feed,$(filter-out hyfy,$(FEEDS_AVAILABLE)),/' "$FEEDS_MK"
grep -qF 'foreach feed,$(filter-out hyfy,$(FEEDS_AVAILABLE))' "$FEEDS_MK" ||
  die "could not filter the hyfy feed out of FeedSourcesAppendAPK"

PLATFORM="$Z/target/linux/zte/base-files/lib/upgrade/platform.sh"
[ -f "$PLATFORM" ] || die "missing platform.sh in $Z"
log "patch platform.sh with the locked G7716V6 branch"
rm -f -- "$WORK/platform.guarded.sh"
python3 "$HERE/patch-g7716v6-platform.py" "$PLATFORM" --output "$WORK/platform.guarded.sh"
sh -n "$WORK/platform.guarded.sh" || die "patched platform.sh has a shell syntax error"
install -m 0644 -- "$WORK/platform.guarded.sh" "$PLATFORM"
grep -q 'zte_g7716v6_check_image() {' "$PLATFORM" || die "check_image branch not installed"
grep -q 'zte_g7716v6_do_upgrade() {' "$PLATFORM" || die "locked branch not installed"

# ---------------------------------------------------------------------------
# Hyfy userspace overlay (same content the incremental script copies into the
# rootfs: defaults, mihomo service, MaoFan theme, pinned mihomo + dashboard).
# target/linux/<board>/base-files is merged into the rootfs at build time.
# ---------------------------------------------------------------------------
if [ "$HYFY_APPS" = "1" ]; then
  log "stage Hyfy rootfs overlay"
  OVERLAY="$Z/target/linux/zte/base-files"
  [ -d "$OVERLAY" ] || die "missing target base-files dir: $OVERLAY"
  cp -a "$HERE/files/." "$OVERLAY/"
  chmod 0755 -- "$OVERLAY/etc/uci-defaults/99-g7716v6-hyfy-defaults" \
                "$OVERLAY/etc/init.d/hyfy-mihomo" \
                "$OVERLAY/usr/libexec/hyfy-mihomo"
  shopt -s nullglob
  ipks=("$HERE"/packages/maofan/*.ipk)
  shopt -u nullglob
  [ "${#ipks[@]}" -gt 0 ] || die "no MaoFan IPK found under packages/maofan"
  for ipk in "${ipks[@]}"; do
    name="$(basename "$ipk")"
    tmp="$WORK/ipk-$name"
    rm -rf -- "$tmp"
    mkdir -p -- "$tmp"
    tar -xzf "$ipk" -C "$tmp"
    [ -f "$tmp/data.tar.gz" ] || die "bad IPK (no data.tar.gz): $name"
    tar -xzf "$tmp/data.tar.gz" -C "$OVERLAY"
    rm -rf -- "$tmp"
    printf 'ipk %s\n' "$name"
  done
  mkdir -p -- "$OVERLAY/usr/bin"
  install -m 0755 -- "$HERE/packages/maofan/maofan-stun-linux-arm64" \
    "$OVERLAY/usr/bin/maofan-stun"
  gzip -dc "$HERE/packages/mihomo/mihomo-linux-arm64-v1.19.36.gz" > "$OVERLAY/usr/bin/mihomo"
  chmod 0755 -- "$OVERLAY/usr/bin/mihomo"
  mkdir -p -- "$OVERLAY/usr/share/mihomo/ui"
  tar -xzf "$HERE/packages/mihomo/metacubexd-a05df2b.tar.gz" \
    --strip-components=1 -C "$OVERLAY/usr/share/mihomo/ui"
  [ -s "$OVERLAY/usr/share/mihomo/ui/index.html" ] || die "metacubexd dashboard missing"
  test -x "$OVERLAY/usr/bin/mihomo"
else
  log "Hyfy userspace overlay skipped (HYFY_APPS=0)"
fi

# ---------------------------------------------------------------------------
# feeds (pinned in feeds.conf.default with ^<sha>)
# ---------------------------------------------------------------------------
log "feeds update + install"
( cd "$Z" && ./scripts/feeds update -a >/dev/null && ./scripts/feeds install -a >/dev/null )
printf 'feeds installed\n'

# ---------------------------------------------------------------------------
# .config seed: three target lines + identity + the pinned package set.
# `make defconfig` then fills every dependency.
# ---------------------------------------------------------------------------
log "write .config seed"
cat > "$Z/.config" <<'EOF'
# --- target / device (three-line seed, same shape upstream CI verifies) ---
CONFIG_TARGET_zte=y
CONFIG_TARGET_zte_zx279133=y
CONFIG_TARGET_zte_zx279133_DEVICE_zte_g7716v6=y

# --- real distribution identity: openwrt_release, os-release, image names --
# IMAGEOPT is emitted by scripts/package-metadata.pl (default n) and gates
# `menuconfig VERSIONOPT` in package/base-files/image-config.in (default n);
# VERSION_DIST/VERSION_NUMBER/VERSION_MANUFACTURER live under `if VERSIONOPT`.
# All three must be set explicitly or defconfig drops VERSION_DIST.
CONFIG_IMAGEOPT=y
CONFIG_VERSIONOPT=y
CONFIG_VERSION_DIST="immortalwrt-Hyfy"
CONFIG_VERSION_MANUFACTURER="Hyfy"
CONFIG_VERSION_NUMBER="25.12-SNAPSHOT"

# --- ZX279201 companion switch + FTTR downlink ----------------------------
CONFIG_PACKAGE_kmod-zte-zx279201=y
CONFIG_PACKAGE_zte-fttrd=y
CONFIG_PACKAGE_luci-app-zte-fttr=y

# --- GPON uplink (ZWRT 7881a42 unified NNP v3 replaces the old npu-pon and
# --- direct-ge modules; nnp.ko owns /dev/zte-pon and the NNP data path) ------
CONFIG_PACKAGE_kmod-nnp=y
CONFIG_PACKAGE_nnp-firmware=y
CONFIG_PACKAGE_kmod-zte-nnp-wed=y
CONFIG_PACKAGE_zte-pon-tools=y
CONFIG_PACKAGE_luci-app-zte-pon=y
CONFIG_PACKAGE_luci-app-zx279133-hw=y

# --- pinned XXMesh: zmeshd + modules + agent + LuCI, no prplMesh ----------
CONFIG_PACKAGE_zmeshd=y
CONFIG_PACKAGE_zmeshd-ir=y
CONFIG_PACKAGE_zmesh-ctl=y
CONFIG_PACKAGE_zmesh-agent=y
CONFIG_PACKAGE_luci-app-zmesh=y
CONFIG_PACKAGE_luci-i18n-zmesh-zh-cn=y
CONFIG_PACKAGE_zmesh-mod-easymesh=y
CONFIG_PACKAGE_zmesh-mod-tplink-tpds=y
CONFIG_PACKAGE_zmesh-mod-zte-oem=y
CONFIG_PACKAGE_zmesh-mod-zml2=y
CONFIG_PACKAGE_zmesh-mod-zmesh-ext=y
CONFIG_PACKAGE_zmesh-mod-owrt-ubus=y
CONFIG_PACKAGE_zmesh-mod-aimesh=y
CONFIG_PACKAGE_zmesh-mod-xxeasymesh=y
CONFIG_ZMESH_BUILD_FULL=y
CONFIG_ZMESH_ENABLE_DLOPEN=y

# --- Wi-Fi 7: QCN9224 on PCIe0 -------------------------------------------
CONFIG_PACKAGE_kmod-ath12k=y
CONFIG_PACKAGE_ath12k-firmware-qcn9274=y
CONFIG_PACKAGE_wpad-openssl=y

# --- Hyfy userspace set (mirrors the pinned base image) -------------------
CONFIG_PACKAGE_samba4-server=y
CONFIG_PACKAGE_luci-app-samba4=y
CONFIG_PACKAGE_luci-i18n-samba4-zh-cn=y
CONFIG_PACKAGE_autosamba=y
CONFIG_PACKAGE_block-mount=y
CONFIG_PACKAGE_ttyd=y
CONFIG_PACKAGE_luci-app-ttyd=y
CONFIG_PACKAGE_luci-i18n-ttyd-zh-cn=y
CONFIG_PACKAGE_htop=y
CONFIG_PACKAGE_nano=y
CONFIG_PACKAGE_tcpdump=y
CONFIG_PACKAGE_bash=y
CONFIG_PACKAGE_curl=y
CONFIG_PACKAGE_igmpproxy=y
CONFIG_PACKAGE_udpxy=y
CONFIG_PACKAGE_luci-app-package-manager=y
CONFIG_PACKAGE_luci-app-diskman=y
CONFIG_PACKAGE_luci-i18n-diskman-zh-cn=y
CONFIG_PACKAGE_coreutils-timeout=y
CONFIG_PACKAGE_shadow=y
EOF
if [ "$ALL_KMODS" = "1" ]; then
  echo 'CONFIG_ALL_KMODS=y' >> "$Z/.config"
  log "CONFIG_ALL_KMODS=y requested"
fi

log "make defconfig"
( cd "$Z" && make -j"$JOBS" defconfig >"$WORK/defconfig.log" 2>&1 ) || {
  tail -n 60 "$WORK/defconfig.log" >&2
  die "make defconfig failed"
}

# ---------------------------------------------------------------------------
# config gates: fail in seconds instead of after a three-hour build
# ---------------------------------------------------------------------------
REQUIRED_SYMS=(
  'CONFIG_TARGET_zte_zx279133_DEVICE_zte_g7716v6=y'
  'CONFIG_IMAGEOPT=y'
  'CONFIG_VERSIONOPT=y'
  'CONFIG_VERSION_DIST="immortalwrt-Hyfy"'
  'CONFIG_PACKAGE_kmod-zte-zx279201=y'
  'CONFIG_PACKAGE_zte-fttrd=y'
  'CONFIG_PACKAGE_luci-app-zte-fttr=y'
  'CONFIG_PACKAGE_luci-app-zx279133-hw=y'
  'CONFIG_PACKAGE_zmeshd=y'
  'CONFIG_PACKAGE_zmeshd-ir=y'
  'CONFIG_PACKAGE_zmesh-ctl=y'
  'CONFIG_PACKAGE_zmesh-agent=y'
  'CONFIG_PACKAGE_luci-app-zmesh=y'
  'CONFIG_PACKAGE_kmod-ath12k=y'
  'CONFIG_PACKAGE_ath12k-firmware-qcn9274=y'
  'CONFIG_PACKAGE_wpad-openssl=y'
  'CONFIG_PACKAGE_kmod-nnp=y'
  'CONFIG_PACKAGE_nnp-firmware=y'
  'CONFIG_PACKAGE_samba4-server=y'
  'CONFIG_PACKAGE_ttyd=y'
  'CONFIG_PACKAGE_bash=y'
)
OPTIONAL_SYMS=(
  'CONFIG_PACKAGE_zmesh-mod-easymesh=y'
  'CONFIG_PACKAGE_zmesh-mod-owrt-ubus=y'
  'CONFIG_PACKAGE_luci-i18n-zmesh-zh-cn=y'
  'CONFIG_PACKAGE_luci-app-diskman=y'
  'CONFIG_PACKAGE_luci-app-package-manager=y'
  'CONFIG_PACKAGE_udpxy=y'
  'CONFIG_PACKAGE_shadow=y'
)

log "config gates"
missing=0
for sym in "${REQUIRED_SYMS[@]}"; do
  if grep -qxF -- "$sym" "$Z/.config"; then
    printf 'ok      %s\n' "$sym"
  else
    printf 'MISSING %s\n' "$sym" >&2
    missing=1
  fi
done
for sym in "${OPTIONAL_SYMS[@]}"; do
  grep -qxF -- "$sym" "$Z/.config" || printf 'note    optional not built: %s\n' "$sym"
done
[ "$missing" = 0 ] || {
  printf '\n---- every g7716v6 / target symbol found in .config ----\n' >&2
  grep -nE '^(# )?CONFIG_TARGET.*(g7716v6|zx279133)' "$Z/.config" >&2 || true
  printf '\n---- target profile files seen by the build ----\n' >&2
  find "$Z/target/linux/zte/image" -name '*.mk' -newer "$Z/feeds.conf.default" >&2 || true
  die ".config is missing required symbols (see MISSING above)"
}

# Only enabled (=y/=m) prplMesh symbols count as a leak; kconfig always emits
# "# CONFIG_PACKAGE_prplmesh is not set" lines for disabled packages.
if grep -qE '^CONFIG_PACKAGE_(prplmesh|prplmesh-helper)=[ym]$' "$Z/.config"; then
  grep -E '^CONFIG_PACKAGE_(prplmesh|prplmesh-helper)=[ym]$' "$Z/.config" >&2
  die "prplMesh leaked into .config"
fi
if grep -qxF 'CONFIG_PACKAGE_zmesh-backhaul=y' "$Z/.config"; then
  die "zmesh-backhaul leaked into .config"
fi

log "board / frontend / mesh guards against the real tree"
python3 "$HERE/check-g7716v6-board.py" --zwrt-tree "$Z"
python3 "$HERE/check-g7716v6-fttr-frontend.py" --tree "$Z"
python3 "$HERE/check-g7716v6-mesh-selection.py" "$Z/.config" \
  --board-mk "$Z/target/linux/zte/image/boards/community/zte_g7716v6.mk"

cp -f -- "$Z/.config" "$OUT/config.seed"

# ---------------------------------------------------------------------------
# build
# ---------------------------------------------------------------------------
log "make download"
( cd "$Z" && make -j"$JOBS" download >"$WORK/download.log" 2>&1 ) ||
  printf 'WARNING: some downloads failed; make will retry them during the build\n' >&2

log "make -j$JOBS (full build, this takes hours)"
if ! ( cd "$Z" && make -j"$JOBS" V=s >"$WORK/build.log" 2>&1 ); then
  printf '\n---- build failed; error context ----\n' >&2
  grep -nE '(\*\*\* \[[^]]+\] Error [0-9]+|error:|Error [0-9]+$)' "$WORK/build.log" |
    tail -n 40 >&2 || true
  printf '\n---- last 80 lines ----\n' >&2
  tail -n 80 "$WORK/build.log" >&2
  die "make failed (full log: $WORK/build.log)"
fi
tail -n 15 "$WORK/build.log"

# ---------------------------------------------------------------------------
# verify the artifacts: DTS really compiled, identity really stamped, FTTR +
# XXMesh really inside the rootfs.
# ---------------------------------------------------------------------------
log "verify artifacts"
BDIR="$Z/bin/targets/zte/zx279133"
[ -d "$BDIR" ] || die "missing image directory: $BDIR"
IMG="$(find "$BDIR" -maxdepth 1 -type f -name '*zte_g7716v6*sysupgrade.bin' | head -n1)"
[ -n "$IMG" ] || die "no zte_g7716v6 sysupgrade image produced"
printf 'image %s (%s bytes)\n' "$IMG" "$(stat -c %s "$IMG")"
case "$(basename "$IMG")" in
  immortalwrt-hyfy-*) printf 'name  %s\n' "$(basename "$IMG")" ;;
  *) die "image name does not carry the distribution identity: $(basename "$IMG")" ;;
esac

# OpenWrt image builder names the compiled DTB "image-<dts>.dtb" and feeds it
# to mkits.sh for the FIT; the raw kernel build also emits "<dts>.dtb".
DTB="$(find "$Z/build_dir" -maxdepth 8 -type f \( -name 'image-zx279133-zte-g7716v6.dtb' -o -name 'zx279133-zte-g7716v6.dtb' \) 2>/dev/null | head -n1)"
[ -n "$DTB" ] || die "DTS was not compiled to zx279133-zte-g7716v6.dtb"
printf 'dtb   %s (%s bytes)\n' "$DTB" "$(stat -c %s "$DTB")"
[ "$(stat -c %s "$DTB")" -gt 4096 ] || die "compiled DTB looks truncated"
ITB="$Z/build_dir/target-aarch64_cortex-a53_musl/linux-zte_zx279133/zte_g7716v6.itb"
[ -f "$ITB" ] || die "FIT image zte_g7716v6.itb not built"
grep -aq 'config-1' "$ITB" || die "FIT image has no config-1 node"

rm -rf -- "$CHK"
mkdir -p -- "$CHK/rootfs"
tar -xf "$IMG" -C "$CHK"
[ -d "$CHK/sysupgrade-zte_g7716v6" ] || die "sysupgrade tar has no sysupgrade-zte_g7716v6/"
tar -tf "$IMG" | grep -qx 'sysupgrade-zte_g7716v6/kernel' || die "tar has no kernel"
tar -tf "$IMG" | grep -qx 'sysupgrade-zte_g7716v6/root' || die "tar has no root"
# The squashfs carries /dev/console; unsquashfs creates inodes with mknod(2)
# and bails out ("could not create character device ... not superuser") when it
# runs unprivileged, leaving a half-extracted tree. Retry with sudo when the
# runner allows it, and only then fall back to a best-effort extraction.
ROOTFS_SQ="$CHK/sysupgrade-zte_g7716v6/root"
extract_rootfs() {
  if unsquashfs -q -no-progress -d "$CHK/rootfs" "$ROOTFS_SQ" >/dev/null 2>"$CHK/unsquashfs.err"; then
    return 0
  fi
  if command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
    printf 'note  unsquashfs needs privileges for /dev nodes, retrying under sudo\n'
    sudo rm -rf -- "$CHK/rootfs"
    if sudo unsquashfs -q -no-progress -d "$CHK/rootfs" "$ROOTFS_SQ" >/dev/null 2>&1; then
      return 0
    fi
  fi
  printf 'note  unsquashfs failed without superuser; retrying with -ignore-errors\n' >&2
  rm -rf -- "$CHK/rootfs"
  unsquashfs -q -no-progress -ignore-errors -d "$CHK/rootfs" "$ROOTFS_SQ" >/dev/null 2>&1 || true
  [ -s "$CHK/rootfs/etc/openwrt_release" ] && [ -d "$CHK/rootfs/usr" ]
}
if ! extract_rootfs; then
  [ -f "$CHK/unsquashfs.err" ] && cat "$CHK/unsquashfs.err" >&2
  die "could not extract the rootfs squashfs"
fi

FAIL=0
need_path() {
  # shellcheck disable=SC2086
  if ls -d "$CHK/rootfs"/$1 >/dev/null 2>&1; then
    printf 'ok      /%s\n' "$1"
  else
    printf 'MISSING /%s\n' "$1" >&2
    # A literal path that moved: print where its basename actually landed.
    case "$1" in
      *[*?]*) ;;
      *)
        _base="${1##*/}"
        find "$CHK/rootfs" -name "$_base" -printf '        hint: %p\n' 2>/dev/null \
          | head -n 5 >&2 || true
        ;;
    esac
    FAIL=1
  fi
}
need_text() {
  if grep -qxF -- "$1" "$CHK/rootfs/$2" 2>/dev/null; then
    printf 'ok      %s in /%s\n' "$1" "$2"
  else
    printf 'MISSING %s in /%s\n' "$1" "$2" >&2
    FAIL=1
  fi
}

need_text "DISTRIB_ID='immortalwrt-Hyfy'" etc/openwrt_release
grep -E '^(DISTRIB_DESCRIPTION|DISTRIB_RELEASE|DISTRIB_TARGET)=' \
  "$CHK/rootfs/etc/openwrt_release" || true
need_path usr/sbin/zte-fttrd
need_path usr/libexec/zte-fttr-mgmt
DISTFEEDS="$CHK/rootfs/etc/apk/repositories.d/distfeeds.list"
need_path etc/apk/repositories.d/distfeeds.list
if grep -q '/hyfy/packages\.adb' "$DISTFEEDS" 2>/dev/null; then
  printf 'DEAD    unpublished hyfy feed still in /etc/apk/repositories.d/distfeeds.list\n' >&2
  FAIL=1
else
  printf 'ok      distfeeds.list has no unpublished hyfy feed\n'
fi
grep -q '/base/packages\.adb' "$DISTFEEDS" 2>/dev/null ||
  { printf 'MISSING base feed in /etc/apk/repositories.d/distfeeds.list\n' >&2; FAIL=1; }
need_path etc/init.d/zte-fttrd
need_path etc/config/zte_fttr
need_path www/luci-static/resources/zte-fttr/api.js
need_path usr/share/rpcd/ucode/luci.zte_fttr
need_path usr/sbin/zmeshd
need_path usr/sbin/zmesh-agent
need_path usr/bin/zmesh-ctl
need_path usr/lib/libzmeshd_ir.so
need_path usr/lib/zmesh/modules/mod_*.so
need_path lib/modules/*/zx279201.ko
need_path lib/modules/*/spi-zx279133-ssp.ko
need_path lib/modules/*/nnp.ko
need_path lib/modules/*/ath12k.ko
  need_path etc/zte/UX3326.ini
  need_path usr/share/luci/menu.d/luci-app-zx279133-hw.json
  need_path usr/share/rpcd/ucode/zx279133-hw.uc
  need_path www/luci-static/resources/view/zx279133-hw/status.js
if [ "$HYFY_APPS" = "1" ]; then
  need_path usr/bin/mihomo
  need_path usr/bin/maofan-stun
  need_path etc/init.d/hyfy-mihomo
  need_path usr/share/mihomo/ui/index.html
  need_path www/luci-static/maofan
  need_path www/luci-static/resources/view/maofan/overview.js
  need_path usr/share/luci/menu.d/zzz-luci-app-maofan.json
  need_path etc/uci-defaults/99-g7716v6-hyfy-defaults
fi
[ "$FAIL" = 0 ] || die "image verification failed"

# ---------------------------------------------------------------------------
# collect
# ---------------------------------------------------------------------------
# Output naming: append "-kernel<ver>-<UTC build date>" to the sysupgrade image
# so every artifact is self-describing, e.g.
#   immortalwrt-hyfy-...-zte_g7716v6-squashfs-sysupgrade-kernel7.3.10-20270103.bin
KVER_DIR="$(ls -d "$Z"/build_dir/target-*/linux-zte_zx279133/linux-[0-9]* 2>/dev/null | head -n1 || true)"
KVER="$(basename "${KVER_DIR:-linux-unknown}")"
KVER="${KVER#linux-}"
[[ "$KVER" =~ ^[0-9]+\.[0-9]+\.[0-9]+ ]] || die "cannot determine kernel version (got: '$KVER')"
BTAG="kernel${KVER}-$(date -u +%Y%m%d)"
IMG_NAME="$(basename "$IMG")"
OUT_IMG_NAME="${IMG_NAME%.bin}-${BTAG}.bin"
cp -f -- "$IMG" "$OUT/$OUT_IMG_NAME"
cp -f -- "$Z/.config" "$OUT/config"
if [ -f "$IMG" ] && [ -d "$Z/bin/targets/zte/zx279133" ]; then
  ( cd "$Z/bin/targets/zte/zx279133" && ls -1 *.bin *.itb 2>/dev/null || true ) \
    | sed -e "s/^\(.*-sysupgrade\)\.bin$/\1-${BTAG}.bin/" > "$OUT/firmware-list.txt"
fi
( cd "$OUT" && sha256sum -- * > SHA256SUMS 2>/dev/null || true )
log "done"
( cd "$OUT" && ls -lh && cat SHA256SUMS )
printf '\nResult: %s\n' "$OUT/$OUT_IMG_NAME"
printf 'Reminder: sysupgrade entry is still locked (do_upgrade returns 1);\n'
printf '          RAM-boot acceptance must happen before any flash attempt.\n'
