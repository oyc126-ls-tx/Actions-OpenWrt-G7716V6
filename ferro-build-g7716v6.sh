#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Full source build of FerroOS 6.1.5 (Zero-LuCI native stack) for the
# ZTE ZXHN G7716V6 on the pinned FerroOS tree
# (Heroicus/ZWRT-G100S-17N3 @ 0bf1e1fb108f4166c3315ea330f37bc7189b39a1).
#
# Scope (unchanged boundaries):
#   * source preparation + compilation only: no flashing, no U-Boot work, no
#     UBI rebuild, no device access;
#   * overlay-only: the pinned FerroOS tree is fetched read-only into the work
#     directory and the G7716V6 board support (DTS / image mk / defconfig /
#     Rust crates / ferro-web view) is copied from ferroos/files/ on top of it;
#   * zero LuCI packages (FerroOS native zte-core + ferro-web only).
#
# Usage: ferro-build-g7716v6.sh <workdir>
#
# Environment:
#   JOBS       parallel make jobs                        (default: nproc, capped 4)
#   DL_CACHE   shared download cache, symlinked to dl/    (optional)
#   BUILD_ID   ZWRT_BUILD_ID stamped into /etc/zwrt_build; must be a full
#              40-hex commit id          (default: git HEAD of this repository)
set -euo pipefail

usage() {
  cat >&2 <<'EOF'
Full source build of FerroOS 6.1.5 for the ZTE ZXHN G7716V6 (pinned FerroOS).

Source only: no flashing, no U-Boot work, no UBI rebuild, no device access.

Usage: ferro-build-g7716v6.sh <workdir>

Env: JOBS (nproc, max 4) | DL_CACHE (optional) | BUILD_ID (40-hex commit id)
EOF
}

[ "$#" -eq 1 ] || { usage; exit 2; }
HERE="$(cd -- "$(dirname -- "$0")" && pwd)"
WORK="$(realpath -m -- "$1")"

FERRO_REPO="${FERRO_REPO:-https://github.com/Heroicus/ZWRT-G100S-17N3.git}"
FERRO_SHA="${FERRO_SHA:-0bf1e1fb108f4166c3315ea330f37bc7189b39a1}"
DEFCONFIG_REL="configs/ferroos-g7716v6.defconfig"
JOBS="${JOBS:-$(nproc)}"
DL_CACHE="${DL_CACHE:-}"
BUILD_ID="${BUILD_ID:-}"

SRC="$WORK/src/ferroos"
OUT="$WORK/out"

log() { printf '\n=== %s\n' "$*"; }
die() { printf 'FATAL: %s\n' "$*" >&2; exit 1; }
need_tool() { command -v "$1" >/dev/null 2>&1 || die "missing host tool: $1"; }

for tool in git node python3 sha256sum realpath make gcc go; do
  need_tool "$tool"
done

# zte-core/Makefile validates ZWRT_BUILD_ID against ^[0-9a-f]{40}$ and stamps
# it into /etc/zwrt_build (consumed by zte-ota / ferro-upgrade). Anything else
# aborts the package install step, so fall back to this repository's HEAD.
[[ "$BUILD_ID" =~ ^[0-9a-f]{40}$ ]] ||
  BUILD_ID="$(git -C "$HERE" rev-parse --verify HEAD 2>/dev/null || true)"
[[ "$BUILD_ID" =~ ^[0-9a-f]{40}$ ]] ||
  die "BUILD_ID must be a 40-hex commit id (got: '${BUILD_ID}')"
log "ZWRT_BUILD_ID=$BUILD_ID"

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
gcc --version | head -n1
node --version
go version
python3 --version
nproc
free -h || true
df -h "$WORK" || true

log "fetch pinned FerroOS ($FERRO_SHA)"
git init -q "$SRC"
git -C "$SRC" remote add origin "$FERRO_REPO"
git -C "$SRC" fetch --depth 1 origin "$FERRO_SHA"
git -C "$SRC" checkout -q --detach FETCH_HEAD
actual="$(git -C "$SRC" rev-parse HEAD)"
[ "$actual" = "$FERRO_SHA" ] || die "FerroOS HEAD mismatch: $actual != $FERRO_SHA"
git -C "$SRC" log -1 --oneline || true

log "overlay G7716V6 board support"
count="$(find "$HERE/ferroos/files" -type f | wc -l)"
[ "$count" -ge 17 ] || die "ferroos/files overlay looks incomplete ($count files)"
cp -a "$HERE/ferroos/files/." "$SRC/"
# Sanity: the three board-level inputs must exist after the overlay.
for f in \
  "$DEFCONFIG_REL" \
  "target/linux/zte/files/arch/arm64/boot/dts/zte/zx279133-zte-g7716v6.dts" \
  "target/linux/zte/image/boards/community/zte_g7716v6.mk"; do
  [ -f "$SRC/$f" ] || die "overlay missing: $f"
done
grep -q "G7716V6" "$SRC/$DEFCONFIG_REL" || die "defconfig is not the G7716V6 one"

log "zero-LuCI defconfig guard"
if grep -Eq '^CONFIG_PACKAGE_luci(-|=)' "$SRC/$DEFCONFIG_REL"; then
  die "$DEFCONFIG_REL must contain ZERO LuCI packages"
fi

log "rebuild ferro-web frontend (node)"
( cd "$SRC" && node package/zte/ferro-web/scripts/build.mjs )
grep -q "g7716v6" "$SRC/package/zte/ferro-web/dist/views/lab/index.js" ||
  die "ferro-web dist missing g7716v6 branch"

cd "$SRC"
[ -f feeds.conf ] || cp feeds.conf.default feeds.conf

log "feeds update/install"
./scripts/feeds update -a > "$WORK/feeds.log" 2>&1 || { tail -n 60 "$WORK/feeds.log" >&2; die "feeds update failed"; }
./scripts/feeds install -a >> "$WORK/feeds.log" 2>&1 || { tail -n 60 "$WORK/feeds.log" >&2; die "feeds install failed"; }

log "prepare feed patches"
if [ -f scripts/zwrt/prepare-ksmbd.py ]; then
  python3 -B scripts/zwrt/prepare-ksmbd.py --root "$SRC" >> "$WORK/prepare.log" 2>&1 ||
    { tail -n 60 "$WORK/prepare.log" >&2; die "prepare-ksmbd failed"; }
fi
for prep in \
  tools/g100s-17n3/prepare-cpufreq.sh \
  tools/g100s-17n3/prepare-ttyd.sh \
  tools/g100s-17n3/prepare-ddns.sh; do
  if [ -x "$prep" ]; then
    "$prep" >> "$WORK/prepare.log" 2>&1 || { tail -n 60 "$WORK/prepare.log" >&2; die "$prep failed"; }
  fi
done

log "write .config (defconfig + go bootstrap)"
go_root="$(go env GOROOT)"
[ -d "$go_root" ] || die "GOROOT missing: $go_root"
printf 'CONFIG_GOLANG_EXTERNAL_BOOTSTRAP_ROOT="%s"\n' "$go_root" > "$WORK/go.config"
cat "$DEFCONFIG_REL" "$WORK/go.config" > .config

log "make defconfig"
make defconfig > "$WORK/defconfig.log" 2>&1 || { tail -n 60 "$WORK/defconfig.log" >&2; die "make defconfig failed"; }
if grep -Eq '^CONFIG_PACKAGE_luci=' .config; then
  die "post-defconfig guard: LuCI was re-enabled by defconfig"
fi
grep -qx 'CONFIG_TARGET_zte_zx279133_DEVICE_zte_g7716v6=y' .config ||
  die "post-defconfig guard: CONFIG_TARGET_zte_zx279133_DEVICE_zte_g7716v6 is not enabled"

# download cache
if [ -n "$DL_CACHE" ]; then
  mkdir -p "$DL_CACHE"
  rm -rf dl
  ln -s "$DL_CACHE" dl
  log "download cache -> $DL_CACHE"
fi

jobs="$JOBS"
if (( jobs > 4 )); then jobs=4; fi
ram_jobs="$(awk '/^MemTotal:/ {print int($2 / 2200000)}' /proc/meminfo || echo 1)"
if (( jobs > ram_jobs )); then jobs="$ram_jobs"; fi
if (( jobs < 1 )); then jobs=1; fi
echo "jobs=$jobs"

log "make download (-j$jobs)"
if ! make -j"$jobs" download > "$WORK/download.log" 2>&1; then
  tail -n 80 "$WORK/download.log" >&2
  die "make download failed"
fi

log "make (-j$jobs, fallback -j1 V=s on failure)"
if ! make -j"$jobs" ZWRT_BUILD_ID="$BUILD_ID" > "$WORK/build.log" 2>&1; then
  log "parallel build failed, retrying with -j1 V=s"
  tail -n 80 "$WORK/build.log" >&2
  make -j1 ZWRT_BUILD_ID="$BUILD_ID" V=s >> "$WORK/build.log" 2>&1 || {
    tail -n 120 "$WORK/build.log" >&2
    die "build failed"
  }
fi

log "collect artifacts"
TARGET_DIR="$SRC/bin/targets/zte/zx279133"
[ -d "$TARGET_DIR" ] || die "missing output dir: $TARGET_DIR"
rm -rf "${OUT:?}/"*
shopt -s nullglob
copied=0
for f in "$TARGET_DIR"/*g7716v6*; do
  [ -f "$f" ] || continue
  cp -av "$f" "$OUT/"
  copied=$((copied + 1))
done
[ "$copied" -gt 0 ] || die "no *g7716v6* artifacts found in $TARGET_DIR"

# Stamp every sysupgrade image with its kernel version and UTC build date:
#   ferroos-...-sysupgrade-kernel7.3.10-20270103.bin
KVER_DIR="$(ls -d "$SRC"/build_dir/target-*/linux-zte_zx279133/linux-[0-9]* 2>/dev/null | head -n1 || true)"
KVER="$(basename "${KVER_DIR:-linux-unknown}")"
KVER="${KVER#linux-}"
[[ "$KVER" =~ ^[0-9]+\.[0-9]+\.[0-9]+ ]] || die "cannot determine kernel version (got: '$KVER')"
BTAG="kernel${KVER}-$(date -u +%Y%m%d)"
for b in "$OUT"/*g7716v6*sysupgrade.bin; do
  [ -f "$b" ] || continue
  mv -v "$b" "${b%.bin}-${BTAG}.bin"
done

cp .config "$OUT/config"
( cd "$OUT" && sha256sum * > SHA256SUMS.txt )
( cd "$OUT" && sha256sum -c SHA256SUMS.txt )

img="$(ls -1 "$OUT"/*g7716v6*sysupgrade*.bin | head -n1 || true)"
if [ -n "$img" ]; then
  size="$(stat -c %s "$img")"
  echo "sysupgrade image: $(basename "$img") ${size} bytes"
  if (( size > 67108864 )); then
    die "sysupgrade image exceeds 64 MiB cap: ${size} bytes"
  fi
fi
ls -lh "$OUT"
echo "OK: FerroOS G7716V6 build collected in $OUT"
