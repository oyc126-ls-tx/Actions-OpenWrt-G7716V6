#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Annotate ZWRT's luci-app-zte-fttr with the 1490nm downstream TX window.

The overview page prints the master gateway's 1490nm downstream laser power as
"发光中 (<x> dBm)" without any reference range, so a healthy DDM reading such
as -2.11 dBm looks like a fault. ZTE's FTTR master/slave troubleshooting
guidance puts the normal master downstream optical output at +2 .. -3 dBm.

This script edits the pinned ZWRT package at build time (the upstream tree is
immutable) and adds:
  * api.js: oltTxTone()/oltTxLabel()/oltTxRange() - label a TX reading
    against the -3 .. +2 dBm window ('ok' inside, 'warn' near it, 'err' far
    outside, 'muted' when the reading is the -40 dBm invalid sentinel);
  * overview.js: a range badge + "标称 -3 ~ +2 dBm" sub-line on the
    "下行 1490nm 激光器" stat card;
  * optical.js: the same badge on the "1490nm 连续发光功率" DDM card plus two
    notes: the TX window, and that "OLT 突发收光 (0x03022d)" is a fixed
    -40 dBm stub in zte-fttrd (ux3326_sample_burst_rssi_dbm) which the
    frontend renders as "--" by design.

Display only: no hardware behaviour, no rpcd method, no ACL/menu change, and
no new reference to the zmesh object (see check-g7716v6-fttr-frontend.py).
"""
import sys
from pathlib import Path

API = Path("htdocs/luci-static/resources/zte-fttr/api.js")
OVERVIEW = Path("htdocs/luci-static/resources/view/zte-fttr/overview.js")
OPTICAL = Path("htdocs/luci-static/resources/view/zte-fttr/optical.js")

HELPERS = """
/* Master-gateway downstream 1490nm TX window. ZTE's FTTR master/slave
 * troubleshooting guidance puts the normal downstream optical output at
 * +2 .. -3 dBm. Display label only; never touches laser behaviour. */
var OLT_TX_MIN_DBM = -3.0;
var OLT_TX_MAX_DBM = 2.0;

function oltTxTone(v) {
\tvar n = (v === null || v === undefined || v === '') ? NaN : Number(v);
\tif (!isFinite(n) || n <= -39.5)
\t\treturn 'muted';
\tif (n >= OLT_TX_MIN_DBM && n <= OLT_TX_MAX_DBM)
\t\treturn 'ok';
\tif (n >= -6.0 && n <= 5.0)
\t\treturn 'warn';
\treturn 'err';
}

function oltTxLabel(v) {
\tvar tone = oltTxTone(v);
\tif (tone === 'ok') return '标称范围内';
\tif (tone === 'warn') return '偏离标称';
\tif (tone === 'err') return '超出标称';
\treturn '无读数';
}

function oltTxRange() {
\treturn OLT_TX_MIN_DBM + ' ~ +' + OLT_TX_MAX_DBM + ' dBm';
}
"""

NOTE_TX = ('注：主光猫下行 1490nm 连续发光标称范围 -3 ~ +2 dBm（中兴 FTTR 主从网关'
           '排查指引）。此卡仅按该范围着色标注，不代表激光器被调整。')

NOTE_BURST = ('注：OLT 突发收光 (0x03022d) 由 zte-fttrd 的突发 RSSI 采样提供，当前固件'
              '该采样为固定 -40 dBm 的占位实现，页面按无效值显示为 "--"，不代表链路故障；'
              '下行光路健康度请以下行全程光衰（主光猫发光 − 从光猫收光）为准。')

# (relative path, marker that proves the patch is in place, old text, new text)
PATCHES = [
    (
        API,
        "function oltTxTone(v) {",
        "function fmtDbm(v) {\n"
        "\tvar n = (v === null || v === undefined || v === '') ? NaN : Number(v);\n"
        "\treturn (isFinite(n) && n > -39.5) ? (n.toFixed(2) + ' dBm') : '--';\n"
        "}\n",
        "function fmtDbm(v) {\n"
        "\tvar n = (v === null || v === undefined || v === '') ? NaN : Number(v);\n"
        "\treturn (isFinite(n) && n > -39.5) ? (n.toFixed(2) + ' dBm') : '--';\n"
        "}\n" + HELPERS,
    ),
    (
        API,
        "\toltTxTone: oltTxTone,\n",
        "\tfmtDbm: fmtDbm,\n",
        "\tfmtDbm: fmtDbm,\n"
        "\toltTxTone: oltTxTone,\n"
        "\toltTxLabel: oltTxLabel,\n"
        "\toltTxRange: oltTxRange,\n",
    ),
    (
        OVERVIEW,
        "api.oltTxRange() ]) : ''",
        "\t\t\t\t\t\tE('div', { 'class': 'zfttr-stat-k' }, '下行 1490nm 激光器'),\n"
        "\t\t\t\t\t\tE('div', { 'class': 'zfttr-stat-v' }, olt.laser_on ? ('发光中 (' + api.fmtDbm(olt.tx_dbm) + ')') : '已关断')\n",
        "\t\t\t\t\t\tE('div', { 'class': 'zfttr-stat-k' }, '下行 1490nm 激光器'),\n"
        "\t\t\t\t\t\tE('div', { 'class': 'zfttr-stat-v' }, olt.laser_on ? ('发光中 (' + api.fmtDbm(olt.tx_dbm) + ')') : '已关断'),\n"
        "\t\t\t\t\t\tolt.laser_on ? E('div', { 'class': 'zfttr-sub' }, [ api.pill(api.oltTxTone(olt.tx_dbm), api.oltTxLabel(olt.tx_dbm)), ' 标称 ' + api.oltTxRange() ]) : ''\n",
    ),
    (
        OPTICAL,
        "api.oltTxRange() ])\n",
        "\t\t\t\t\tE('div', { 'class': 'zfttr-stat' }, [ E('div', { 'class': 'zfttr-stat-k' }, '1490nm 连续发光功率'), E('div', { 'class': 'zfttr-stat-v' }, api.fmtDbm(olt.tx_dbm)) ]),\n",
        "\t\t\t\t\tE('div', { 'class': 'zfttr-stat' }, [\n"
        "\t\t\t\t\t\tE('div', { 'class': 'zfttr-stat-k' }, '1490nm 连续发光功率'),\n"
        "\t\t\t\t\t\tE('div', { 'class': 'zfttr-stat-v' }, api.fmtDbm(olt.tx_dbm)),\n"
        "\t\t\t\t\t\tE('div', { 'class': 'zfttr-sub' }, [ api.pill(api.oltTxTone(olt.tx_dbm), api.oltTxLabel(olt.tx_dbm)), ' 标称 ' + api.oltTxRange() ])\n"
        "\t\t\t\t\t]),\n",
    ),
    (
        OPTICAL,
        "占位实现",
        "\t\t\t\t\t\t\tE('tr', {}, E('td', { 'colspan': 7, 'style': 'text-align:center;color:var(--zfttr-muted);padding:16px;' }, '暂无从光猫光链路遥测数据'))\n"
        "\t\t\t\t\t\t])\n"
        "\t\t\t\t\t])\n"
        "\t\t\t\t])\n"
        "\t\t\t])\n",
        "\t\t\t\t\t\t\tE('tr', {}, E('td', { 'colspan': 7, 'style': 'text-align:center;color:var(--zfttr-muted);padding:16px;' }, '暂无从光猫光链路遥测数据'))\n"
        "\t\t\t\t\t\t])\n"
        "\t\t\t\t\t]),\n"
        "\t\t\t\t\tE('div', { 'class': 'zfttr-sub' }, '" + NOTE_TX + "'),\n"
        "\t\t\t\t\tE('div', { 'class': 'zfttr-sub' }, '" + NOTE_BURST + "')\n"
        "\t\t\t\t])\n"
        "\t\t\t])\n",
    ),
]


def apply(pkg):
    """Patch the package in place; idempotent. Returns list of applied files."""
    pkg = Path(pkg)
    if not pkg.is_dir():
        raise SystemExit("patch-g7716v6-fttr: missing package dir: %s" % pkg)
    changed = []
    for rel, marker, old, new in PATCHES:
        path = pkg / rel
        if not path.is_file():
            raise SystemExit("patch-g7716v6-fttr: missing file: %s" % path)
        text = path.read_text(encoding="utf-8")
        if marker in text:
            continue
        hits = text.count(old)
        if hits != 1:
            raise SystemExit("patch-g7716v6-fttr: anchor for %s matched %d times (expected 1)"
                             % (rel.as_posix(), hits))
        path.write_text(text.replace(old, new, 1), encoding="utf-8", newline="\n")
        if rel.as_posix() not in changed:
            changed.append(rel.as_posix())
    verify(pkg)
    return changed


def verify(pkg):
    pkg = Path(pkg)
    for rel, marker, _old, _new in PATCHES:
        path = pkg / rel
        if not path.is_file() or marker not in path.read_text(encoding="utf-8"):
            raise SystemExit("patch-g7716v6-fttr: verification failed, %s lacks %r"
                             % (rel.as_posix(), marker))


def main(argv):
    if len(argv) != 2:
        raise SystemExit(__doc__)
    changed = apply(argv[1])
    if changed:
        print("patched: " + ", ".join(changed))
    else:
        print("already patched: luci-app-zte-fttr carries the 1490nm TX window hints")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
