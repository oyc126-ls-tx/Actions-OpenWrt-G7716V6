#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Rootfs + kernel-FIT gate for the G7716V6 Hyfy image.

Usage: verify-g7716v6-hyfy.py <rootfs-dir> <kernel-fit>

Checks the three deliverables that the G7716V6 update has to carry:
  * 2.5G LAN1 fixed: the DTB inside the kernel FIT keeps the lan1 2500base-x
    SoC port (zte,is-xmac / np-port 5 / mac-id 0 / miniolt-tpid 0x0703) with
    phy_2p5g on mdio1 as a plain C22 PHY;
  * PON operator split: new airoha-pond + luci-app-pon with per-operator
    fields (OAM profile ctc/ieee, Operator ID, OMCI/EPON sections);
  * IPTV stack: luci-app-iptv + udpxy + omcproxy + igmpproxy, installed,
    with the iptv service shipped disabled by default.
"""
import struct
import sys
from pathlib import Path

fails = []
oks = []


def check(cond, msg):
    (oks if cond else fails).append(msg)
    print(('ok   ' if cond else 'FAIL ') + msg)


def read(p):
    try:
        return p.read_text(encoding='utf-8', errors='replace')
    except OSError:
        return ''


def fdt_tokens(buf):
    magic, totalsize, off_struct, off_strings, off_rsvmap, version, last_comp, boot_cpuid, size_strings = \
        struct.unpack_from('>IIIIIIIII', buf, 0)
    if magic != 0xd00dfeed:
        raise ValueError('not an FDT blob')
    strings = buf[off_strings:off_strings + size_strings]
    pos, path, out = off_struct, [], []
    while True:
        (tok,) = struct.unpack_from('>I', buf, pos)
        pos += 4
        if tok == 1:  # BEGIN_NODE
            end = buf.index(b'\x00', pos)
            name = buf[pos:end].decode('utf-8', 'replace')
            pos = (end + 4) & ~3
            path.append(name or '/')
            out.append(('N', '/'.join(path).replace('//', '/'), None, b''))
        elif tok == 2:  # END_NODE
            if path:
                path.pop()
        elif tok == 3:  # PROP
            ln, noff = struct.unpack_from('>II', buf, pos)
            pos += 8
            nend = strings.index(b'\x00', noff)
            name = strings[noff:nend].decode('utf-8', 'replace')
            val = buf[pos:pos + ln]
            pos = (pos + ln + 3) & ~3
            out.append(('P', '/'.join(path).replace('//', '/'), name, val))
        elif tok == 4:  # NOP
            pass
        elif tok == 9:  # END
            break
        else:
            raise ValueError('bad FDT token %d' % tok)
    return out


def fit_fdt(fit):
    for kind, path, name, val in fdt_tokens(fit):
        if kind == 'P' and name == 'data' and path.startswith('/images/fdt'):
            return val
    raise SystemExit('no fdt image inside kernel FIT')


def main():
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    root = Path(sys.argv[1])
    fit = Path(sys.argv[2]).read_bytes()

    # ---------------------------------------------------------------- identity
    check("DISTRIB_ID='immortalwrt-Hyfy'" in read(root / 'etc/openwrt_release'),
          'openwrt_release carries immortalwrt-Hyfy')
    check('NAME="immortalwrt-Hyfy"' in read(root / 'usr/lib/os-release'),
          'os-release NAME is immortalwrt-Hyfy')
    check('OPENWRT_RELEASE="immortalwrt-Hyfy ' in read(root / 'usr/lib/os-release'),
          'os-release OPENWRT_RELEASE carries immortalwrt-Hyfy (LuCI firmware version)')
    check("DISTRIB_DESCRIPTION='immortalwrt-Hyfy " in read(root / 'etc/openwrt_release'),
          'openwrt_release DISTRIB_DESCRIPTION carries immortalwrt-Hyfy')

    # ------------------------------------------------------------ XXMesh kept
    db = read(root / 'lib/apk/db/installed')
    pkgs = set()
    for stanza in db.split('\n\n'):
        for line in stanza.splitlines():
            if line.startswith('P:'):
                pkgs.add(line[2:].strip())
    for p in ('zmeshd', 'zmesh-agent', 'zmesh-ctl', 'zmesh-mod-aimesh'):
        check(p in pkgs, 'XXMesh package installed: %s' % p)
    check('prplmesh' not in pkgs and 'zmesh-backhaul' not in pkgs,
          'no prplMesh / zmesh-backhaul replacement')

    # ------------------------------------------------------------- MaoFan look
    check((root / 'www/luci-static/maofan').is_dir(), 'MaoFan theme assets present')
    check('/luci-static/maofan' in read(root / 'etc/config/luci'), 'LuCI defaults to MaoFan theme')

    # -------------------------------------------------------------- IPTV stack
    iptv_cfg = read(root / 'etc/config/iptv')
    check(bool(iptv_cfg), 'etc/config/iptv present')
    check("option enabled '0'" in iptv_cfg, 'IPTV service ships disabled by default')
    check("option uplink 'pon0'" in iptv_cfg, 'IPTV default uplink is pon0')
    for rel in ('usr/libexec/iptv-apply', 'etc/init.d/iptv', 'etc/init.d/udpxy',
                'etc/init.d/omcproxy', 'etc/init.d/igmpproxy',
                'usr/bin/udpxy', 'usr/bin/udpxrec', 'usr/sbin/omcproxy', 'usr/sbin/igmpproxy',
                'www/luci-static/resources/view/iptv/config.js',
                'www/luci-static/resources/view/udpxy.js',
                'www/luci-static/resources/view/omcproxy.js',
                'usr/share/luci/menu.d/luci-app-iptv.json',
                'usr/share/luci/menu.d/luci-app-udpxy.json',
                'usr/share/luci/menu.d/luci-app-omcproxy.json',
                'usr/share/rpcd/acl.d/luci-app-iptv.json',
                'usr/lib/lua/luci/i18n/iptv.zh-cn.lmo',
                'usr/lib/lua/luci/i18n/udpxy.zh-cn.lmo',
                'usr/lib/lua/luci/i18n/omcproxy.zh-cn.lmo'):
        check((root / rel).exists(), 'IPTV file present: %s' % rel)
    for p in ('luci-app-iptv', 'luci-i18n-iptv-zh-cn', 'luci-app-udpxy', 'luci-i18n-udpxy-zh-cn',
              'luci-app-omcproxy', 'luci-i18n-omcproxy-zh-cn', 'udpxy', 'omcproxy', 'igmpproxy'):
        check(p in pkgs, 'IPTV package installed: %s' % p)

    # ---------------------------------------------------------- PON per-operator
    pond = (root / 'usr/sbin/airoha-pond')
    check(pond.is_file(), 'PON daemon present: usr/sbin/airoha-pond')
    blob = pond.read_bytes() if pond.is_file() else b''
    for token in (b'ctc_version', b'ctc_versions', b'ieee-oam', b'OMCI CTC LOID authentication',
                  b'operator'):
        check(token in blob, 'airoha-pond carries operator logic: %s' % token.decode())
    check((root / 'usr/sbin/ponctl').is_file(), 'PON control tool present: usr/sbin/ponctl')
    check((root / 'www/luci-static/resources/view/status/include/26_pon.js').is_file(),
          'PON status panel present: status/include/26_pon.js')
    ponjs = read(root / 'www/luci-static/resources/view/pon/config.js')
    for token in ("'operator'", "'ctc'", "'ieee'", "'loid_password'", "'operator_id'",
                  'OMCI settings', 'EPON OAM settings'):
        check(token in ponjs, 'luci-app-pon exposes per-operator field: %s' % token)
    poncfg = read(root / 'etc/config/pon')
    check("option operator 'ctc'" in poncfg, 'etc/config/pon keeps OAM operator selection')
    check("option loid_padding" in poncfg, 'etc/config/pon keeps LOID padding per operator')

    # -------------------------------------------------------- 2.5G (DTB in FIT)
    dtb = fit_fdt(fit)
    toks = fdt_tokens(dtb)
    nodes = {}
    props = {}
    for kind, path, name, val in toks:
        if kind == 'N':
            nodes[path] = True
        elif name is not None:
            props.setdefault(path, {})[name] = val

    eth = '/soc/ethernet@19000000'
    p0 = eth + '/ports/port@0'
    check(p0 in nodes, 'DTB has SoC ethernet port@0')
    check(props.get(p0, {}).get('label', b'').rstrip(b'\x00') == b'lan1', 'port@0 is lan1')
    check(props.get(p0, {}).get('phy-mode', b'').rstrip(b'\x00') == b'2500base-x',
          'lan1 phy-mode is 2500base-x')
    check('phy-handle' in props.get(p0, {}), 'lan1 has phy-handle')
    check('zte,is-xmac' in props.get(p0, {}), 'lan1 is a SoC xMAC port (zte,is-xmac)')
    check(struct.unpack('>I', props.get(p0, {}).get('zte,np-port', b'\0\0\0\0'))[0] == 5,
          'lan1 zte,np-port = 5')
    check(struct.unpack('>I', props.get(p0, {}).get('zte,mac-id', b'\0\0\0\0'))[0] == 0,
          'lan1 zte,mac-id = 0')
    check(struct.unpack('>I', props.get(p0, {}).get('zte,miniolt-tpid', b'\0\0\0\0'))[0] == 0x0703,
          'lan1 zte,miniolt-tpid = 0x0703')
    phy25 = eth + '/mdio1/ethernet-phy@1'
    check(props.get(phy25, {}).get('compatible', b'').rstrip(b'\x00') ==
          b'ethernet-phy-ieee802.3-c22', '2.5G PHY bound as IEEE 802.3 C22 on mdio1@1')
    for port, label, npp, mac in ((1, b'lan2', 4, 3), (2, b'lan3', 3, 2), (3, b'lan4', 2, 1)):
        p = '%s/ports/port@%d' % (eth, port)
        pr = props.get(p, {})
        check(pr.get('label', b'').rstrip(b'\x00') == label and
              pr.get('phy-mode', b'').rstrip(b'\x00') == b'gmii' and
              struct.unpack('>I', pr.get('zte,np-port', b'\0\0\0\0'))[0] == npp and
              struct.unpack('>I', pr.get('zte,mac-id', b'\0\0\0\0'))[0] == mac,
              '%s gmii np-port %d mac-id %d' % (label.decode(), npp, mac))

    # ------------------------------------------------- FTTR optical TX window
    # patch-g7716v6-fttr.py annotates the master gateway's 1490nm downstream
    # TX reading with its -3 .. +2 dBm window and marks the burst-RSSI stub.
    # Only gate the annotations when the rootfs really ships the FTTR frontend:
    # the pinned allkmods base repacked by build-g7716v6.sh predates ZWRT's
    # luci-app-zte-fttr package and carries no FTTR pages at all, while the
    # full source build (full-build-g7716v6.sh) patches them and already
    # asserts www/luci-static/resources/zte-fttr/api.js exists via need_path.
    fttr_api_path = root / 'www/luci-static/resources/zte-fttr/api.js'
    if fttr_api_path.is_file():
        fttr_view = root / 'www/luci-static/resources/view/zte-fttr'
        fttr_api = read(fttr_api_path)
        fttr_ov = read(fttr_view / 'overview.js')
        fttr_opt = read(fttr_view / 'optical.js')
        check('oltTxTone' in fttr_api and 'oltTxRange' in fttr_api,
              'FTTR api.js ships the 1490nm TX window helper')
        check('oltTxTone' in fttr_ov and 'oltTxRange' in fttr_ov,
              'FTTR overview annotates the 1490nm downstream TX reading')
        check('oltTxTone' in fttr_opt and '占位实现' in fttr_opt,
              'FTTR optical page annotates TX window and the burst-RSSI stub')
    else:
        print('skip FTTR 1490nm TX window hints: rootfs ships no '
              'luci-app-zte-fttr frontend (pinned upstream base)')

    # ---------------------------------------------------------- kernel identity
    for kind, path, name, val in fdt_tokens(fit):
        if kind == 'P' and path == '/images/kernel-1' and name == 'description':
            check(val.rstrip(b'\x00').startswith(b'ARM64 OpenWrt Linux-6.18.66'),
                  'kernel FIT is ' + val.rstrip(b'\x00').decode())

    print('\n%d ok, %d failed' % (len(oks), len(fails)))
    if fails:
        for f in fails:
            print('  FAILED: ' + f)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
