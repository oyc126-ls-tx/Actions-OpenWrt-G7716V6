#!/usr/bin/env python3
"""Static guard for the Hyfy G7716V6 board files (candidate DTS + profile .mk).

Source-only: reads local files, never talks to a router, never writes files.
"""
import argparse
import importlib.util
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_DTS = HERE / "board" / "zx279133-zte-g7716v6.dts"
DEFAULT_MK = HERE / "board" / "zte_g7716v6.mk"
DEFAULT_PLATFORM = HERE / "patch-g7716v6-platform.py"
DEFAULT_DTB_DUMP = HERE.parent / ".inspect" / "g7716v6-allkmods-dtb.clean.txt"
DEFAULT_ZWRT = HERE.parent / ".inspect" / "zwrt-source-locked"
DTSI_REL = Path("target/linux/zte/files/arch/arm64/boot/dts/zte")
DTSI_FILES = ("zx279133.dtsi", "zx279133-xgpon-onu.dtsi")
FLASH_END = 0x10000000


def expected_layout(name):
    """Return [(label, offset, size, read_only, is_ubi), ...] in flash order."""
    common = [
        ("u-boot", 0x00000000, 0x00300000, True, False),
        ("others", 0x00300000, 0x00200000, True, False),
        ("parameter tags", 0x00500000, 0x00200000, True, False),
        ("wlan", 0x00700000, 0x00200000, True, False),
        ("usercfg", 0x00900000, 0x00800000, True, False),
    ]
    if name == "allkmods":
        return common + [
            ("middle", 0x01100000, 0x00600000, False, False),
            ("kernel1", 0x01700000, 0x03000000, True, False),
            ("kernel2", 0x04700000, 0x0b900000, False, True),
        ]
    if name == "gwrt":
        return common + [
            ("middle", 0x01100000, 0x00600000, True, False),
            ("kernel", 0x01700000, 0x01000000, False, False),
            ("ubi", 0x02700000, 0x0d900000, False, True),
        ]
    raise ValueError("unknown layout " + name)


LAYOUTS = ("allkmods", "gwrt")

REQUIRED_PACKAGES = (
    "kmod-zte-zx279201", "kmod-ath12k", "ath12k-firmware-qcn9274",
    "wpad-openssl", "zte-fttrd", "luci-app-zte-fttr",
    "zmeshd", "zmeshd-ir", "zmesh-ctl", "zmesh-agent", "luci-app-zmesh",
)
SUPPORTED = ("zte,g7716v6", "zte,zxhn-g7716v6")
FORBIDDEN_MK = ("ZTE_WIFI_MESH_PACKAGES", "prplmesh", "zmesh-backhaul")

REQUIRED_MARKERS = (
    ('include "zx279133-xgpon-onu.dtsi"', "XG-PON ONU template include"),
    ("fttr_i2c: i2c-fttr-bob", "FTTR UX3326 bit-banged I2C bus"),
    ("sda-gpios = <&gpio0 10 (GPIO_ACTIVE_HIGH | GPIO_OPEN_DRAIN)>", "FTTR I2C SDA gpio0.10 (p0-9)"),
    ("scl-gpios = <&gpio0 9 (GPIO_ACTIVE_HIGH | GPIO_OPEN_DRAIN)>", "FTTR I2C SCL gpio0.9 (p0-8)"),
    ('compatible = "zte,zx279201"', "ZX279201 companion switch"),
    ("zte,miniolt-enable", "ZX279201 downstream mini-OLT"),
    ("zte,fttr-i2c = <&fttr_i2c>", "ZX279201 -> fttr_i2c link"),
    ('zte,fttr-bob = "ux3326s"', "downstream BoB is UX3326S (5744 B bob_ux3326s.bin)"),
    ("zte,companion-fttr", "NPPT companion FTTR conduit"),
    ("zte,companion-miniolt", "NPPT companion mini-OLT tagging"),
    ("zte,companion-lan = <&zx201_lan>", "NPPT companion LAN1 mapping"),
    ("zte,woe-ext-desc-32b", "QCN9224 32 B WOE descriptors"),
    ("chip201-reset-gpios = <&gpio2 3 GPIO_ACTIVE_LOW>", "ZX279201 reset gpio2.3"),
    ("reset-gpios = <&zx279201 6 GPIO_ACTIVE_LOW>", "GN28L97 reset on ZX279201 GPIO6"),
    ("xgpon-apd-gpios = <&gpio2 4 GPIO_ACTIVE_HIGH>", "BOSA APD/BoB enable gpio2.4"),
    ("txp-gpios = <&gpio2 2 GPIO_ACTIVE_LOW>", "BOSA TX power-down gpio2.2"),
    ("zte,defer-tx-until-configured", "PON TX deferred until configured"),
    ("zte,gpon-serdes-a0 = <0x55555555>", "GPON SerDes A0"),
    ('compatible = "pci17cb,1109"', "QCN9224 Wi-Fi 7 node"),
    ("qcom,ath12k-dualmac-fallback", "ath12k dualmac fallback"),
    ("wifi-3v3-gpios = <&gpio3 6 GPIO_ACTIVE_HIGH>", "Wi-Fi 3.3 V enable gpio3.6"),
    ("wifi-1v8-gpios = <&gpio1 8 GPIO_ACTIVE_HIGH>", "Wi-Fi 1.8 V enable gpio1.8"),
    ("reset-gpios = <&gpio2 5 GPIO_ACTIVE_LOW>", "Wi-Fi reset gpio2.5"),
    ('pins = "p0-13"', "PWM0 pad returned to GPIO"),
    ('pins = "p1-0", "p1-2", "p1-3", "p1-4"', "SSP0 pins without p1-1 (PHY reset gpio1.0)"),
    ("memory-region = <&woe_ddr_reserved>", "WOE 32 MiB reserved window"),
    ("zte,restart-watchdog", "watchdog1 restarts the board"),
    ('board_info_name = "G7716V6"', "bdinfo board name"),
)
DISABLED_NODES = ("pwm", "i2c0", "i2c1", "watchdog0")
OKAY_NODES = ("watchdog1", "mdio1", "ssp0", "woe")


def strip_comments(text):
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


def brace_block(text, start):
    i = text.index("{", start)
    depth = 0
    for j in range(i, len(text)):
        if text[j] == "{":
            depth += 1
        elif text[j] == "}":
            depth -= 1
            if depth == 0:
                return text[i + 1:j]
    raise ValueError("unbalanced braces")


def node_body(clean, ref):
    """Body of `&label { ... }`, or None."""
    m = re.search(r"&" + re.escape(ref) + r"\s*\{", clean)
    return brace_block(clean, m.start()) if m else None


def parse_partitions(clean):
    m = re.search(r"partitions\s*\{", clean)
    if not m:
        return None
    body = brace_block(clean, m.start())
    parts = []
    for pm in re.finditer(r"partition@([0-9a-fA-F]+)\s*\{", body):
        b = brace_block(body, pm.start())
        label = re.search(r'label\s*=\s*"([^"]+)"', b)
        reg = re.search(r"reg\s*=\s*<\s*0x([0-9a-fA-F]+)\s+0x([0-9a-fA-F]+)\s*>", b)
        if not (label and reg):
            return None
        parts.append({
            "node": "partition@" + pm.group(1),
            "label": label.group(1),
            "offset": int(reg.group(1), 16),
            "size": int(reg.group(2), 16),
            "ro": re.search(r"\bread-only\s*;", b) is not None,
            "ubi": re.search(r'compatible\s*=\s*"linux,ubi"\s*;', b) is not None,
        })
    return parts


def parse_dtb_partitions(dump_text):
    """Parse the flat `N/P <path> :: key = value` dump of a reference DTB."""
    parts = {}
    for line in dump_text.splitlines():
        m = re.match(r"([NP]) /soc/spi@[0-9a-f]+/flash@0/partitions/partition@([0-9a-f]+)(?: :: (.*))?$",
                     line.strip())
        if not m:
            continue
        kind, addr, prop = m.groups()
        rec = parts.setdefault(addr, {
            "node": "partition@" + addr, "offset": int(addr, 16), "size": None,
            "label": None, "ro": False, "ubi": False,
        })
        if kind == "N":
            continue
        m2 = re.match(r"(.+?)\s*=\s*(.*)$", prop)
        if not m2:
            continue
        key, val = m2.group(1).strip(), m2.group(2)
        if key == "label":
            rec["label"] = val.strip()
        elif key == "reg":
            raw = bytes(int(x, 16) for x in val.split())
            if len(raw) == 8:
                rec["offset"] = int.from_bytes(raw[:4], "big")
                rec["size"] = int.from_bytes(raw[4:], "big")
        elif key == "read-only":
            rec["ro"] = True
        elif key == "compatible" and val.strip() == "linux,ubi":
            rec["ubi"] = True
    ordered = sorted(parts.values(), key=lambda p: p["offset"])
    for i, rec in enumerate(ordered):
        if rec["size"] is None:
            end = ordered[i + 1]["offset"] if i + 1 < len(ordered) else FLASH_END
            rec["size"] = end - rec["offset"]
    return ordered


def check_matches_dtb(dts_parts, dtb_parts):
    problems = []
    if len(dts_parts) != len(dtb_parts):
        problems.append("DTS has %d partitions, reference DTB has %d"
                        % (len(dts_parts), len(dtb_parts)))
    for got, ref in zip(sorted(dts_parts, key=lambda p: p["offset"]), dtb_parts):
        for key in ("label", "offset", "size", "ro", "ubi"):
            if got[key] != ref[key]:
                problems.append("partition '%s': DTS %s=%r vs reference DTB %r"
                                % (ref["label"], key, got[key], ref[key]))
    return problems


def defined_labels(clean):
    return set(re.findall(r"(?:^|[\s{])([A-Za-z_][A-Za-z0-9_]*):\s", clean))


def referenced_labels(clean):
    return set(re.findall(r"&([A-Za-z_][A-Za-z0-9_]*)", clean))


def check_dts(text, layout, dtsi_dir=None):
    problems = []
    clean = strip_comments(text)

    if "/dts-v1/;" not in clean:
        problems.append("missing /dts-v1/; header")
    if 'include "zx279133-xgpon-onu.dtsi"' not in text:
        problems.append("does not include zx279133-xgpon-onu.dtsi")

    comp = re.search(r"compatible\s*=\s*([^;]+);", clean)
    tokens = re.findall(r'"([^"]+)"', comp.group(1)) if comp else []
    for want in ("zte,g7716v6", "zte,zxhn-g7716v6", "zte,zx279133"):
        if want not in tokens:
            problems.append("compatible missing " + want)
    if tokens and tokens[0] != "zte,g7716v6":
        problems.append("compatible must start with zte,g7716v6")

    mem = re.search(r"memory@80000000\s*\{", clean)
    if not mem:
        problems.append("missing memory@80000000 node")
    else:
        body = brace_block(clean, mem.start())
        if not re.search(r"reg\s*=\s*<\s*0x0\s+0x80000000\s+0x0\s+0x40000000\s*>", body):
            problems.append("memory@80000000 is not 1 GiB @0x80000000")

    parts = parse_partitions(clean)
    if parts is None:
        problems.append("cannot parse &spifc fixed-partitions"
                        if "partitions" in clean else "missing &spifc partitions node")
    else:
        parts.sort(key=lambda p: p["offset"])
        want = expected_layout(layout)
        if len(parts) != len(want):
            problems.append("%s layout expects %d partitions, found %d: %s"
                            % (layout, len(want), len(parts),
                               ", ".join(p["label"] for p in parts)))
        for got, exp in zip(parts, want):
            label, offset, size, ro, ubi = exp
            tag = "partition '%s'" % label
            if got["label"] != label:
                problems.append("%s: expected label '%s', found '%s'"
                                % (got["node"], label, got["label"]))
                tag = got["node"]
            if (got["offset"], got["size"]) != (offset, size):
                problems.append("%s: reg 0x%x+0x%x, expected 0x%x+0x%x"
                                % (tag, got["offset"], got["size"], offset, size))
            if got["ro"] != ro:
                problems.append("%s: read-only=%s, expected %s"
                                % (tag, got["ro"], ro))
            if got["ubi"] != ubi:
                problems.append("%s: linux,ubi=%s, expected %s"
                                % (tag, got["ubi"], ubi))
        labels = [p["label"] for p in parts]
        if len(set(labels)) != len(labels):
            problems.append("duplicate partition labels: " + ", ".join(labels))
        cursor = 0
        for p in parts:
            if p["offset"] != cursor:
                problems.append("partition '%s' starts at 0x%x, expected 0x%x (gap/overlap)"
                                % (p["label"], p["offset"], cursor))
            cursor = p["offset"] + p["size"]
        if cursor != FLASH_END and parts:
            problems.append("partitions end at 0x%x, expected 0x%x" % (cursor, FLASH_END))

    for needle, why in REQUIRED_MARKERS:
        if needle not in clean:
            problems.append("missing %s (%s)" % (why, needle))

    # zte-fttrd picks UX3326 vs UX3326S from this single string; a second
    # declaration or the wrong chip name silently loads a 1344 B calibration
    # that does not exist on this board.
    bob_hits = re.findall(r'(?m)^\s*zte,fttr-bob\s*=\s*"([^"]*)"\s*;', clean)
    if bob_hits != ["ux3326s"]:
        problems.append('zte,fttr-bob must be declared once as "ux3326s" (found %r)' % (bob_hits,))

    for ref in DISABLED_NODES:
        body = node_body(clean, ref)
        if body is None:
            problems.append("missing &%s override" % ref)
        elif 'status = "disabled";' not in body:
            problems.append("&%s must be disabled" % ref)
    for ref in OKAY_NODES:
        body = node_body(clean, ref)
        if body is None:
            problems.append("missing &%s override" % ref)
        elif 'status = "okay";' not in body:
            problems.append("&%s must be okay" % ref)

    if re.search(r"&pon_port\s*\{", clean) is None:
        problems.append("missing &pon_port override")

    if "ux3326-reset-gpios" in clean:
        problems.append("ux3326-reset-gpios must not be claimed (ZX279201 GPIO6 is GN28L97 reset)")
    if re.search(r"(?m)^\s*zte,woe-offload\s*;", clean):
        problems.append("zte,woe-offload must stay disabled on this board")

    leds_m = re.search(r"\n\tleds\s*\{", clean)
    if not leds_m:
        problems.append("missing top-level leds node")
    else:
        leds = brace_block(clean, leds_m.start())
        lamp = re.findall(r"gpios\s*=\s*<&(gpio\d+)\s+(\d+)\s+(\w+)>", leds)
        if len(lamp) != 15:
            problems.append("expected 15 LEDs, found %d" % len(lamp))
        for bank, line, flags in lamp:
            if flags != "GPIO_ACTIVE_LOW":
                problems.append("LED on %s.%s is not GPIO_ACTIVE_LOW" % (bank, line))
        names = ["%s.%s" % (b, l) for b, l, _ in lamp]
        if len(set(names)) != len(names):
            problems.append("duplicate LED GPIO assignments")

    keys_m = re.search(r"\n\tkeys\s*\{", clean)
    if not keys_m:
        problems.append("missing top-level keys node")
    else:
        keys = brace_block(clean, keys_m.start())
        codes = re.findall(r"linux,code\s*=\s*<(KEY_[A-Z_]+)>", keys)
        if len(codes) != 3:
            problems.append("expected 3 keys, found %d" % len(codes))
        for code in ("KEY_RESTART", "KEY_WPS_BUTTON", "KEY_LIGHTS_TOGGLE"):
            if code not in codes:
                problems.append("missing key " + code)

    own = defined_labels(clean)
    refs = referenced_labels(clean)
    if dtsi_dir is not None:
        known = set(own)
        have_dtsi = True
        for name in DTSI_FILES:
            path = Path(dtsi_dir) / name
            if not path.is_file():
                have_dtsi = False
                break
            known |= defined_labels(strip_comments(path.read_text(encoding="utf-8")))
        if not have_dtsi:
            problems.append("cannot verify label references: dtsi files not found in %s" % dtsi_dir)
        else:
            for ref in sorted(refs - known):
                problems.append("references undefined label &%s" % ref)
    return problems


def _device_block(mk_text):
    m = re.search(r"(?ms)^define Device/zte_g7716v6\s*$.*?^endef\s*$", mk_text)
    return m.group(0) if m else None


def _joined_value(block, var):
    lines = block.splitlines()
    out = []
    for i, line in enumerate(lines):
        m = re.match(r"\s*%s\s*[:+]?=\s*(.*)$" % re.escape(var), line)
        if not m:
            continue
        value = m.group(1)
        while value.endswith("\\") and i + 1 < len(lines):
            i += 1
            value = value[:-1] + " " + lines[i]
        out.append(value.replace("\\", " "))
    return " ".join(out)


def check_mk(text, mesh_guard=None):
    problems = []
    block = _device_block(text)
    if block is None:
        return ["missing 'define Device/zte_g7716v6' ... 'endef' block"]
    for line in ("$(Device/zte-xgpon-onu-nand-ubi)",
                 "DEVICE_DTS := zx279133-zte-g7716v6",
                 "DEVICE_DTS_CONFIG := config-1",
                 "KERNEL_SIZE := 16384k"):
        if line not in block:
            problems.append("profile missing '%s'" % line)
    if not re.search(r"(?m)^TARGET_DEVICES \+= zte_g7716v6\s*$", text):
        problems.append("missing TARGET_DEVICES += zte_g7716v6")

    pkgs = set(_joined_value(block, "DEVICE_PACKAGES").split())
    for pkg in REQUIRED_PACKAGES:
        if pkg not in pkgs:
            problems.append("DEVICE_PACKAGES missing " + pkg)
    extra_zmesh = sorted(p for p in pkgs
                         if p.startswith("zmesh") and p not in REQUIRED_PACKAGES)
    if extra_zmesh:
        problems.append("unexpected zmesh* package(s): " + " ".join(extra_zmesh))

    supported = _joined_value(block, "SUPPORTED_DEVICES").split()
    if sorted(supported) != sorted(SUPPORTED):
        problems.append("SUPPORTED_DEVICES must be exactly '%s', found '%s'"
                        % (" ".join(SUPPORTED), " ".join(supported)))
    for bad in ("zte,zx279133", "zte,133"):
        if bad in supported:
            problems.append("SUPPORTED_DEVICES must not contain SoC-wide " + bad)

    for word in FORBIDDEN_MK:
        if word in text:
            problems.append("profile text must not mention %s" % word)

    if mesh_guard is not None:
        problems.extend("mesh guard: " + p for p in mesh_guard.check_board(text))
    return problems


def check_platform_sync(layout, platform_text):
    problems = []
    has_allkmods = all(s in platform_text for s in
                       ("0x01700000", "0x03000000", "0x04700000", "0x0b900000"))
    if layout == "allkmods":
        if not has_allkmods:
            problems.append("patch-g7716v6-platform.py does not enforce the allkmods geometry (kernel1 0x1700000+0x3000000, kernel2 0x4700000+0xb900000)")
    elif layout == "gwrt":
        if has_allkmods or "0x01700000" in platform_text and "0x03000000" in platform_text:
            problems.append("layout 'gwrt' selected but patch-g7716v6-platform.py still pins the allkmods geometry; retarget the guard before building")
    return problems


def load_mesh_guard():
    path = HERE / "check-g7716v6-mesh-selection.py"
    if not path.is_file():
        return None
    spec = importlib.util.spec_from_file_location("mesh_guard", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dts", type=Path, default=DEFAULT_DTS)
    ap.add_argument("--mk", type=Path, default=DEFAULT_MK)
    ap.add_argument("--layout", choices=LAYOUTS, default="allkmods")
    ap.add_argument("--zwrt-tree", type=Path, default=DEFAULT_ZWRT)
    ap.add_argument("--platform-script", type=Path, default=DEFAULT_PLATFORM)
    ap.add_argument("--dtb-dump", type=Path, default=DEFAULT_DTB_DUMP,
                    help="flat property dump of the reference allkmods DTB")
    args = ap.parse_args()

    problems = []
    dtsi_dir = args.zwrt_tree / DTSI_REL
    if not args.dts.is_file():
        problems.append("missing board DTS: %s" % args.dts)
    else:
        dts_text = args.dts.read_text(encoding="utf-8")
        problems.extend(check_dts(dts_text, args.layout,
                                  dtsi_dir if dtsi_dir.is_dir() else None))
        if not dtsi_dir.is_dir():
            problems.append("locked ZWRT dtsi dir not found: %s (label check skipped)" % dtsi_dir)
        if args.layout == "allkmods":
            if args.dtb_dump.is_file():
                dts_parts = parse_partitions(strip_comments(dts_text)) or []
                dtb_parts = parse_dtb_partitions(args.dtb_dump.read_text(encoding="utf-8"))
                if not dtb_parts:
                    problems.append("cannot parse reference DTB dump: %s" % args.dtb_dump)
                else:
                    problems.extend(check_matches_dtb(dts_parts, dtb_parts))
            else:
                print("note: reference DTB dump not found, geometry cross-check skipped")
    if not args.mk.is_file():
        problems.append("missing board profile: %s" % args.mk)
    else:
        problems.extend(check_mk(args.mk.read_text(encoding="utf-8"), load_mesh_guard()))
    if args.platform_script.is_file():
        problems.extend(check_platform_sync(args.layout,
                                           args.platform_script.read_text(encoding="utf-8")))

    for p in problems:
        print("FAIL: " + p)
    if problems:
        print("RESULT: FAIL (%d problem(s), layout=%s)" % (len(problems), args.layout))
        return 1
    print("OK: G7716V6 board DTS + profile consistent with layout '%s'" % args.layout)
    print("    (static checks only; DTS has NOT been compiled with dtc)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
