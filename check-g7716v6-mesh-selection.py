#!/usr/bin/env python3
"""Refuse a build config that is not the pinned XXMesh set.

Checks a generated .config (and optionally a board .mk) so a G7716V6 image
cannot silently ship prplMesh, the ZWRT zmesh-backhaul helper, or package
names the pinned XXMesh tree does not define. Read-only; no build is run.
"""
import argparse
import re
from pathlib import Path

REQUIRED = ("zmeshd", "zmeshd-ir", "zmesh-ctl", "zmesh-agent", "luci-app-zmesh")
OPTIONAL = ("luci-i18n-zmesh-zh-cn",)
# zmesh-backhaul is ZWRT-only glue for 802.11s and is not part of the pinned
# XXMesh release; nothing in that tree provides it.
FORBIDDEN_EXPLICIT = ("zmesh-backhaul",)
MODULE_RE = re.compile(r"zmesh-mod-[a-z0-9-]+")
CONFIG_RE = re.compile(r"^CONFIG_PACKAGE_([A-Za-z0-9_.+-]+)=(y|m)$")


def parse_config(path):
    enabled = {}
    for raw in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        match = CONFIG_RE.match(raw.strip())
        if match:
            enabled[match.group(1)] = match.group(2)
    return enabled


def check_config(enabled):
    problems = []
    for name in REQUIRED:
        if enabled.get(name) != "y":
            problems.append("required package not built in: " + name)
    for name in sorted(enabled):
        if "prplmesh" in name.lower():
            problems.append("prplMesh must not be built: " + name)
        elif name in FORBIDDEN_EXPLICIT:
            problems.append("package outside pinned XXMesh: " + name)
        elif name.startswith("zmesh"):
            known = name in REQUIRED or name in OPTIONAL or name == "zmesh" or MODULE_RE.fullmatch(name)
            if not known:
                problems.append("package the pinned tree does not define: " + name)
    return problems


def check_board(text):
    problems = []
    if "ZTE_WIFI_MESH_PACKAGES" in text:
        problems.append("board must not expand ZTE_WIFI_MESH_PACKAGES (prplMesh)")
    if "prplmesh" in text:
        problems.append("board must not install prplmesh")
    if "zmesh-backhaul" in text:
        problems.append("board must not install zmesh-backhaul")
    if "zmesh-agent" not in text:
        problems.append("board does not install zmesh-agent")
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path)
    parser.add_argument("--board-mk", type=Path)
    args = parser.parse_args()
    problems = check_config(parse_config(args.config))
    if args.board_mk:
        problems += check_board(args.board_mk.read_text(encoding="utf-8"))
    if problems:
        for item in problems:
            print("FAIL: " + item)
        return 1
    print("OK: pinned XXMesh selection, no prplMesh leak")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
