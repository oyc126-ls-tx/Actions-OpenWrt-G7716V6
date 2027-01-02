#!/usr/bin/env python3
"""Replace same-name ZWRT packages with pinned XXMesh sources; no hardware access.

Only package/fxfall/zmesh and zmesh-agent are replaced. Originals are retained
under .hyfy-original-packages. This is package preparation, not a firmware build.
"""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

XXMESH_SHA = "dfa7abb8bd021463d7dbf68a1e1638ce18e42a71"
AGENT_SHA = "a5181cd4c22c9b7c99aff51b7a6cb4f208ca4377"
ZWRT_SHA = "7881a42bb6e71e46e6e44636008aa8ec60dc94bf"


def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args], text=True).strip()


def verify_agent_init(path):
    text = path.read_text(encoding="utf-8")
    for anchor in (
        '[ -x /etc/init.d/prplmesh ] &&',
        'ctrl_role=$(uci -q get zmesh.global.role',
        'ctrl_state=$(uci -q get zmesh.global.onboard_state',
        'fttr_opt=""',
    ):
        if anchor not in text:
            raise ValueError("missing pinned agent boot guard: " + anchor)


def prepare(source, xxmesh, agent):
    roots = ((source, ZWRT_SHA), (xxmesh, XXMESH_SHA), (agent, AGENT_SHA))
    if len({str(p.resolve()) for p, _ in roots}) != 3:
        raise ValueError("three separate checkouts are required")
    for root, sha in roots:
        if git(root, "rev-parse", "HEAD") != sha:
            raise ValueError("unexpected commit: " + str(root))
        if git(root, "status", "--porcelain"):
            raise ValueError("refusing dirty source checkout: " + str(root))
    packages = source / "package/fxfall"
    backup = source / ".hyfy-original-packages"
    if backup.exists():
        raise ValueError("package backup already exists; refusing repeated preparation")
    for name in ("zmesh", "zmesh-agent"):
        if not (packages / name).is_dir() or (packages / name).is_symlink():
            raise ValueError("missing or symlinked original package: " + name)
    for root, rel in (
        (xxmesh, "zmesh/Makefile"), (xxmesh, "luci-app-zmesh/Makefile"),
        (agent, "zmesh-agent/Makefile"),
    ):
        if not (root / rel).is_file():
            raise ValueError("missing source package: " + rel)
    verify_agent_init(agent / "zmesh-agent/files/zmesh-agent.init")
    config = (xxmesh / "zmesh/files/zmesh.config").read_text(encoding="utf-8")
    if "option enabled '0'" not in config:
        raise ValueError("expected pinned XXMesh default-off config")

    # Stage all copies before replacing package directories. No source deletion.
    stage = Path(tempfile.mkdtemp(prefix=".hyfy-xxmesh-stage-", dir=source))
    (stage / "zmesh").mkdir()
    (stage / "zmesh-agent").mkdir()
    shutil.copytree(xxmesh / "zmesh", stage / "zmesh/zmesh")
    shutil.copytree(xxmesh / "luci-app-zmesh", stage / "zmesh/luci-app-zmesh")
    shutil.copytree(agent / "zmesh-agent", stage / "zmesh-agent/zmesh-agent")
    shutil.copy2(xxmesh / "LICENSE", stage / "zmesh/LICENSE")
    shutil.copy2(agent / "LICENSE", stage / "zmesh-agent/LICENSE")
    cfg = stage / "zmesh/zmesh/files/zmesh.config"
    cfg.write_text(config + "\toption auto_adopt_fttr '0'\n", encoding="utf-8", newline="\n")
    # Keep the actual upstream startup logic and default OpenWrt backend.
    backup.mkdir()
    for name in ("zmesh", "zmesh-agent"):
        (packages / name).rename(backup / name)
        (stage / name).rename(packages / name)
    stage.rmdir()
    manifest = {
        "zwrt": ZWRT_SHA, "xxmesh": XXMESH_SHA, "agent": AGENT_SHA,
        "mesh_default_enabled": False, "auto_adopt_fttr": False,
        "originals": ".hyfy-original-packages",
        "scope": "package source preparation only; no DTS/profile/flash changes",
    }
    (backup / "sources.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("xxmesh", type=Path)
    parser.add_argument("agent", type=Path)
    args = parser.parse_args()
    result = prepare(*(p.resolve() for p in (args.source, args.xxmesh, args.agent)))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
