#!/usr/bin/env python3
"""Install the Hyfy G7716V6 board files into a pinned ZWRT source checkout.

Copies (source-only, never flashes, never edits the .config):
  board/zx279133-zte-g7716v6.dts -> target/linux/zte/files/arch/arm64/boot/dts/zte/
  board/zte_g7716v6.mk           -> target/linux/zte/image/boards/community/

Refuses to run on a checkout whose HEAD is not the pinned ZWRT commit and
refuses to overwrite a different pre-existing file unless --force is given
(the original is then kept next to it as *.hyfy-bak).
"""
import argparse
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PINNED_ZWRT = "7881a42bb6e71e46e6e44636008aa8ec60dc94bf"
DTS_DIR = Path("target/linux/zte/files/arch/arm64/boot/dts/zte")
MK_DIR = Path("target/linux/zte/image/boards/community")
PAIRS = (
    (HERE / "board" / "zx279133-zte-g7716v6.dts", DTS_DIR, "zx279133-zte-g7716v6.dts"),
    (HERE / "board" / "zte_g7716v6.mk", MK_DIR, "zte_g7716v6.mk"),
)


def git_head(tree):
    try:
        out = subprocess.run(["git", "-C", str(tree), "rev-parse", "HEAD"],
                             check=True, capture_output=True, text=True)
    except (OSError, subprocess.CalledProcessError) as exc:
        raise SystemExit("not a git checkout: %s (%s)" % (tree, exc))
    return out.stdout.strip()


def install(src, dst_dir, name, force):
    dst = dst_dir / name
    data = src.read_bytes().replace(b"\r\n", b"\n")
    if dst.exists():
        if dst.read_bytes() == data:
            print("unchanged  %s" % dst)
            return False
        if not force:
            raise SystemExit("refusing to overwrite %s (use --force)" % dst)
        backup = dst.with_suffix(dst.suffix + ".hyfy-bak")
        if not backup.exists():
            shutil.copy2(dst, backup)
            print("backup     %s" % backup)
        dst.write_bytes(data)
        print("replaced   %s" % dst)
        return True
    dst.write_bytes(data)
    print("installed  %s" % dst)
    return True


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("zwrt_tree", type=Path, help="ZWRT checkout (pinned 770b9f0)")
    ap.add_argument("--force", action="store_true", help="overwrite differing files")
    ap.add_argument("--allow-other-head", action="store_true",
                    help="skip the pinned-commit check (not recommended)")
    args = ap.parse_args()

    tree = args.zwrt_tree.resolve()
    if not tree.is_dir():
        raise SystemExit("no such directory: %s" % tree)
    head = git_head(tree)
    if head != PINNED_ZWRT and not args.allow_other_head:
        raise SystemExit("HEAD %s is not the pinned ZWRT %s" % (head[:12], PINNED_ZWRT[:12]))

    for src, rel, name in PAIRS:
        if not src.is_file():
            raise SystemExit("missing source file: %s" % src)
        dst_dir = tree / rel
        if not dst_dir.is_dir():
            raise SystemExit("destination directory missing (wrong tree?): %s" % dst_dir)

    changed = 0
    for src, rel, name in PAIRS:
        changed += int(install(src, tree / rel, name, args.force))

    print("")
    print("board files staged in %s" % tree)
    print("HEAD %s%s" % (head[:12], "" if head == PINNED_ZWRT else " (unpinned)"))
    print("next: run ./check-g7716v6-board.py, then prepare-g7716v6-xxmesh.py,")
    print("      then patch-g7716v6-platform.py; flash entry stays locked")
    return 0


if __name__ == "__main__":
    sys.exit(main())
