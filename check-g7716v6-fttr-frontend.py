#!/usr/bin/env python3
"""Static check: luci-app-zte-fttr must stay usable without ZWRT's luci.zmesh.

In the pinned ZWRT 770b9f0 tree the FTTR frontend makes exactly one call into
luci.zmesh (get_dashboard) purely to enrich ONU names/addresses. That call is
wrapped in L.resolveDefault(..., null), so with the pinned XXMesh build the
page still loads with local data.

ZWRT 7881a42 adds an optional floor-plan card on top of the newer upstream
zmesh (L.require('zmesh.floorplan') plus L.require('zmesh.api').ensureTopoStore,
ACL grants get_topology_store / save_topology_store). The card is guarded by
.catch() and hidden when the module is absent, which is what the pinned XXMesh
release (no zmesh.floorplan) triggers. This script pins that property and the
rpcd/ACL/menu wiring. Read-only.
"""
import argparse
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_TREE = HERE.parent / ".inspect" / "zwrt-source-locked"
FTTR_REL = Path("package/zte/luci-app-zte-fttr")
API_REL = Path("htdocs/luci-static/resources/zte-fttr/api.js")
UCODE_REL = Path("root/usr/share/rpcd/ucode/luci.zte_fttr")
ACL_REL = Path("root/usr/share/rpcd/acl.d/luci-app-zte-fttr.json")
MENU_REL = Path("root/usr/share/luci/menu.d/luci-app-zte-fttr.json")
VIEWS_REL = Path("htdocs/luci-static/resources/view")
RPC_RE = re.compile(r"rpc\.declare\(\{\s*object:\s*'([^']+)',\s*method:\s*'([^']+)'", re.S)
METHOD_RE = re.compile(r"(?m)^\t([a-z_]+): \{")


def read(path):
    return path.read_text(encoding="utf-8", errors="replace")


def check_tree(tree):
    pkg = Path(tree) / FTTR_REL
    if not pkg.is_dir():
        return ["luci-app-zte-fttr not found under %s" % tree]
    problems = []

    api_path = pkg / API_REL
    if not api_path.is_file():
        return ["missing %s" % API_REL]
    api = read(api_path)

    # 1. exactly one zmesh RPC declaration, get_dashboard, guarded by resolveDefault
    declares = RPC_RE.findall(api)
    zmesh_decl = [m for obj, m in declares if obj == "luci.zmesh"]
    if zmesh_decl != ["get_dashboard"]:
        problems.append("api.js must declare exactly one luci.zmesh RPC (get_dashboard), found %r" % zmesh_decl)
    if "L.resolveDefault(callZmeshDashboard(), null)" not in api:
        problems.append("api.js: luci.zmesh call is not wrapped in L.resolveDefault(callZmeshDashboard(), null)")
    if len(re.findall(r"callZmeshDashboard\(\)", api)) != 1:
        problems.append("api.js: callZmeshDashboard() must be invoked exactly once (the resolveDefault wrapper)")
    if "(zmeshData && Array.isArray(zmeshData.nodes))" not in api:
        problems.append("api.js: enrichDashboardWithZmesh must tolerate a null zmesh reply")

    # 2. zmesh stays optional. Only api.js may talk to luci.zmesh
    #    unconditionally; 7881a42's optional floor-plan card lives in
    #    overview.js + floorplan.js and must keep its L.require/catch guard.
    guarded_js = {
        "htdocs/luci-static/resources/view/zte-fttr/overview.js": (
            "L.require('zmesh.floorplan')", ".catch(function() {",
            "self._floorplan = null;", "if (!this._floorplan)", "return '';"),
        "htdocs/luci-static/resources/zte-fttr/floorplan.js": (),
    }
    for path in sorted(pkg.rglob("*")):
        if not path.is_file() or path.suffix not in (".js", ".uc", ".json", ".sh", ".css"):
            continue
        text = read(path)
        rel = path.relative_to(pkg).as_posix()
        scan = re.sub(r"/\*.*?\*/", "", text, flags=re.S) if path.suffix == ".css" else text
        if "topology_store" in scan and rel != ACL_REL.as_posix():
            problems.append("%s mentions topology_store outside api.js/ACL" % rel)
        if "zmesh" in scan.lower() and rel not in (API_REL.as_posix(), ACL_REL.as_posix(), *guarded_js):
            problems.append("%s references zmesh outside api.js/ACL" % rel)
    for rel, needles in guarded_js.items():
        path = pkg / rel
        if not path.is_file():
            continue
        text = read(path)
        if "zmesh" not in text.lower():
            continue
        if rel.endswith("floorplan.js"):
            if "rpc.declare" in text or "luci.zmesh" in text:
                problems.append("%s must not declare or call luci.zmesh RPCs" % rel)
            continue
        for needle in needles:
            if needle not in text:
                problems.append("%s: optional zmesh card lost its guard (%s)" % (rel, needle))
        if "zmesh.api" in text and ".catch(function() {})" not in text:
            problems.append("%s: zmesh.api call is not wrapped in a catch" % rel)

    # 3. rpcd ucode methods match ACL and api.js
    ucode_path = pkg / UCODE_REL
    if not ucode_path.is_file():
        return problems + ["missing %s" % UCODE_REL]
    ucode = read(ucode_path)
    if "zmesh" in ucode.lower():
        problems.append("rpcd ucode must not touch zmesh")
    if "^(luci\\.|file$|session$|uci$|iwinfo$)" not in ucode:
        problems.append("rpcd ucode lost its anti-deadlock guard against calling luci.* objects")
    if "return { 'luci.zte_fttr': methods };" not in ucode:
        problems.append("rpcd ucode no longer exports luci.zte_fttr")
    methods = set(METHOD_RE.findall(ucode))

    acl_path = pkg / ACL_REL
    if not acl_path.is_file():
        problems.append("missing %s" % ACL_REL)
    else:
        acl = json.loads(read(acl_path)).get("luci-app-zte-fttr", {})
        read_ubus = acl.get("read", {}).get("ubus", {})
        write_ubus = acl.get("write", {}).get("ubus", {})
        for obj in set(read_ubus) | set(write_ubus):
            if obj not in ("luci.zte_fttr", "luci.zmesh"):
                problems.append("ACL grants unexpected ubus object " + obj)
        for obj, methods_by_acl in (("luci.zte_fttr", set(read_ubus.get("luci.zte_fttr", [])) |
                                                   set(write_ubus.get("luci.zte_fttr", []))),):
            if methods_by_acl != methods:
                problems.append("ACL %s methods %s != ucode methods %s"
                                % (obj, sorted(methods_by_acl), sorted(methods)))
        zmesh_read = set(read_ubus.get("luci.zmesh") or [])
        if "get_dashboard" not in zmesh_read or not zmesh_read <= {"get_dashboard", "get_topology_store"}:
            problems.append("ACL luci.zmesh read grants must be get_dashboard (+ optional get_topology_store), found %r"
                            % sorted(zmesh_read))
        zmesh_write = set(write_ubus.get("luci.zmesh") or [])
        if not zmesh_write <= {"save_topology_store"}:
            problems.append("ACL luci.zmesh write grants must be empty or save_topology_store only, found %r"
                            % sorted(zmesh_write))

    declared_fttr = {m for obj, m in declares if obj == "luci.zte_fttr"}
    if not declared_fttr <= methods:
        problems.append("api.js calls methods the ucode does not export: %s"
                        % sorted(declared_fttr - methods))

    # 4. every menu view exists
    menu_path = pkg / MENU_REL
    if not menu_path.is_file():
        problems.append("missing %s" % MENU_REL)
    else:
        menu = json.loads(read(menu_path))
        for name, node in menu.items():
            action = node.get("action") or {}
            if action.get("type") == "view":
                view = pkg / VIEWS_REL / (action.get("path", "") + ".js")
                if not view.is_file():
                    problems.append("menu %s points to missing view %s" % (name, action.get("path")))
    return problems


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--tree", type=Path, default=DEFAULT_TREE,
                    help="ZWRT checkout containing package/zte/luci-app-zte-fttr")
    args = ap.parse_args()
    problems = check_tree(args.tree)
    for item in problems:
        print("FAIL: " + item)
    if problems:
        print("RESULT: FAIL (%d problem(s))" % len(problems))
        return 1
    print("OK: luci-app-zte-fttr is usable without luci.zmesh (single optional get_dashboard, resolved to null)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
