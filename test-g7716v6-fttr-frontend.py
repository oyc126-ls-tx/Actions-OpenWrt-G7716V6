#!/usr/bin/env python3
"""Host tests for check-g7716v6-fttr-frontend.py (mutations on a temp copy)."""
import importlib.util
import json
import shutil
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("fttr_guard", HERE / "check-g7716v6-fttr-frontend.py")
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)

SRC_TREE = HERE.parent / ".inspect" / "zwrt-source-locked"
SRC_PKG = SRC_TREE / guard.FTTR_REL


@unittest.skipUnless(SRC_PKG.is_dir(), "pinned ZWRT checkout not present")
class FttrFrontendTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="fttr-frontend-"))
        self.pkg = self.tmp / guard.FTTR_REL
        self.pkg.parent.mkdir(parents=True)
        shutil.copytree(SRC_PKG, self.pkg)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def problems(self):
        return guard.check_tree(self.tmp)

    def edit(self, rel, old, new, count=1):
        p = self.pkg / rel
        text = p.read_text(encoding="utf-8")
        self.assertIn(old, text)
        p.write_text(text.replace(old, new, count), encoding="utf-8")

    def test_real_package_passes(self):
        self.assertEqual(self.problems(), [])

    def test_unwrapped_zmesh_call_detected(self):
        self.edit(guard.API_REL, "L.resolveDefault(callZmeshDashboard(), null)", "callZmeshDashboard()")
        self.assertTrue(any("resolveDefault" in p for p in self.problems()))

    def test_second_zmesh_callsite_in_view(self):
        p = self.pkg / guard.VIEWS_REL / "zte-fttr" / "overview.js"
        p.write_text(p.read_text(encoding="utf-8") + "\nvar leak = callZmeshDashboard();\n", encoding="utf-8")
        self.assertTrue(any("overview.js" in p and "zmesh" in p for p in self.problems()))

    def test_missing_ucode_method_detected(self):
        self.edit(guard.UCODE_REL, "\tolt_action: {", "\tolt_action_x: {")
        self.assertTrue(any("ACL" in p and "olt_action" in p for p in self.problems()))

    def test_unexpected_acl_ubus_object(self):
        acl_path = self.pkg / guard.ACL_REL
        acl = json.loads(acl_path.read_text(encoding="utf-8"))
        acl["luci-app-zte-fttr"]["read"]["ubus"]["luci.other"] = ["x"]
        acl_path.write_text(json.dumps(acl), encoding="utf-8")
        self.assertTrue(any("luci.other" in p for p in self.problems()))

    def test_missing_view_file(self):
        (self.pkg / guard.VIEWS_REL / "zte-fttr" / "overview.js").unlink()
        self.assertTrue(any("overview" in p for p in self.problems()))

    def test_topology_store_mention_rejected(self):
        p = self.pkg / guard.API_REL
        p.write_text(p.read_text(encoding="utf-8") + "\n/* topology_store */\n", encoding="utf-8")
        self.assertTrue(any("topology_store" in p for p in self.problems()))

    def test_ucode_zmesh_reference_rejected(self):
        p = self.pkg / guard.UCODE_REL
        p.write_text(p.read_text(encoding="utf-8") + "\n// ubus call zmesh\n", encoding="utf-8")
        self.assertTrue(any("ucode" in p and "zmesh" in p for p in self.problems()))


if __name__ == "__main__":
    unittest.main(verbosity=2)
