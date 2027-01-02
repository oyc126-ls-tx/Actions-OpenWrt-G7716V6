#!/usr/bin/env python3
"""Host tests for patch-g7716v6-fttr.py (apply / idempotency / anchor guard)."""
import importlib.util
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("fttr_hints", HERE / "patch-g7716v6-fttr.py")
hints = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hints)


def _fixture():
    for cand in (HERE.parent / "zwrt-source-locked",
                 HERE / ".inspect" / "zwrt-source-locked"):
        pkg = cand / "package" / "zte" / "luci-app-zte-fttr"
        if pkg.is_dir():
            return pkg
    return None


SRC_PKG = _fixture()


@unittest.skipUnless(SRC_PKG, "upstream luci-app-zte-fttr fixture not present")
class FttrHintTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="fttr-hints-"))
        self.pkg = self.tmp / "luci-app-zte-fttr"
        shutil.copytree(SRC_PKG, self.pkg)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_apply_and_idempotent(self):
        changed = hints.apply(self.pkg)
        self.assertEqual(len(changed), 3)
        api = (self.pkg / hints.API).read_text(encoding="utf-8")
        self.assertIn("function oltTxTone(v) {", api)
        self.assertIn("\toltTxRange: oltTxRange,\n", api)
        ov = (self.pkg / hints.OVERVIEW).read_text(encoding="utf-8")
        self.assertIn("api.oltTxRange() ]) : ''", ov)
        opt = (self.pkg / hints.OPTICAL).read_text(encoding="utf-8")
        self.assertIn("占位实现", opt)
        self.assertEqual(hints.apply(self.pkg), [])
        self.assertNotIn("\r", api)

    def test_anchor_miss_is_fatal(self):
        p = self.pkg / hints.OPTICAL
        p.write_text(p.read_text(encoding="utf-8").replace("1490nm 连续发光功率", "1490nm 发光"),
                     encoding="utf-8", newline="\n")
        with self.assertRaises(SystemExit):
            hints.apply(self.pkg)

    @unittest.skipUnless(shutil.which("node"), "node not installed")
    def test_tx_window_labels_via_node(self):
        hints.apply(self.pkg)
        api = (self.pkg / hints.API).read_text(encoding="utf-8")
        js = (api[api.index("var OLT_TX_MIN_DBM"):api.index("function fmtBytes")]
              + "\nconsole.log(JSON.stringify([oltTxTone(-2.11), oltTxTone(-3), oltTxTone(2),"
                " oltTxTone(-4.2), oltTxTone(-8), oltTxTone(-40), oltTxTone(null),"
                " oltTxLabel(-2.11), oltTxLabel(-8), oltTxRange()]));\n")
        out = subprocess.run(["node", "-e", js], capture_output=True, text=True, check=True).stdout
        self.assertEqual(json.loads(out),
                         ["ok", "ok", "ok", "warn", "err", "muted", "muted",
                          "标称范围内", "超出标称", "-3 ~ +2 dBm"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
