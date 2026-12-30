#!/usr/bin/env python3
"""Host tests for the .config / board Mk XXMesh selection guard."""
import importlib.util
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("guard", HERE / "check-g7716v6-mesh-selection.py")
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)

GOOD = {
    "zmeshd": "y", "zmeshd-ir": "y", "zmesh-ctl": "y", "zmesh-agent": "y",
    "luci-app-zmesh": "y", "luci-i18n-zmesh-zh-cn": "y",
    "zmesh-mod-easymesh": "y", "zmesh-mod-zte-oem": "y",
}


class ConfigTests(unittest.TestCase):
    def test_complete_set_passes(self):
        self.assertEqual(guard.check_config(dict(GOOD)), [])

    def test_missing_agent(self):
        cfg = dict(GOOD)
        cfg.pop("zmesh-agent")
        self.assertIn("required package not built in: zmesh-agent", guard.check_config(cfg))

    def test_agent_as_module_not_enough(self):
        cfg = dict(GOOD, **{"zmesh-agent": "m"})
        self.assertTrue(any("zmesh-agent" in p for p in guard.check_config(cfg)))

    def test_prplmesh_leak(self):
        cfg = dict(GOOD, prplmesh="y")
        self.assertEqual(guard.check_config(cfg), ["prplMesh must not be built: prplmesh"])

    def test_prplmesh_helper_leak(self):
        cfg = dict(GOOD, **{"prplmesh-helper": "y"})
        self.assertTrue(any("prplmesh-helper" in p for p in guard.check_config(cfg)))

    def test_backhaul_rejected(self):
        cfg = dict(GOOD, **{"zmesh-backhaul": "y"})
        self.assertTrue(any("zmesh-backhaul" in p for p in guard.check_config(cfg)))

    def test_unknown_zmesh_package(self):
        cfg = dict(GOOD, **{"zmesh-sched": "y"})
        self.assertTrue(any("zmesh-sched" in p for p in guard.check_config(cfg)))

    def test_unrelated_packages_ignored(self):
        cfg = dict(GOOD, kmod_mt7915e="y", dnsmasq="y")
        self.assertEqual(guard.check_config(cfg), [])

    def test_parse_config_ignores_comments(self):
        with self.subTest():
            from tempfile import NamedTemporaryFile
            text = "# CONFIG_PACKAGE_prplmesh is not set\nCONFIG_PACKAGE_zmesh-agent=y\n"
            with NamedTemporaryFile("w", suffix=".config", delete=False, encoding="utf-8") as f:
                f.write(text)
                name = f.name
            try:
                parsed = guard.parse_config(name)
            finally:
                Path(name).unlink()
            self.assertEqual(parsed, {"zmesh-agent": "y"})


class BoardTests(unittest.TestCase):
    def test_xxmesh_board_passes(self):
        text = "DEVICE_PACKAGES += zte-fttrd luci-app-zte-fttr zmesh-agent luci-app-zmesh\n"
        self.assertEqual(guard.check_board(text), [])

    def test_default_macro_expansion_rejected(self):
        text = "DEVICE_PACKAGES += $(ZTE_WIFI_MESH_PACKAGES) zmesh-agent\n"
        self.assertTrue(any("ZTE_WIFI_MESH_PACKAGES" in p for p in guard.check_board(text)))

    def test_prplmesh_listed_rejected(self):
        self.assertTrue(guard.check_board("DEVICE_PACKAGES += prplmesh\n"))

    def test_missing_agent(self):
        self.assertTrue(any("zmesh-agent" in p for p in guard.check_board("DEVICE_PACKAGES += luci-app-zmesh\n")))


if __name__ == "__main__":
    unittest.main(verbosity=2)
