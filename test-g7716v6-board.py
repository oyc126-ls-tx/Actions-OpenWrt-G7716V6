#!/usr/bin/env python3
"""Host tests for check-g7716v6-board.py (candidate DTS + profile guard)."""
import importlib.util
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("board_guard", HERE / "check-g7716v6-board.py")
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)

DTS = (HERE / "board" / "zx279133-zte-g7716v6.dts").read_text(encoding="utf-8")
MK = (HERE / "board" / "zte_g7716v6.mk").read_text(encoding="utf-8")
DTSI_DIR = HERE.parent / ".inspect" / "zwrt-source-locked" / guard.DTSI_REL


def dts_problems(text):
    return guard.check_dts(text, "allkmods", DTSI_DIR if DTSI_DIR.is_dir() else None)


class DtsTests(unittest.TestCase):
    def test_real_dts_passes(self):
        self.assertEqual(dts_problems(DTS), [])

    def test_layout_table_ends_at_flash_end(self):
        for name in guard.LAYOUTS:
            for label, offset, size, _ro, _ubi in guard.expected_layout(name):
                self.assertLessEqual(offset + size, guard.FLASH_END, label)
        last = guard.expected_layout("allkmods")[-1]
        self.assertEqual(last[1] + last[2], guard.FLASH_END)

    def test_kernel2_geometry_mismatch(self):
        bad = DTS.replace("reg = <0x04700000 0x0b900000>;", "reg = <0x04700000 0x0b800000>;")
        self.assertNotEqual(bad, DTS)
        self.assertTrue(any("kernel2" in p for p in dts_problems(bad)))

    def test_kernel1_must_be_read_only(self):
        bad = DTS.replace(
            """				label = "kernel1";
				reg = <0x01700000 0x03000000>;
				read-only;""",
            """				label = "kernel1";
				reg = <0x01700000 0x03000000>;""")
        self.assertNotEqual(bad, DTS)
        self.assertTrue(any("kernel1" in p and "read-only" in p for p in dts_problems(bad)))

    def test_middle_must_stay_writable(self):
        bad = DTS.replace(
            """				label = "middle";
				reg = <0x01100000 0x00600000>;""",
            """				label = "middle";
				reg = <0x01100000 0x00600000>;
				read-only;""")
        self.assertNotEqual(bad, DTS)
        self.assertTrue(any("middle" in p and "read-only" in p for p in dts_problems(bad)))

    def test_ux3326_reset_forbidden(self):
        bad = DTS.replace("\t\tzte,fttr-i2c = <&fttr_i2c>;",
                          "\t\tzte,fttr-i2c = <&fttr_i2c>;\n"
                          "\t\tux3326-reset-gpios = <&zx279201 6 GPIO_ACTIVE_LOW>;")
        self.assertNotEqual(bad, DTS)
        self.assertTrue(any("ux3326" in p for p in dts_problems(bad)))

    def test_fttr_bob_must_be_ux3326s(self):
        wrong = DTS.replace('zte,fttr-bob = "ux3326s";', 'zte,fttr-bob = "ux3326";')
        self.assertNotEqual(wrong, DTS)
        self.assertTrue(any("fttr-bob" in p for p in dts_problems(wrong)))
        missing = DTS.replace('\t\tzte,fttr-bob = "ux3326s";\n', "")
        self.assertNotEqual(missing, DTS)
        self.assertTrue(any("fttr-bob" in p for p in dts_problems(missing)))
        dup = DTS.replace('\t\tzte,fttr-bob = "ux3326s";',
                          '\t\tzte,fttr-bob = "ux3326s";\n\t\tzte,fttr-bob = "ux3326";')
        self.assertNotEqual(dup, DTS)
        self.assertTrue(any("fttr-bob" in p for p in dts_problems(dup)))

    def test_woe_offload_must_stay_commented(self):
        bad = DTS.replace("\t\t\t/* zte,woe-offload; */", "\t\t\tzte,woe-offload;")
        self.assertNotEqual(bad, DTS)
        self.assertTrue(any("woe-offload" in p for p in dts_problems(bad)))

    def test_ssp0_must_release_p1_1(self):
        bad = DTS.replace('pins = "p1-0", "p1-2", "p1-3", "p1-4";',
                          'pins = "p1-0", "p1-1", "p1-2", "p1-3", "p1-4";')
        self.assertNotEqual(bad, DTS)
        self.assertTrue(any("p1-1" in p for p in dts_problems(bad)))

    def test_undefined_label_reference(self):
        bad = DTS + '\n&no_such_phy {\n\tstatus = "okay";\n};\n'
        self.assertTrue(any("no_such_phy" in p for p in dts_problems(bad)))

    def test_missing_key(self):
        bad = DTS.replace("\t\t\tlinux,code = <KEY_LIGHTS_TOGGLE>;", "")
        self.assertNotEqual(bad, DTS)
        self.assertTrue(any("KEY_LIGHTS_TOGGLE" in p for p in dts_problems(bad)))

    def test_gwrt_layout_rejected_for_allkmods_dts(self):
        self.assertTrue(guard.check_dts(DTS, "gwrt", DTSI_DIR if DTSI_DIR.is_dir() else None))


class MkTests(unittest.TestCase):
    def test_real_mk_passes(self):
        self.assertEqual(guard.check_mk(MK, guard.load_mesh_guard()), [])

    def test_missing_zmesh_agent(self):
        bad = MK.replace("zmesh-agent ", "")
        self.assertNotEqual(bad, MK)
        self.assertTrue(any("zmesh-agent" in p for p in guard.check_mk(bad, guard.load_mesh_guard())))

    def test_prplmesh_default_macro_rejected(self):
        bad = MK.replace("zmeshd zmeshd-ir", "$(ZTE_WIFI_MESH_PACKAGES) zmeshd zmeshd-ir")
        problems = guard.check_mk(bad, guard.load_mesh_guard())
        self.assertTrue(any("ZTE_WIFI_MESH_PACKAGES" in p for p in problems))

    def test_soc_wide_supported_device_rejected(self):
        bad = MK.replace("SUPPORTED_DEVICES := zte,g7716v6 zte,zxhn-g7716v6",
                         "SUPPORTED_DEVICES := zte,g7716v6 zte,zxhn-g7716v6 zte,zx279133")
        self.assertTrue(any("zte,zx279133" in p for p in guard.check_mk(bad)))

    def test_wrong_template(self):
        bad = MK.replace("$(Device/zte-xgpon-onu-nand-ubi)", "$(Device/zte-xgpon-onu-zxboot)")
        self.assertTrue(any("zte-xgpon-onu-nand-ubi" in p for p in guard.check_mk(bad)))

    def test_platform_sync_allkmods(self):
        text = "0x01700000 0x03000000 0x04700000 0x0b900000"
        self.assertEqual(guard.check_platform_sync("allkmods", text), [])

    def test_platform_sync_gwrt_flags_stale_guard(self):
        text = "0x01700000 0x03000000 0x04700000 0x0b900000"
        self.assertTrue(guard.check_platform_sync("gwrt", text))

    def test_platform_sync_missing_geometry(self):
        self.assertTrue(guard.check_platform_sync("allkmods", "kernel1 kernel2"))


class DtbDumpTests(unittest.TestCase):
    """Cross-check against the flat property dump of the allkmods FIT DTB."""

    DUMP = HERE.parent / ".inspect" / "g7716v6-allkmods-dtb.clean.txt"

    def setUp(self):
        if not self.DUMP.is_file():
            self.skipTest("reference DTB dump not present: %s" % self.DUMP)

    def test_reference_dump_matches_allkmods_layout(self):
        parts = guard.parse_dtb_partitions(self.DUMP.read_text(encoding="utf-8"))
        got = [(p["label"], p["offset"], p["size"], p["ro"], p["ubi"]) for p in parts]
        self.assertEqual(got, list(guard.expected_layout("allkmods")))

    def test_empty_read_only_line_is_boolean_true(self):
        dump = (
            "N /soc/spi@10d0f000/flash@0/partitions/partition@0\n"
            "P /soc/spi@10d0f000/flash@0/partitions/partition@0 :: label = u-boot\n"
            "P /soc/spi@10d0f000/flash@0/partitions/partition@0 :: read-only = \n"
            "P /soc/spi@10d0f000/flash@0/partitions/partition@0 :: reg = 00 00 00 00 00 30 00 00\n"
        )
        parts = guard.parse_dtb_partitions(dump)
        self.assertEqual(len(parts), 1)
        self.assertTrue(parts[0]["ro"])
        self.assertEqual(parts[0]["size"], 0x300000)

    def test_missing_reg_derives_size_from_next_partition(self):
        dump = (
            "P /soc/spi@10d0f000/flash@0/partitions/partition@0 :: label = a\n"
            "P /soc/spi@10d0f000/flash@0/partitions/partition@100000 :: label = b\n"
        )
        parts = guard.parse_dtb_partitions(dump)
        self.assertEqual([p["size"] for p in parts],
                         [0x100000, guard.FLASH_END - 0x100000])

    def test_check_matches_dtb_reports_geometry_drift(self):
        dts_parts = guard.parse_partitions(guard.strip_comments(DTS))
        dtb_parts = [dict(p) for p in guard.parse_dtb_partitions(self.DUMP.read_text(encoding="utf-8"))]
        self.assertEqual(guard.check_matches_dtb(dts_parts, dtb_parts), [])
        dtb_parts[5]["ro"] = True  # pretend the reference DTB had middle read-only
        problems = guard.check_matches_dtb(dts_parts, dtb_parts)
        self.assertTrue(any("middle" in p and "ro=" in p for p in problems))


if __name__ == "__main__":
    unittest.main(verbosity=2)
