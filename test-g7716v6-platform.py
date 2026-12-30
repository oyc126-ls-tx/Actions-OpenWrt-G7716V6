#!/usr/bin/env python3
"""Host-side tests. No router access or flash tools are invoked."""
import importlib.util
from pathlib import Path
import subprocess
import unittest

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('platform_patch', HERE / 'patch-g7716v6-platform.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
BASE = '''zte_board_name() { :; }
platform_check_image() {
	case "$(zte_board_name)" in
		*) return 0 ;;
	esac
}
platform_do_upgrade() {
	case "$(zte_board_name)" in
		*) return 0 ;;
	esac
}
'''
MOCKS = r'''
v() { echo "$*" >&2; }
zte_board_name() { echo "${BOARD:-zte,g7716v6}"; }
find_mtd_index() { case "$1" in kernel1) echo 6 ;; kernel2) echo 7 ;; esac; }
cat() {
 case "$1" in
 /sys/class/mtd/mtd6/offset) echo 24117248 ;;
 /sys/class/mtd/mtd6/size) echo 50331648 ;;
 /sys/class/mtd/mtd6/flags) echo "${K1FLAGS:-0x800}" ;;
 /sys/class/mtd/mtd7/offset) echo "${K2OFFSET:-74448896}" ;;
 /sys/class/mtd/mtd7/size) echo 193986560 ;;
 *) command cat "$@" ;;
 esac
}
zte_mtd_is_writeable() { [ "${K2WRITABLE:-1}" = 1 ]; }
zte_find_ubi() { [ "${ATTACHED:-1}" = 1 ] && echo ubi0; }
zte_find_ubi_vol() { [ "$2" != "${MISSING:-none}" ] && echo "ubi0_$2"; }
identify_if_gzip() { :; }
nand_verify_tar_file() { [ "${VALIDTAR:-1}" = 1 ]; }
nand_do_platform_check() {
 [ "$1" = zte_g7716v6 ] || return 1
 [ "${CONTROL:-1}" = 1 ]
}
identify_tar() {
 case "$3" in */kernel) echo "${KTYPE:-fit}" ;; */root) echo squashfs ;; esac
}
tar() {
 if [ "$1" = tf ]; then
  printf '%b\n' "${DIRS:-sysupgrade-zte_g7716v6/}"
 else
  printf '%4096s' x
 fi
}
nand_do_upgrade() { echo 'UNEXPECTED FLASH CALL' >&2; return 99; }
'''


class PlatformTests(unittest.TestCase):
    def run_shell(self, command, **values):
        assignments = '\n'.join(f"{key}='{value}'" for key, value in values.items())
        # /dev/null stands in for an image; tar/identify are mocked above.
        script = module.patch(BASE) + MOCKS + assignments + '\n' + command
        result = subprocess.run(['bash', '-c', script], capture_output=True, text=True)
        self.assertNotIn('UNEXPECTED FLASH CALL', result.stderr)
        return result.returncode

    def test_expected_layout(self):
        self.assertEqual(self.run_shell('zte_g7716v6_check_layout'), 0)

    def test_wrong_board(self):
        self.assertNotEqual(self.run_shell('zte_g7716v6_check_layout', BOARD='zte,g7715v5'), 0)

    def test_wrong_offset(self):
        self.assertNotEqual(self.run_shell('zte_g7716v6_check_layout', K2OFFSET='40894464'), 0)

    def test_unprotected_kernel1(self):
        self.assertNotEqual(self.run_shell('zte_g7716v6_check_layout', K1FLAGS='0xc00'), 0)

    def test_readonly_kernel2(self):
        self.assertNotEqual(self.run_shell('zte_g7716v6_check_layout', K2WRITABLE='0'), 0)

    def test_unattached_ubi(self):
        self.assertNotEqual(self.run_shell('zte_g7716v6_check_layout', ATTACHED='0'), 0)

    def test_missing_volume(self):
        for volume in ('kernel', 'rootfs', 'rootfs_data'):
            with self.subTest(volume=volume):
                self.assertNotEqual(self.run_shell('zte_g7716v6_check_layout', MISSING=volume), 0)

    def test_valid_candidate(self):
        self.assertEqual(self.run_shell('platform_check_image /dev/null'), 0)

    def test_foreign_directory(self):
        self.assertEqual(self.run_shell('platform_check_image /dev/null', DIRS='sysupgrade-zte_g7715v5/'), 74)

    def test_duplicate_directories(self):
        self.assertEqual(self.run_shell('platform_check_image /dev/null', DIRS='sysupgrade-zte_g7716v6/\\nsysupgrade-other/'), 74)

    def test_missing_control(self):
        self.assertEqual(self.run_shell('platform_check_image /dev/null', CONTROL='0'), 74)

    def test_invalid_archive(self):
        self.assertEqual(self.run_shell('platform_check_image /dev/null', VALIDTAR='0'), 74)

    def test_invalid_kernel(self):
        self.assertEqual(self.run_shell('platform_check_image /dev/null', KTYPE='ubi'), 74)

    def test_write_entry_locked(self):
        self.assertEqual(self.run_shell('platform_do_upgrade /dev/null'), 1)

    def test_duplicate_patch_rejected(self):
        with self.assertRaises(ValueError):
            module.patch(module.patch(BASE))

    def test_missing_anchor_rejected(self):
        with self.assertRaises(ValueError):
            module.patch('')


if __name__ == '__main__':
    unittest.main(verbosity=2)
