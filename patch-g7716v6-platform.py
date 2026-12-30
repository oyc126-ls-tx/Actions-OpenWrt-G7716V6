#!/usr/bin/env python3
"""Add a guarded G7716V6 kernel-in-UBI branch to pinned ZWRT platform.sh.

This patches source only. It does not connect to a router or write flash.
"""
import argparse
from pathlib import Path

HELPERS = r'''
# G7716V6 Hyfy: preserve kernel1 and use existing kernel2 UBI only.
zte_g7716v6_check_layout() {
	local k1 k2 ofs size flags ubi vol
	[ "$(zte_board_name)" = "zte,g7716v6" ] || return 1
	k1="$(find_mtd_index kernel1)"
	k2="$(find_mtd_index kernel2)"
	case "$k1:$k2" in *[!0-9:]*|:*|*:) v "G7716V6: missing MTD partitions"; return 1 ;; esac
	[ "$k1" != "$k2" ] || return 1
	ofs="$(cat "/sys/class/mtd/mtd${k1}/offset" 2>/dev/null)"
	size="$(cat "/sys/class/mtd/mtd${k1}/size" 2>/dev/null)"
	[ "$ofs:$size" = "$((0x01700000)):$((0x03000000))" ] || {
		v "G7716V6: kernel1 geometry mismatch; refusing"; return 1
	}
	flags="$(cat "/sys/class/mtd/mtd${k1}/flags" 2>/dev/null)"
	case "$flags" in 0x[0-9a-fA-F]*|[0-9]*) ;; *) return 1 ;; esac
	[ $((flags & 0x400)) -eq 0 ] || {
		v "G7716V6: kernel1 is not protected read-only; refusing"; return 1
	}
	ofs="$(cat "/sys/class/mtd/mtd${k2}/offset" 2>/dev/null)"
	size="$(cat "/sys/class/mtd/mtd${k2}/size" 2>/dev/null)"
	[ "$ofs:$size" = "$((0x04700000)):$((0x0b900000))" ] || {
		v "G7716V6: kernel2 geometry mismatch; refusing"; return 1
	}
	zte_mtd_is_writeable "$k2" || return 1
	ubi="$(zte_find_ubi "$k2")"
	[ -n "$ubi" ] || {
		v "G7716V6: existing kernel2 UBI not attached; migration refused"; return 1
	}
	for vol in kernel rootfs rootfs_data; do
		[ -n "$(zte_find_ubi_vol "$ubi" "$vol")" ] || {
			v "G7716V6: existing $vol volume missing; refusing"; return 1
		}
	done
}

zte_g7716v6_check_image() {
	local img="$1" cmd dirs ksize rsize
	zte_g7716v6_check_layout || return 1
	cmd="$(identify_if_gzip "$img")cat"
	nand_verify_tar_file "$img" "$cmd" || return 1
	dirs="$($cmd < "$img" | tar tf - 2>/dev/null | grep '^sysupgrade-.*/$')"
	[ "$dirs" = "sysupgrade-zte_g7716v6/" ] || {
		v "G7716V6: foreign or multiple board directories; refusing"; return 1
	}
	# nand.sh adds the sysupgrade- prefix itself: pass board ID, not tar directory.
	nand_do_platform_check "zte_g7716v6" "$img" || return 1
	[ "$(identify_tar "$img" "$cmd" "sysupgrade-zte_g7716v6/kernel")" = fit ] || return 1
	[ "$(identify_tar "$img" "$cmd" "sysupgrade-zte_g7716v6/root")" = squashfs ] || return 1
	ksize="$($cmd < "$img" | tar xOf - sysupgrade-zte_g7716v6/kernel | wc -c)"
	rsize="$($cmd < "$img" | tar xOf - sysupgrade-zte_g7716v6/root | wc -c)"
	[ "$ksize" -ge 4096 ] && [ "$rsize" -ge 4096 ] || return 1
	# Conservative payload budget; leaves room for UBI overhead and overlay.
	[ $((ksize + rsize)) -le $((128 * 1024 * 1024)) ] || {
		v "G7716V6: payload exceeds conservative 128 MiB budget"; return 1
	}
}

zte_g7716v6_do_upgrade() {
	# Deliberately disabled until RAM boot and board wiring acceptance.
	# No -F override: repeat this gate at the actual write entry point.
	v "G7716V6 source candidate: flash upgrade locked pending RAM-boot acceptance"
	return 1
}
'''


def patch(source: str) -> str:
    if 'zte_g7716v6_check_layout() {' in source:
        raise ValueError('G7716V6 branch already present; refusing duplicate patch')
    anchor = 'zte_board_name() {'
    if source.count(anchor) != 1:
        raise ValueError('unexpected zte_board_name anchor')
    for function, target, failure in (
        ('platform_check_image', 'zte_g7716v6_check_image', '74'),
        ('platform_do_upgrade', 'zte_g7716v6_do_upgrade', '1'),
    ):
        head, separator, tail = source.partition(function + '() {')
        if not separator:
            raise ValueError('missing function ' + function)
        case = '\tcase "$(zte_board_name)" in\n'
        if case not in tail:
            raise ValueError('missing case in ' + function)
        branch = ('\t\tzte,g7716v6)\n'
                  f'\t\t\t{target} "$1" || return {failure}\n'
                  '\t\t\treturn 0\n\t\t\t;;\n')
        tail = tail.replace(case, case + branch, 1)
        source = head + separator + tail
    return source.replace(anchor, HELPERS.lstrip() + '\n' + anchor, 1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('platform', type=Path)
    parser.add_argument('--output', required=True, type=Path,
                        help='new destination; original source is never overwritten')
    args = parser.parse_args()
    if args.output.exists():
        parser.error('output already exists')
    result = patch(args.platform.read_text(encoding='utf-8'))
    with args.output.open('x', encoding='utf-8', newline='\n') as stream:
        stream.write(result)
    print('G7716V6 validation branch installed; flash entry remains locked')


if __name__ == '__main__':
    main()
