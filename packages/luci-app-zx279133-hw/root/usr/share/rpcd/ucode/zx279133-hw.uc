#!/usr/bin/env ucode
// SPDX-License-Identifier: Apache-2.0

'use strict';

import { access, lsdir, popen, readfile } from 'fs';

function read_text(path) {
	let data = readfile(path);

	if (data == null)
		return null;

	return trim(join('', split(data, '\x00')));
}

function read_num(path) {
	let text = read_text(path);

	if (text == null || text == '')
		return null;

	let m = match(text, /^-?\d+$/);

	if (!m)
		return null;

	return +text;
}

function read_first_text(paths) {
	for (let p in paths) {
		let text = readfile(p);

		if (text != null && text != '')
			return text;
	}

	return null;
}

function read_clk_mhz(paths, fallback_mhz) {
	for (let p in paths) {
		let hz = read_num(p);

		if (hz != null && hz > 0)
			return int(hz / 1000000 + 0.5);
	}

	return fallback_mhz;
}

function normalize_hex_addr(addr) {
	if (!addr)
		return '';

	let m = match(addr, /^0x0+([0-9a-fA-F]+)$/);

	return m ? ('0x' + lc(m[1])) : addr;
}

function read_uptime() {
	let text = read_text('/proc/uptime');

	if (!text)
		return null;

	let parts = split(text, /\s+/);

	return length(parts) > 0 ? +parts[0] : null;
}

function read_temps() {
	let temps = [];
	let thermal_entries = lsdir('/sys/class/thermal') || [];

	sort(thermal_entries);

	for (let entry in thermal_entries) {
		if (!match(entry, /^thermal_zone\d+$/))
			continue;

		let base = '/sys/class/thermal/' + entry;
		let raw = read_num(base + '/temp');

		if (raw == null || raw <= -273000)
			continue;

		let ztype = read_text(base + '/type') || entry;
		let is_cpu = match(ztype, /^(cpu|soc|pvt)/i) != null;

		push(temps, {
			label: is_cpu ? 'CPU' : ztype,
			temp_c: raw / 1000.0,
			kind: is_cpu ? 'cpu' : 'thermal'
		});
	}

	let ieee_entries = lsdir('/sys/class/ieee80211') || [];

	sort(ieee_entries);

	for (let phy in ieee_entries) {
		if (!match(phy, /^phy\d+$/))
			continue;

		let dirs = [
			'/sys/class/ieee80211/' + phy,
			'/sys/class/ieee80211/' + phy + '/hwmon',
			'/sys/class/ieee80211/' + phy + '/device/hwmon'
		];

		for (let hroot in dirs) {
			if (!access(hroot, 'r'))
				continue;

			let hmons = lsdir(hroot) || [];
			let found = false;

			sort(hmons);

			for (let hm in hmons) {
				if (!match(hm, /^hwmon\d+$/))
					continue;

				let raw = read_num(hroot + '/' + hm + '/temp1_input');

				if (raw == null || raw <= -273000)
					continue;

				push(temps, {
					label: 'Wi-Fi ' + phy,
					temp_c: raw / 1000.0,
					kind: 'wifi'
				});
				found = true;
				break;
			}

			if (found)
				break;
		}
	}

	return temps;
}

function read_cpu() {
	let model = read_text('/proc/device-tree/model') || 'ZTE ZXHN G7615AV5';
	let compat = read_text('/proc/device-tree/compatible') || '';
	let soc = 'ZX279133';

	if (index(compat, 'zx279133') >= 0)
		soc = 'ZX279133';
	else if (index(compat, 'zx279132') >= 0)
		soc = 'ZX279132';
	else if (index(compat, 'zx279131') >= 0)
		soc = 'ZX279131';

	let cpu_mhz = read_clk_mhz([
		'/sys/kernel/debug/clk/a53_mclk/clk_rate',
		'/sys/devices/system/cpu/cpufreq/policy0/scaling_cur_freq'
	], 1100);
	let load = [ 0, 0, 0 ];
	let load_text = read_text('/proc/loadavg');

	if (load_text) {
		let lp = split(load_text, /\s+/);

		if (length(lp) >= 3)
			load = [ +lp[0], +lp[1], +lp[2] ];
	}

	let total = null;
	let cores = [];
	let stat_text = readfile('/proc/stat');

	if (stat_text) {
		for (let line in split(stat_text, '\n')) {
			let m = match(line, /^(cpu(\d*))\s+(.+)$/);

			if (!m)
				continue;

			let cols = split(trim(m[3]), /\s+/);

			if (length(cols) < 4)
				continue;

			let user = +cols[0];
			let nice = +cols[1];
			let sys = +cols[2];
			let idle = +cols[3];
			let iowait = length(cols) > 4 ? +cols[4] : 0;
			let irq = length(cols) > 5 ? +cols[5] : 0;
			let softirq = length(cols) > 6 ? +cols[6] : 0;
			let steal = length(cols) > 7 ? +cols[7] : 0;
			let all = user + nice + sys + idle + iowait + irq + softirq + steal;
			let idle_all = idle + iowait;

			if (m[2] == '') {
				total = { total: all, idle: idle_all };
			} else {
				push(cores, {
					id: +m[2],
					total: all,
					idle: idle_all
				});
			}
		}
	}

	let temps = read_temps();
	let cpu_temp_c = null;

	for (let t in temps) {
		if (t.kind == 'cpu' && t.temp_c != null) {
			cpu_temp_c = t.temp_c;
			break;
		}
	}

	return {
		model: model,
		soc: soc,
		cpu_mhz: cpu_mhz,
		load: load,
		total: total,
		cores: cores,
		temp_c: cpu_temp_c,
		temps: temps
	};
}

function read_memory() {
	let mem_text = readfile('/proc/meminfo');
	let info = {
		total_kb: 0,
		available_kb: 0,
		free_kb: 0,
		buffers_kb: 0,
		cached_kb: 0,
		ddr_mb: 0,
		reserved_mb: 0
	};

	if (!mem_text)
		return info;

	for (let line in split(mem_text, '\n')) {
		let m = match(line, /^([A-Za-z0-9_()]+):\s+(\d+)/);

		if (!m)
			continue;

		let key = m[1];
		let val = +m[2];

		if (key == 'MemTotal')
			info.total_kb = val;
		else if (key == 'MemAvailable')
			info.available_kb = val;
		else if (key == 'MemFree')
			info.free_kb = val;
		else if (key == 'Buffers')
			info.buffers_kb = val;
		else if (key == 'Cached')
			info.cached_kb = val;
	}

	if (info.available_kb == 0 && info.free_kb > 0)
		info.available_kb = info.free_kb + info.buffers_kb + info.cached_kb;

	let total_mb = info.total_kb / 1024.0;
	let ddr_mb = 128;

	while (ddr_mb < total_mb && ddr_mb < 16384)
		ddr_mb *= 2;

	info.ddr_mb = ddr_mb;
	info.reserved_mb = ddr_mb > total_mb ? int(ddr_mb - total_mb + 0.5) : 0;

	return info;
}

/*
 * ---------------------------------------------------------------------------
 * ZWRT / immortalwrt-Hyfy full-source layout (zx279133-eth + flat debugfs +
 * zte-ponctl v2 + ath12k QCN9274). The legacy r44179 incremental layout
 * (zx279133-np/*, zx279133-xpon/status, /usr/sbin/ponctl) is kept as a
 * secondary fallback so the page still works on the older images.
 * ---------------------------------------------------------------------------
 */

function to_int(v) {
	if (v == null)
		return 0;
	if (type(v) == 'bool')
		return v ? 1 : 0;
	if (type(v) == 'string' && v == '')
		return 0;
	return int(+v);
}

function truthy(v) {
	return to_int(v) != 0;
}

function num_or(v, dflt) {
	if (v == null || v == '')
		return dflt;
	let n = +v;
	return n == null ? dflt : n;
}

/* "a=1 b=2 k=v(sel=4)" -> { a: '1', b: '2', k: 'v(sel=4)' } */
function parse_tokens(text) {
	let out = {};

	if (!text)
		return out;

	for (let tok in split(trim(text), /\s+/)) {
		let i = index(tok, '=');

		if (i > 0)
			out[substr(tok, 0, i)] = substr(tok, i + 1);
	}

	return out;
}

/* merge all lines starting with "<label> " into one token object */
function parse_prefixed_lines(text, label) {
	let out = {};
	let pre = label + ' ';

	if (!text)
		return out;

	for (let line in split(text, '\n')) {
		line = trim(line);

		if (substr(line, 0, length(pre)) != pre)
			continue;

		let toks = parse_tokens(substr(line, length(pre)));

		for (let k in toks)
			out[k] = toks[k];
	}

	return out;
}

function read_system() {
	let sys = {
		distro: '',
		release: '',
		revision: '',
		arch: '',
		kernel: '',
		descr: ''
	};

	let rel = readfile('/etc/openwrt_release');

	if (rel) {
		let m;

		m = match(rel, /DISTRIB_ID='([^']*)'/);
		if (m)
			sys.distro = m[1];
		m = match(rel, /DISTRIB_RELEASE='([^']*)'/);
		if (m)
			sys.release = m[1];
		m = match(rel, /DISTRIB_REVISION='([^']*)'/);
		if (m)
			sys.revision = m[1];
		m = match(rel, /DISTRIB_ARCH='([^']*)'/);
		if (m)
			sys.arch = m[1];
		m = match(rel, /DISTRIB_DESCRIPTION='([^']*)'/);
		if (m)
			sys.descr = m[1];
	}

	sys.kernel = read_text('/proc/sys/kernel/osrelease') || '';

	return sys;
}

function read_ponctl_status() {
	if (!access('/usr/sbin/zte-ponctl', 'x'))
		return null;

	let proc = popen('/usr/sbin/zte-ponctl status-json 2>/dev/null', 'r');

	if (!proc)
		return null;

	let out = proc.read('all');

	proc.close();

	if (!out || length(trim(out)) < 2)
		return null;

	try {
		return json(trim(out));
	} catch (e) {
		return null;
	}
}

function apply_ponctl_snapshot(optical, snap) {
	let d = snap.driver || {};
	let op = snap.optical || {};
	let fac = snap.factory || {};

	optical.available = true;
	optical.source = 'zte-ponctl';
	optical.configured_mode = d.mode || '';
	optical.active_mode = d.mode || '';
	optical.serdes_sequence = d.serdes_sequence || '';

	let st = d.onu_state_num != null ? to_int(d.onu_state_num) : 0;

	if (st == 0 && d.onu_state) {
		let m = match(d.onu_state, /O(\d+)/);

		if (m)
			st = +m[1];
	}

	optical.onu_state = st;
	optical.onu_state_name = st > 0 ? sprintf('O%d', st) : (d.onu_state || '');
	optical.onu_id = to_int(d.onu_id_num);
	optical.onu_id_valid = optical.onu_id > 0;
	optical.rx_los = to_int(d.rx_los);
	optical.pll_locked = truthy(d.pll_locked);
	optical.cdr_locked = truthy(d.cdr_locked);
	optical.ds_synced = truthy(d.ds_synced);
	optical.keys_derived = truthy(d.keys_derived);
	optical.omci_mic_verified = truthy(d.omci_mic_verified);
	optical.service_ready = truthy(d.service_ready);
	optical.optical_signal = (optical.rx_los == 0) && truthy(d.tx_enabled);
	optical.flow_count = to_int(d.flow_count);
	optical.eqd = d.eqd != null ? sprintf('%s', d.eqd) : '';
	optical.pon_tag = d.pon_tag || '';
	optical.xgmac_sn = d.xgmac_sn_reg || '';
	optical.sn = d.sn || '';
	optical.loid = d.loid || '';
	optical.ploam_rx = to_int(d.ploam_rx_cnt);
	optical.ploam_tx = to_int(d.ploam_tx_cnt);
	optical.omci_rx = to_int(d.omci_rx_cnt);
	optical.omci_tx = to_int(d.omci_tx_cnt);
	optical.fifo_recoveries = to_int(d.fifo_recoveries);
	optical.o5_stall_recoveries = to_int(d.o5_stall_recoveries);
	optical.deactivate_cnt = to_int(d.deactivate_cnt);
	optical.irq_cnt = to_int(d.irq_cnt);

	optical.factory_model = fac.model || '';
	optical.factory_hw_ver = fac.hw_ver || '';
	optical.factory_sn = fac.sn || '';
	optical.mac = fac.mac || '';

	optical.calib_chip = op.calib_chip || op.chip || '';
	optical.calib_source = op.calib_source || '';
	optical.calib_status = op.calib_status || '';
	optical.calib_requested_mode = op.calib_requested_mode || '';
	optical.bosa_vendor_pn = op.chip || op.calib_chip || '';
	optical.bosa_vendor_name = 'BOSA';

	if (op.temp_c != null || op.rx_power_dbm != null || op.tx_power_dbm != null) {
		optical.diag_ok = true;
		optical.ddm_valid = truthy(op.ddm_valid != null ? op.ddm_valid : 1);

		if (op.temp_c != null)
			optical.temp_c = +op.temp_c;
		if (op.vcc_v != null)
			optical.voltage_v = +op.vcc_v;
		if (op.tx_bias_ma != null)
			optical.tx_bias_ma = +op.tx_bias_ma;
		if (op.tx_power_dbm != null)
			optical.tx_dbm = +op.tx_power_dbm;
		if (op.rx_power_dbm != null)
			optical.rx_dbm = +op.rx_power_dbm;
	}
}

function apply_pon_debugfs(optical, kv) {
	optical.available = true;
	optical.source = 'zx279133_pon';
	optical.configured_mode = kv.mode || '';
	optical.active_mode = kv.mode || '';
	optical.serdes_sequence = kv.serdes_sequence || '';

	let st = 0;

	if (kv.onu_state) {
		let m = match(kv.onu_state, /O(\d+)/);

		if (m)
			st = +m[1];
	}

	optical.onu_state = st;
	optical.onu_state_name = st > 0 ? sprintf('O%d', st) : (kv.onu_state || '');
	optical.onu_id = to_int(kv.onu_id);
	optical.onu_id_valid = optical.onu_id > 0;
	optical.rx_los = to_int(kv.rx_los);
	optical.pll_locked = truthy(kv.pll_locked);
	optical.cdr_locked = truthy(kv.cdr_locked);
	optical.ds_synced = truthy(kv.ds_synced);
	optical.keys_derived = truthy(kv.keys_derived);
	optical.omci_mic_verified = truthy(kv.omci_mic_verified);
	optical.service_ready = truthy(kv.service_ready);
	optical.optical_signal = (optical.rx_los == 0) && truthy(kv.tx_enabled);
	optical.flow_count = to_int(kv.flow_count);
	optical.eqd = kv.eqd || '';
	optical.pon_tag = kv.pon_tag || '';
	optical.sn = kv.sn || '';
	optical.loid = kv.loid || '';
	optical.ploam_rx = to_int(kv.ploam_rx_cnt);
	optical.ploam_tx = to_int(kv.ploam_tx_cnt);
	optical.omci_rx = to_int(kv.omci_rx_cnt);
	optical.omci_tx = to_int(kv.omci_tx_cnt);
	optical.fifo_recoveries = to_int(kv.fifo_recoveries);
	optical.o5_stall_recoveries = to_int(kv.o5_stall_recoveries);
	optical.deactivate_cnt = to_int(kv.deactivate_cnt);
	optical.irq_cnt = to_int(kv.irq_cnt);
}

function read_optical() {
	let optical = {
		available: false,
		source: '',
		configured_mode: '',
		active_mode: '',
		optical_signal: false,
		onu_state: 0,
		onu_state_name: '',
		onu_id_valid: false,
		onu_id: 0,
		rx_los: 0,
		service_ready: false,
		pll_locked: false,
		cdr_locked: false,
		ds_synced: false,
		keys_derived: false,
		omci_mic_verified: false,
		diag_ok: false,
		ddm_valid: false,
		bosa_vendor_name: '',
		bosa_vendor_pn: '',
		temp_raw: null,
		voltage_raw: null,
		tx_bias_raw: null,
		tx_pwr_raw: null,
		rx_pwr_raw: null,
		rx_dbm: null,
		tx_dbm: null,
		temp_c: null,
		voltage_v: null,
		tx_bias_ma: null,
		omci_rx: 0,
		omci_tx: 0,
		ploam_rx: 0,
		ploam_tx: 0,
		flow_count: 0,
		sn: '',
		loid: '',
		eqd: '',
		pon_tag: '',
		xgmac_sn: '',
		serdes_sequence: '',
		fifo_recoveries: 0,
		o5_stall_recoveries: 0,
		deactivate_cnt: 0,
		irq_cnt: 0,
		calib_chip: '',
		calib_source: '',
		calib_status: '',
		calib_requested_mode: '',
		factory_model: '',
		factory_hw_ver: '',
		factory_sn: '',
		mac: ''
	};

	/* 1) ZWRT: structured v2 snapshot from zte-ponctl (driver + optical DDM) */
	let snap = read_ponctl_status();

	if (snap && (snap.driver || snap.optical)) {
		apply_ponctl_snapshot(optical, snap);
		return optical;
	}

	/* 2) ZWRT: flat key=value PON debugfs */
	let pon_kv = read_text('/sys/kernel/debug/zx279133_pon/status');

	if (pon_kv && index(pon_kv, 'driver=') >= 0) {
		apply_pon_debugfs(optical, parse_tokens(pon_kv));
		return optical;
	}

	/* 3) Legacy r44179 incremental layout: zx279133-xpon/status */
	let text = read_first_text([
		'/sys/kernel/debug/zx279133-xpon/status',
		'/sys/kernel/debug/zx279132-xpon/status'
	]);

	if (!text)
		return optical;

	optical.available = true;
	optical.source = 'zx279133-xpon';

	for (let line in split(text, '\n')) {
		let m;

		m = match(line, /^configured_mode:\s*(\S+)/);
		if (m)
			optical.configured_mode = m[1];

		m = match(line, /^active_mode:\s*(\S+)/);
		if (m)
			optical.active_mode = m[1];

		m = match(line, /^optical_signal:\s*(\d+)/);
		if (m)
			optical.optical_signal = (+m[1]) != 0;

		m = match(line, /bosa_temp_raw:\s*(-?\d+)\s+voltage_raw:\s*(\d+)\s+tx_bias_raw:\s*(\d+)\s+tx_pwr_raw:\s*(\d+)\s+rx_pwr_raw:\s*(\d+)/);
		if (m) {
			optical.diag_ok = true;
			optical.temp_raw = +m[1];
			optical.voltage_raw = +m[2];
			optical.tx_bias_raw = +m[3];
			optical.tx_pwr_raw = +m[4];
			optical.rx_pwr_raw = +m[5];
			optical.temp_c = optical.temp_raw / 256.0;
			optical.voltage_v = optical.voltage_raw / 10000.0;
			optical.tx_bias_ma = optical.tx_bias_raw * 0.002;
		}

		m = match(line, /xgtc_sync:\s*(\d+)/);
		if (m)
			optical.ds_synced = (+m[1]) != 0;

		m = match(line, /onu_state:\s*(\d+)\s+onu_id_valid:\s*(\d+)\s+onu_id:\s*(\d+)/);
		if (m) {
			optical.onu_state = +m[1];
			optical.onu_state_name = sprintf('O%d', +m[1]);
			optical.onu_id_valid = (+m[2]) != 0;
			optical.onu_id = +m[3];
			let sm = match(line, /service_ready:\s*(\d+)/);
			if (sm)
				optical.service_ready = (+sm[1]) != 0;
		}

		m = match(line, /^omci_rx:\s*(\d+)\s+omci_tx:\s*(\d+)/);
		if (m) {
			optical.omci_rx = +m[1];
			optical.omci_tx = +m[2];
		}
	}

	return optical;
}

function tokens_after(line, label) {
	return parse_tokens(substr(line, length(label)));
}

function read_l2br(np, text) {
	for (let line in split(text, '\n')) {
		line = trim(line);

		if (line == '')
			continue;

		let t;

		if (substr(line, 0, 10) == 'ppu_armed=') {
			t = parse_tokens(line);
			np.ppu_armed = truthy(t.ppu_armed);
			np.d13u_armed = truthy(t.d13u_armed);
			np.vid_key_active = truthy(t.vid_key_active);
			np.active_wan_port = num_or(t.active_wan_port, -1);
			np.active_count = to_int(t.active_count);
			np.pon_active_count = to_int(t.pon_active_count);
			np.fdb_cache = to_int(t.fdb_cache);
			np.fdb_hw = to_int(t.fdb_hw);
			continue;
		}

		if (substr(line, 0, 9) == 'ut_match ') {
			t = tokens_after(line, 'ut_match');
			np.ut.need = to_int(t.need);
			np.ut.armed = to_int(t.armed);
			np.ut.ext_slots = to_int(t.ext_slots);
			np.ut.ovf = to_int(t.ovf);
			np.ut.ovf_pc = to_int(t.ovf_pc);
			np.ut.ovf_busy = truthy(t.ovf_busy);
			np.ut.ut_slots_full = to_int(t.ut_slots_full);
			np.ut.tag_slots_full = to_int(t.tag_slots_full);
			continue;
		}

		let m = match(line, /^slot\[(\d+)\]\s+(.*)$/);

		if (m) {
			t = parse_tokens(m[2]);
			push(np.slots, {
				index: +m[1],
				mode: t.mode || '',
				l3: truthy(t.l3),
				bridge: t.br || '',
				pon: t.pon || '',
				mcast: t.mcast || '',
				ports: t.ports || '',
				vf: truthy(t.vf),
				act: truthy(t.act),
				gem: to_int(t.gem),
				fdb_sw: to_int(t.fdb_sw),
				fdb_hw: to_int(t.fdb_hw),
				wifi: to_int(t.wifi)
			});
			continue;
		}

		m = match(line, /^punt\[(\d+)\]\s+(.*)$/);

		if (m) {
			t = parse_tokens(m[2]);

			for (let k in keys(t)) {
				let v = to_int(t[k]);

				if (v == 0)
					continue;

				np.punt.reasons[k] = (np.punt.reasons[k] || 0) + v;
				np.punt.total += v;
			}
			continue;
		}

		if (substr(line, 0, 13) == 'punt foreign=') {
			np.punt.foreign = to_int(substr(line, 13));
			np.punt.total += np.punt.foreign;
		}
	}
}

function read_tm(np, text) {
	for (let line in split(text, '\n')) {
		line = trim(line);

		let m = match(line, /^bmu\s+(.*)$/);

		if (m) {
			let t = parse_tokens(m[1]);

			np.tm.bmu_normal = to_int(t.normal_count);
			np.tm.bmu_jumbo = to_int(t.jumbo_20034);
			np.tm.bmu_enable = t.enable || '';
			np.tm.bppe_cnt = to_int(t.bppe_cnt);
			np.tm.bppi_cnt = to_int(t.bppi_cnt);
			continue;
		}

		m = match(line, /c150=[0-9a-fA-F]+\(omci_bud=(\d+),omci_drop=(\d+)\)/);

		if (m) {
			np.tm.omci_bud = +m[1];
			np.tm.omci_drop = +m[2];
		}
	}
}

function read_tm_drops(np, text) {
	np.tm.available = true;

	for (let line in split(text, '\n')) {
		line = trim(line);

		if (line == '')
			continue;

		let sp = index(line, ' ');
		let label = sp > 0 ? substr(line, 0, sp) : line;
		let t = sp > 0 ? tokens_after(line, label) : {};

		if (label == 'red_total') {
			np.tm.in_fwd = to_int(t.in_fwd);
			np.tm.in_drop = to_int(t.in_drop);
			np.tm.out_fwd = to_int(t.out_fwd);
			np.tm.out_drop = to_int(t.out_drop);
		} else if (label == 'red_bmu') {
			np.tm.bp_fail = to_int(t.bp_fail);
		} else if (label == 'red_discard') {
			np.tm.woe_pktlen_err = to_int(t.woe_pktlen_err);
			np.tm.woe_band = to_int(t.woe_band);
			np.tm.in_qid_err = to_int(t.in_qid_err);
			np.tm.pktlen0 = to_int(t.pktlen0);
			np.tm.pktlen_flt = to_int(t.pktlen_flt);
		} else if (label == 'red_queue_full') {
			np.tm.red_dn = to_int(t.dn);
			np.tm.red_up = to_int(t.up);
			np.tm.red_woe = to_int(t.woe);
			np.tm.red_idm = to_int(t.idm);
		} else if (label == 'red_tail') {
			np.tm.inram_up = to_int(t.inram_up);
			np.tm.ddr_up = to_int(t.ddr_up);
			np.tm.ddr_dn = to_int(t.ddr_dn);
			np.tm.wireless_idm_bp_fail = to_int(t.wireless_idm_bp_fail);
			np.tm.ddr_woe = to_int(t.ddr_woe);
		} else if (label == 'qmg') {
			np.tm.enq_drop = to_int(t.enq_drop);
		}
	}
}

function read_mcast(np, text) {
	np.mcast.available = true;

	for (let line in split(text, '\n')) {
		line = trim(line);

		if (line == '')
			continue;

		let t = parse_tokens(line);

		if (t.enabled != null)
			np.mcast.enabled = truthy(t.enabled);
		if (t.active_groups != null)
			np.mcast.active_groups = to_int(t.active_groups);
		if (t.active_acls != null)
			np.mcast.active_acls = to_int(t.active_acls);
		if (t.syncs != null) {
			np.mcast.syncs = to_int(t.syncs);
			np.mcast.installs = to_int(t.installs);
			np.mcast.updates = to_int(t.updates);
			np.mcast.removals = to_int(t.removals);
			np.mcast.errors = to_int(t.errors);
		}
		if (t.wifi != null) {
			np.mcast.wifi = truthy(t.wifi);
			np.mcast.cpu_copy = truthy(t.cpu_copy);
			np.mcast.retry_pending = to_int(t.retry_pending);
			np.mcast.cpu_copy_rx = to_int(t.cpu_copy_rx);
			np.mcast.cpu_copy_tx = to_int(t.cpu_copy_tx);
		}
	}
}

function read_wanid(np, text) {
	np.wanid.available = true;

	for (let line in split(text, '\n')) {
		let m = match(line, /^\s*(\d+)\s+[0-9a-fA-F]{8}\s+\S+\s+\S+\s+\S+\s+mtu\s+(\d+)\s+sid\s+(\d+)\s+sip\s+(\S+)\s+mac\s+(\S+)\s+pppoe\s+(\d+)\s+4in6\s+(\d+)\s+users\s+(\d+)\s+snat\s+(\d+)/);

		if (!m)
			continue;

		let rec = {
			index: +m[1],
			mtu: +m[2],
			sid: +m[3],
			sip: m[4],
			mac: m[5],
			pppoe: (+m[6]) != 0,
			four_in_six: (+m[7]) != 0,
			users: +m[8],
			snat: +m[9]
		};
		let active = rec.pppoe || rec.users > 0 || rec.mac != '00:00:00:00:00:00';

		np.wanid.records_total = (np.wanid.records_total || 0) + 1;

		if (!active)
			continue;

		np.wanid.count++;
		if (rec.pppoe)
			np.wanid.pppoe++;
		if (rec.four_in_six)
			np.wanid.four_in_six++;
		np.wanid.users += rec.users;
		np.wanid.snat += rec.snat;
		if (length(np.wanid.entries) < 8)
			push(np.wanid.entries, rec);
	}
}

function read_np() {
	let np = {
		available: false,
		source: '',
		enabled: false,
		hw_ready: false,
		spa_active: false,
		ppu_armed: false,
		d13u_armed: false,
		vid_key_active: false,
		active_wan_port: -1,
		active_count: 0,
		pon_active_count: 0,
		fdb_cache: 0,
		fdb_hw: 0,
		ut: { need: 0, armed: 0, ext_slots: 0, ovf: 0, ovf_pc: 0, ovf_busy: false, ut_slots_full: 0, tag_slots_full: 0 },
		slots: [],
		punt: { total: 0, foreign: 0, reasons: {} },
		tm: {
			available: false,
			in_fwd: 0, in_drop: 0, out_fwd: 0, out_drop: 0,
			bp_fail: 0, red_up: 0, red_dn: 0, red_woe: 0, red_idm: 0, enq_drop: 0,
			woe_pktlen_err: 0, woe_band: 0, in_qid_err: 0, pktlen0: 0, pktlen_flt: 0,
			inram_up: 0, ddr_up: 0, ddr_dn: 0, wireless_idm_bp_fail: 0, ddr_woe: 0,
			omci_drop: 0, omci_bud: 0,
			bmu_normal: 0, bmu_jumbo: 0, bmu_enable: '', bppe_cnt: 0, bppi_cnt: 0
		},
		mcast: {
			available: false, enabled: false, active_groups: 0, active_acls: 0,
			wifi: false, cpu_copy: false, retry_pending: 0, cpu_copy_rx: 0, cpu_copy_tx: 0,
			syncs: 0, installs: 0, updates: 0, removals: 0, errors: 0
		},
		wanid: { available: false, count: 0, records_total: 0, pppoe: 0, four_in_six: 0, users: 0, snat: 0, entries: [] },
		punt_idm: { available: false, enabled: false, slots: 0, overflow: 0 },
		ppu_clk_mhz: 0
	};

	let l2 = read_text('/sys/kernel/debug/zx279133-l2br');

	if (l2) {
		np.available = true;
		np.source = 'zwrt-debugfs';
		read_l2br(np, l2);
	}

	let tm = read_text('/sys/kernel/debug/zx279133-tm');

	if (tm) {
		np.available = true;
		read_tm(np, tm);
	}

	let td = read_text('/sys/kernel/debug/zx279133-tm-drops');

	if (td)
		read_tm_drops(np, td);

	let mc = read_text('/sys/kernel/debug/zx279133-mcast');

	if (mc)
		read_mcast(np, mc);

	let wan = read_text('/sys/kernel/debug/zx279133-wanid');

	if (wan)
		read_wanid(np, wan);

	let ip = read_text('/sys/kernel/debug/zx279133-idm-punt');

	if (ip) {
		let t = parse_tokens(ip);
		np.punt_idm.available = true;
		np.punt_idm.enabled = truthy(t.enabled);
		np.punt_idm.slots = to_int(t.slots);
		np.punt_idm.overflow = to_int(t.overflow);
	}

	np.ppu_clk_mhz = read_clk_mhz([
		'/sys/kernel/debug/clk/pon_nppt_wclk_mux/clk_rate'
	], 0);

	/* accept the legacy incremental driver too, so the page degrades gracefully */
	if (!np.available) {
		let old = read_first_text([
			'/sys/kernel/debug/zx279133-np/offload',
			'/sys/kernel/debug/zx279132-np/offload'
		]);

		if (old) {
			let m = match(old, /hw_ready:\s*(\d+)\s+enabled:\s*(\d+)\s+spa_active:\s*(\d+)/);

			if (m) {
				np.available = true;
				np.source = 'legacy-np';
				np.hw_ready = (+m[1]) != 0;
				np.enabled = (+m[2]) != 0;
				np.spa_active = (+m[3]) != 0;
				np.ppu_armed = np.enabled;
			}

			let fm = match(old, /flows_active:\s*(\d+)\s+added:\s*(\d+)\s+deleted:\s*(\d+)\s+failed:\s*(\d+)\s+hash_full:\s*(\d+)/);

			if (fm) {
				np.flows_active = +fm[1];
				np.flows_added = +fm[2];
				np.flows_deleted = +fm[3];
				np.flows_failed = +fm[4];
				np.hash_full = +fm[5];
			}
		}
	}

	return np;
}

function read_woe() {
	let woe = {
		available: false,
		driver: '',
		mode: '',
		active: false,
		woe_enable: '',
		wmm_qos: false,
		d17: false,
		d18: false,
		d21: false,
		aps: 0,
		stas: 0,
		tp_count: 0,
		clk_mhz: 0,
		engines: []
	};

	let text = read_text('/sys/kernel/debug/zx279133_wifi');

	if (!text)
		return woe;

	let t = parse_tokens(text);

	woe.available = true;
	woe.driver = 'qca-woe';
	woe.mode = t.mode || '';
	woe.d17 = truthy(t.d17);
	woe.d18 = truthy(t.d18);
	woe.d21 = truthy(t.d21);
	woe.wmm_qos = truthy(t.wmm_qos);
	woe.aps = to_int(t.aps);
	woe.stas = to_int(t.stas);
	woe.tp_count = to_int(t.tp_count);
	woe.active = (index(woe.mode, 'idle') < 0) && (index(woe.mode, 'woe') >= 0);
	woe.woe_enable = read_text('/sys/module/ath12k/parameters/woe_enable') || '';
	woe.clk_mhz = read_clk_mhz([
		'/sys/kernel/debug/clk/pon_woe1_wclk/clk_rate'
	], 0);

	return woe;
}

function read_fttr() {
	let fttr = {
		available: false,
		enabled: false,
		zfp_fttr: false,
		uni: 0,
		sdt: '',
		in_pc: 0,
		tx_pc: '',
		learned: 0,
		zcam: 0,
		zcam_fail: 0,
		hairpin: false,
		isolate: false,
		onu_mask: '',
		up_hw: '',
		gem_tail: '',
		fdb_max: 0,
		fdb_full: 0,
		hp: 0,
		l2hp_armed: false,
		rx_no_gem: 0,
		omci_sp: 0,
		pon_echo_drops: 0
	};

	let text = read_text('/sys/kernel/debug/zx279133-fttr');

	if (!text)
		return fttr;

	let t = parse_tokens(text);

	fttr.available = true;
	fttr.enabled = truthy(t.enabled);
	fttr.zfp_fttr = truthy(t.zfp_fttr);
	fttr.uni = to_int(t.uni);
	fttr.sdt = t.sdt || '';
	fttr.in_pc = to_int(t.in_pc);
	fttr.tx_pc = t.tx_pc || '';
	fttr.learned = to_int(t.learned);
	fttr.zcam = to_int(t.zcam);
	fttr.zcam_fail = to_int(t.zcam_fail);
	fttr.hairpin = truthy(t.hairpin);
	fttr.isolate = truthy(t.isolate);
	fttr.onu_mask = t.onu_mask || '';
	fttr.up_hw = t.up_hw || '';
	fttr.gem_tail = t.gem_tail || '';
	fttr.fdb_max = to_int(t.fdb_max);
	fttr.fdb_full = to_int(t.fdb_full);
	fttr.hp = to_int(t.hp);
	fttr.l2hp_armed = truthy(t.l2hp_armed);
	fttr.rx_no_gem = to_int(t.rx_no_gem);
	fttr.omci_sp = to_int(t.omci_sp);
	fttr.pon_echo_drops = to_int(t.pon_echo_drops);

	return fttr;
}

function read_port(name, is_pon, max_speed) {
	let base = '/sys/class/net/' + name;

	if (!access(base, 'r'))
		return null;

	let operstate = read_text(base + '/operstate') || 'unknown';
	let carrier = read_num(base + '/carrier');
	let speed = read_num(base + '/speed');
	let duplex = read_text(base + '/duplex') || '';
	let rx_bytes = read_num(base + '/statistics/rx_bytes');
	let tx_bytes = read_num(base + '/statistics/tx_bytes');
	let rx_packets = read_num(base + '/statistics/rx_packets');
	let tx_packets = read_num(base + '/statistics/tx_packets');
	let rx_dropped = read_num(base + '/statistics/rx_dropped');
	let tx_dropped = read_num(base + '/statistics/tx_dropped');
	let mac = read_text(base + '/address') || '';

	return {
		name: name,
		is_pon: is_pon,
		max_speed: max_speed || 0,
		operstate: operstate,
		carrier: carrier == 1,
		speed: speed != null ? speed : -1,
		duplex: duplex,
		mac: mac,
		rx_bytes: rx_bytes != null ? rx_bytes : 0,
		tx_bytes: tx_bytes != null ? tx_bytes : 0,
		rx_packets: rx_packets != null ? rx_packets : 0,
		tx_packets: tx_packets != null ? tx_packets : 0,
		sw_rx_bytes: rx_bytes != null ? rx_bytes : 0,
		sw_tx_bytes: tx_bytes != null ? tx_bytes : 0,
		hw_rx_bytes: 0,
		hw_tx_bytes: 0,
		rx_dropped: rx_dropped != null ? rx_dropped : 0,
		tx_dropped: tx_dropped != null ? tx_dropped : 0
	};
}

function read_ports() {
	let ports = [];
	let seen = {};
	/* ZWRT exposes the PON netdev as "pon" (not "pon0"); lan1 is the 2.5G companion port */
	let defaults = [
		[ 'pon', true, 2500 ],
		[ 'lan1', false, 2500 ],
		[ 'lan2', false, 1000 ],
		[ 'lan3', false, 1000 ],
		[ 'lan4', false, 1000 ]
	];

	for (let item in defaults) {
		let p = read_port(item[0], item[1], item[2]);

		if (p) {
			push(ports, p);
			seen[item[0]] = true;
		}
	}

	let entries = lsdir('/sys/class/net') || [];
	let extra = [];

	for (let entry in entries) {
		if (!seen[entry] && match(entry, /^lan\d+$/))
			push(extra, entry);
	}

	sort(extra);

	for (let name in extra) {
		let p = read_port(name, false, 1000);

		if (p)
			push(ports, p);
	}

	return ports;
}

const methods = {
	status: {
		call: function() {
			let optical = read_optical();

			return {
				uptime: read_uptime(),
				system: read_system(),
				cpu: read_cpu(),
				memory: read_memory(),
				optical: optical,
				np: read_np(),
				woe: read_woe(),
				fttr: read_fttr(),
				ports: read_ports()
			};
		}
	}
};

return { 'luci.zx279133-hw': methods };
