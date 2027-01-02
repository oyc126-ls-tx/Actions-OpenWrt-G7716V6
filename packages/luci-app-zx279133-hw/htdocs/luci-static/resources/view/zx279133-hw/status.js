// SPDX-License-Identifier: Apache-2.0

'use strict';
'require dom';
'require poll';
'require rpc';
'require view';

var callHwStatus = rpc.declare({
	object: 'luci.zx279133-hw',
	method: 'status',
	expect: {}
});

function formatBytes(bytes) {
	var v = Number(bytes) || 0;
	var units = [ 'B', 'KiB', 'MiB', 'GiB', 'TiB' ];
	var idx = 0;

	while (v >= 1024 && idx < units.length - 1) {
		v /= 1024;
		idx++;
	}

	if (idx === 0)
		return Math.round(v) + ' ' + units[idx];

	return v.toFixed(v >= 100 ? 1 : 2) + ' ' + units[idx];
}

function formatCount(num) {
	var v = Number(num) || 0;

	if (v >= 1000000000)
		return (v / 1000000000).toFixed(2) + 'G';
	if (v >= 1000000)
		return (v / 1000000).toFixed(1) + 'M';
	if (v >= 1000)
		return (v / 1000).toFixed(1) + 'K';

	return String(Math.round(v));
}

function formatPps(pps) {
	var v = Number(pps) || 0;

	if (v >= 1000000)
		return (v / 1000000).toFixed(2) + ' Mpps';
	if (v >= 1000)
		return (v / 1000).toFixed(1) + ' Kpps';

	return Math.round(v) + ' pps';
}

function formatCpuFreq(mhz) {
	var v = Number(mhz) || 1100;

	if (v >= 1000)
		return (v / 1000).toFixed(v % 1000 === 0 ? 0 : 1) + 'GHz';

	return v + 'MHz';
}

function calcPps(prevVal, currVal, dtSec) {
	if (prevVal == null || currVal == null || !dtSec || dtSec <= 0)
		return 0;

	var d = Number(currVal) - Number(prevVal);

	if (!(d > 0))
		return 0;

	return d / dtSec;
}

function onOff(v) {
	return v ? _('On') : _('Off');
}

function formatMbps(mbps) {
	var v = Number(mbps);

	if (isNaN(v) || v < 0)
		return '0.00 Mbps';
	if (v >= 1000)
		return v.toFixed(0) + ' Mbps';
	if (v >= 100)
		return v.toFixed(1) + ' Mbps';

	return v.toFixed(2) + ' Mbps';
}

function calcDbmFromRaw(raw) {
	if (raw == null || raw <= 0)
		return null;

	/* SFF-8472 optical power unit: 0.1 uW = 0.0001 mW */
	var mw = raw * 0.0001;

	if (mw <= 0)
		return null;

	return 10 * Math.log(mw) / Math.LN10;
}

function calcCpuPercent(prev, curr) {
	if (!prev || !curr)
		return null;

	var dt = curr.total - prev.total;
	var di = curr.idle - prev.idle;

	if (dt <= 0)
		return 0;

	var pct = ((dt - di) / dt) * 100;

	if (pct < 0)
		pct = 0;
	if (pct > 100)
		pct = 100;

	return Math.round(pct);
}

function calcRateMbps(prevBytes, currBytes, dtSec) {
	if (prevBytes == null || currBytes == null || !dtSec || dtSec <= 0)
		return 0;

	var diff = currBytes - prevBytes;

	if (diff < 0)
		return 0;

	return (diff * 8) / (dtSec * 1000000);
}

function formatPonMode(mode) {
	switch (mode) {
	case 'xgpon':
		return 'XG-PON 10G/2.5G';
	case 'xgspon':
		return 'XGS-PON 10G/10G';
	case 'gpon':
		return 'GPON 2.5G/1.25G';
	case 'epon-10g-10g':
		return '10G-EPON 10G/10G';
	case 'epon-10g-1g':
		return '10G-EPON 10G/1G';
	case 'epon-1g':
		return 'EPON 1G/1G';
	case 'none':
	case '':
		return _('Not active');
	default:
		return mode;
	}
}

function getOnuBadge(optical) {
	if (!optical || !optical.available)
		return { text: _('Unavailable'), cls: 'zx133-hw-badge-muted' };

	if (!optical.optical_signal)
		return { text: _('No optical signal'), cls: 'zx133-hw-badge-danger' };

	var stateName = optical.onu_state_name || '';

	if (!stateName && optical.onu_state) {
		var map = {
			1: 'O1',
			2: 'O2',
			3: 'O2-3',
			4: 'O4',
			5: 'O5',
			6: 'O6',
			7: 'O7'
		};
		stateName = map[optical.onu_state] || ('O' + optical.onu_state);
	}

	if (stateName === 'O5' || optical.service_ready)
		return { text: _('O5 Online'), cls: 'zx133-hw-badge-success' };

	if (stateName === 'O7')
		return { text: 'O7', cls: 'zx133-hw-badge-danger' };

	if (stateName)
		return { text: stateName, cls: 'zx133-hw-badge-warning' };

	return { text: _('Signal OK'), cls: 'zx133-hw-badge-primary' };
}

function getOpticalMetrics(optical) {
	var rxDbm = null;
	var txDbm = null;
	var tempC = null;
	var voltV = null;

	if (optical && optical.diag_ok) {
		rxDbm = optical.rx_dbm != null ? optical.rx_dbm : calcDbmFromRaw(optical.rx_pwr_raw);
		txDbm = optical.tx_dbm != null ? optical.tx_dbm : calcDbmFromRaw(optical.tx_pwr_raw);
		tempC = optical.temp_c != null ? optical.temp_c :
			(optical.temp_raw != null ? optical.temp_raw / 256.0 : null);
		voltV = optical.voltage_v != null ? optical.voltage_v :
			(optical.voltage_raw != null ? optical.voltage_raw / 10000.0 : null);
	}

	return {
		rxDbm: rxDbm,
		txDbm: txDbm,
		tempC: tempC,
		voltV: voltV
	};
}

function rxBarPercent(rxDbm) {
	if (rxDbm == null)
		return 0;

	/* Map -30 dBm .. -8 dBm to 0 .. 100% */
	var pct = ((rxDbm - (-30)) / 22) * 100;

	if (pct < 4)
		pct = 4;
	if (pct > 100)
		pct = 100;

	return Math.round(pct);
}

function rxBarColorClass(rxDbm) {
	if (rxDbm == null)
		return 'zx133-hw-fill-primary';
	if (rxDbm < -27 || rxDbm > -7)
		return 'zx133-hw-fill-danger';
	if (rxDbm < -24 || rxDbm > -9)
		return 'zx133-hw-fill-warning';

	return 'zx133-hw-fill-success';
}

function renderKpiSection(data, prev, dtSec) {
	var cpu = data.cpu || {};
	var cores = Array.isArray(cpu.cores) ? cpu.cores : [];
	var temps = Array.isArray(cpu.temps) ? cpu.temps : [];
	var prevCpu = prev ? (prev.cpu || {}) : null;
	var prevCoresMap = {};

	if (prevCpu && Array.isArray(prevCpu.cores)) {
		prevCpu.cores.forEach(function(c) {
			prevCoresMap[c.id] = c;
		});
	}

	var totalCpuPct = calcCpuPercent(prevCpu ? prevCpu.total : null, cpu.total);
	var coreRows = cores.map(function(core, idx) {
		var pct = calcCpuPercent(prevCoresMap[core.id], core);
		var barWidth = pct != null ? pct : 0;
		var barCls = idx % 2 === 0 ? 'zx133-hw-fill-primary' : 'zx133-hw-fill-success';

		if (barWidth >= 85)
			barCls = 'zx133-hw-fill-danger';
		else if (barWidth >= 65)
			barCls = 'zx133-hw-fill-warning';

		return E('div', { 'class': 'zx133-hw-core-row zx133-hw-mono' }, [
			E('span', { 'class': 'zx133-hw-core-label' }, 'CPU' + core.id),
			E('div', { 'class': 'zx133-hw-track' }, [
				E('div', { 'class': 'zx133-hw-fill ' + barCls, 'style': 'width:' + barWidth + '%' })
			]),
			E('span', { 'class': 'zx133-hw-core-pct' }, pct != null ? (pct + '%') : '--')
		]);
	});

	if (coreRows.length === 0) {
		coreRows.push(E('div', { 'class': 'zx133-hw-muted' }, _('No CPU core data')));
	}

	var cpuTempC = (cpu.temp_c != null) ? Number(cpu.temp_c) : null;

	if (cpuTempC == null) {
		for (var ti = 0; ti < temps.length; ti++) {
			var tItem = temps[ti];
			if (tItem && tItem.temp_c != null &&
			    (tItem.kind === 'cpu' || /^(cpu|soc|pvt)/i.test(tItem.label || ''))) {
				cpuTempC = Number(tItem.temp_c);
				break;
			}
		}
	}

	var cpuTempBadge = null;

	if (cpuTempC != null && !isNaN(cpuTempC)) {
		var cpuTempBadgeCls = cpuTempC >= 80 ? 'zx133-hw-badge-danger' :
			(cpuTempC >= 65 ? 'zx133-hw-badge-warning' : 'zx133-hw-badge-success');

		cpuTempBadge = E('span', { 'class': 'zx133-hw-badge zx133-hw-mono ' + cpuTempBadgeCls },
			cpuTempC.toFixed(1) + ' °C');
	}

	var loadArr = Array.isArray(cpu.load) ? cpu.load : [ 0, 0, 0 ];
	var loadStr = 'load: ' +
		Number(loadArr[0] || 0).toFixed(2) + ' ' +
		Number(loadArr[1] || 0).toFixed(2) + ' ' +
		Number(loadArr[2] || 0).toFixed(2);

	var extraTemps = temps.filter(function(t) {
		return t && t.temp_c != null &&
			t.kind !== 'cpu' && !/^(cpu|soc|pvt)/i.test(t.label || '');
	});

	if (extraTemps.length > 0) {
		var tempParts = extraTemps.map(function(t) {
			return t.label + ' ' + Number(t.temp_c || 0).toFixed(1) + '°C';
		});
		loadStr += ' · ' + tempParts.join(' · ');
	}

	var coreListCls = cores.length >= 4 ? 'zx133-hw-core-grid' : 'zx133-hw-core-list';
	var cpuTopRightChildren = [];

	if (cpuTempBadge)
		cpuTopRightChildren.push(cpuTempBadge);
	cpuTopRightChildren.push(E('span', { 'class': 'zx133-hw-mono' },
		totalCpuPct != null ? _('Total %d%%').format(totalCpuPct) : _('Sampling...')));

	var cpuTitleVal = (cpu.soc || 'ZX279133') + ' · ' + (cores.length || 2) +
		'× A53 @ ' + formatCpuFreq(cpu.cpu_mhz);

	if (cpuTempC != null && !isNaN(cpuTempC))
		cpuTitleVal += ' · ' + cpuTempC.toFixed(1) + ' °C';

	var cpuCard = E('div', { 'class': 'zx133-hw-card' }, [
		E('div', { 'class': 'zx133-hw-card-top' }, [
			E('span', {}, _('SoC / CPU Load & Temp')),
			E('div', { 'class': 'zx133-hw-card-top-right' }, cpuTopRightChildren)
		]),
		E('div', { 'class': 'zx133-hw-kpi-val' }, cpuTitleVal),
		E('div', { 'class': coreListCls }, coreRows),
		E('div', { 'class': 'zx133-hw-muted zx133-hw-mono' }, loadStr)
	]);

	/* Optical KPI card */
	var optical = data.optical || {};
	var optBadge = getOnuBadge(optical);
	var optM = getOpticalMetrics(optical);
	var optMain = (optM.rxDbm != null ? optM.rxDbm.toFixed(2) + ' dBm' : '-- dBm') +
		' · ' + (optM.tempC != null ? optM.tempC.toFixed(1) + ' °C' : '-- °C');
	var txStr = optM.txDbm != null ?
		((optM.txDbm >= 0 ? '+' : '') + optM.txDbm.toFixed(2) + ' dBm') : '-- dBm';
	var voltStr = optM.voltV != null ? (optM.voltV.toFixed(2) + ' V') : '-- V';
	var optFooter = 'TX ' + txStr + ' · ' + voltStr;

	if (optical.bosa_vendor_pn)
		optFooter += ' · ' + optical.bosa_vendor_pn;

	var optLink = formatPonMode(optical.active_mode || optical.configured_mode) +
		' · ' + (optical.source || '--');

	if (optical.sn)
		optLink += ' · SN ' + optical.sn;
	if (optical.calib_source)
		optLink += ' · ' + optical.calib_source;

	var opticalCard = E('div', { 'class': 'zx133-hw-card' }, [
		E('div', { 'class': 'zx133-hw-card-top' }, [
			E('span', {}, _('RX Optical Power / Temp')),
			E('span', { 'class': 'zx133-hw-badge ' + optBadge.cls }, optBadge.text)
		]),
		E('div', { 'class': 'zx133-hw-kpi-val zx133-hw-mono' }, optMain),
		E('div', { 'class': 'zx133-hw-track' }, [
			E('div', {
				'class': 'zx133-hw-fill ' + rxBarColorClass(optM.rxDbm),
				'style': 'width:' + rxBarPercent(optM.rxDbm) + '%'
			})
		]),
		E('div', { 'class': 'zx133-hw-muted zx133-hw-mono' }, optFooter),
		E('div', { 'class': 'zx133-hw-muted zx133-hw-mono' }, optLink)
	]);

	/* NPU Offload KPI card */
	var np = data.np || {};
	var npTm = np.tm || {};
	var npPunt = np.punt || {};
	var npUt = np.ut || {};
	var prevNp = prev ? (prev.np || null) : null;
	var prevTm = (prevNp && prevNp.tm) ? prevNp.tm : {};
	var tmInPps = calcPps(prevTm.in_fwd, npTm.in_fwd, dtSec);
	var tmOutPps = calcPps(prevTm.out_fwd, npTm.out_fwd, dtSec);

	var npBadgeText = !np.available ? _('Unavailable') :
		(np.ppu_armed ? _('PPU Armed') : _('PPU Idle'));
	var npBadgeCls = !np.available ? 'zx133-hw-badge-muted' :
		(np.ppu_armed ? 'zx133-hw-badge-primary' : 'zx133-hw-badge-warning');

	var npTitleVal = !np.available ? _('Not detected') :
		(np.source === 'legacy-np' ?
			_('%d flows active').format(np.flows_active || 0) :
			_('PPU @ %d MHz · FDB %d hw / %d sw').format(
				np.ppu_clk_mhz || 0, np.fdb_hw || 0, np.fdb_cache || 0));

	var npBodyNodes = [];

	if (np.available) {
		npBodyNodes.push(E('div', { 'class': 'zx133-hw-dir-row zx133-hw-mono' }, [
			E('span', { 'class': 'zx133-hw-dir-item' },
				np.source === 'legacy-np' ?
					_('Legacy offload driver') :
					_('UT %d/%d armed').format(npUt.armed || 0, npUt.need || 0)),
			E('span', { 'class': 'zx133-hw-dir-item' },
				_('Punt %s').format(formatCount(npPunt.total || 0)))
		]));

		if (npTm.available) {
			npBodyNodes.push(E('div', { 'class': 'zx133-hw-dir-row zx133-hw-mono' }, [
				E('span', { 'class': 'zx133-hw-dir-item' }, [
					E('span', { 'class': 'zx133-hw-rx-label' }, '↓'),
					E('strong', {}, formatPps(tmInPps)),
					E('span', { 'class': 'zx133-hw-muted' }, 'in')
				]),
				E('span', { 'class': 'zx133-hw-dir-item' }, [
					E('span', { 'class': 'zx133-hw-tx-label' }, '↑'),
					E('strong', {}, formatPps(tmOutPps)),
					E('span', { 'class': 'zx133-hw-muted' }, 'out')
				]),
				E('span', { 'class': 'zx133-hw-dir-item' },
					_('Drop %s').format(formatCount(npTm.out_drop || 0)))
			]));
		}
	} else {
		npBodyNodes.push(E('div', { 'class': 'zx133-hw-muted' }, '--'));
	}

	var npTotalFooter = !np.available ?
		_('Requires debugfs zx279133-l2br / zx279133-tm') :
		_('Fwd %s pkts · %s').format(
			formatCount(npTm.out_fwd || 0),
			np.source || 'debugfs');

	var npCard = E('div', { 'class': 'zx133-hw-card' }, [
		E('div', { 'class': 'zx133-hw-card-top' }, [
			E('span', {}, _('NPU Cores & Flow Offload')),
			E('div', { 'class': 'zx133-hw-card-top-right' }, [
				E('span', { 'class': 'zx133-hw-badge ' + npBadgeCls }, npBadgeText),
				E('span', { 'class': 'zx133-hw-mono' }, npTm.available ? formatPps(tmOutPps) : '--')
			])
		]),
		E('div', { 'class': 'zx133-hw-kpi-val zx133-hw-mono' }, npTitleVal)
	].concat(npBodyNodes).concat([
		E('div', { 'class': 'zx133-hw-muted zx133-hw-mono' }, npTotalFooter)
	]));

	/* Memory KPI card */
	var mem = data.memory || {};
	var totalKb = mem.total_kb || 0;
	var availKb = mem.available_kb || 0;
	var usedKb = totalKb > availKb ? (totalKb - availKb) : 0;
	var memPct = totalKb > 0 ? Math.round((usedKb / totalKb) * 100) : 0;
	var memBarCls = memPct >= 85 ? 'zx133-hw-fill-danger' :
		(memPct >= 70 ? 'zx133-hw-fill-warning' : 'zx133-hw-fill-primary');
	var ddrLabel = mem.ddr_mb ? (_('Physical Memory (%d MB)').format(mem.ddr_mb)) : _('Physical Memory');

	var memCard = E('div', { 'class': 'zx133-hw-card' }, [
		E('div', { 'class': 'zx133-hw-card-top' }, [
			E('span', {}, ddrLabel),
			E('span', { 'class': 'zx133-hw-mono' }, memPct + '%')
		]),
		E('div', { 'class': 'zx133-hw-kpi-val zx133-hw-mono' },
			Math.round(usedKb / 1024) + ' / ' + Math.round(totalKb / 1024) + ' MiB'),
		E('div', { 'class': 'zx133-hw-track' }, [
			E('div', {
				'class': 'zx133-hw-fill ' + memBarCls,
				'style': 'width:' + memPct + '%'
			})
		]),
		E('div', { 'class': 'zx133-hw-muted zx133-hw-mono' },
			_('Reserved %d MiB · Free %d MiB').format(
				mem.reserved_mb || 0,
				Math.round(availKb / 1024)
			))
	]);

	var sideStack = E('div', { 'class': 'zx133-hw-kpi-stack' }, [
		opticalCard,
		memCard
	]);

	return E('section', { 'class': 'zx133-hw-kpi-grid' }, [
		cpuCard, npCard, sideStack
	]);
}

function renderPortsAndNpSection(data, prev, dtSec) {
	var ports = Array.isArray(data.ports) ? data.ports : [];
	var optical = data.optical || {};
	var np = data.np || {};
	var prevNp = prev ? (prev.np || null) : null;
	var prevPortsMap = {};

	if (prev && Array.isArray(prev.ports)) {
		prev.ports.forEach(function(p) {
			prevPortsMap[p.name] = p;
		});
	}

	var portCards = ports.map(function(port) {
		var prevPort = prevPortsMap[port.name];
		var rxMbps = calcRateMbps(prevPort ? prevPort.rx_bytes : null, port.rx_bytes, dtSec);
		var txMbps = calcRateMbps(prevPort ? prevPort.tx_bytes : null, port.tx_bytes, dtSec);
		var isPon = port.is_pon === true;
		var isUp = isPon ? (port.carrier || optical.optical_signal || port.operstate === 'up') :
			(port.carrier || port.operstate === 'up');

		var cardCls = 'zx133-hw-port';
		var badgeText = _('Disconnected');
		var badgeCls = 'zx133-hw-badge-muted';
		var dotCls = 'zx133-hw-dot-muted';
		var linkText = _('No carrier');
		var portTitle = port.name.toUpperCase() + (port.max_speed >= 2500 ? ' (2.5G)' : '');

		if (isPon) {
			cardCls += isUp ? ' zx133-hw-port-pon' : ' zx133-hw-port-down';
			badgeText = _('Optical');
			badgeCls = isUp ? 'zx133-hw-badge-primary' : 'zx133-hw-badge-muted';
			dotCls = isUp ? 'zx133-hw-dot-primary' : 'zx133-hw-dot-muted';
			linkText = formatPonMode(optical.active_mode || optical.configured_mode);
		} else if (isUp) {
			var spd = port.speed > 0 ? port.speed : 0;
			var duplexLabel = port.duplex === 'half' ? _('Half') : _('Full');

			if (spd >= 2500) {
				cardCls += ' zx133-hw-port-fast';
				badgeText = spd === 2500 ? '2.5G' : (spd + 'M');
				badgeCls = 'zx133-hw-badge-primary';
				dotCls = 'zx133-hw-dot-primary';
			} else if (spd >= 1000) {
				cardCls += ' zx133-hw-port-up';
				badgeText = spd + 'M';
				badgeCls = 'zx133-hw-badge-success';
				dotCls = 'zx133-hw-dot-success';
			} else if (spd > 0) {
				cardCls += ' zx133-hw-port-up';
				badgeText = spd + 'M';
				badgeCls = 'zx133-hw-badge-warning';
				dotCls = 'zx133-hw-dot-warning';
			} else {
				cardCls += ' zx133-hw-port-up';
				badgeText = _('Up');
				badgeCls = 'zx133-hw-badge-success';
				dotCls = 'zx133-hw-dot-success';
			}

			linkText = spd > 0 ? (spd + 'M ' + duplexLabel) : _('Link Up');
			if (port.max_speed >= 2500 && spd < 2500)
				linkText += ' · ' + _('2.5G capable');
		} else {
			cardCls += ' zx133-hw-port-down';
		}

		return E('div', { 'class': cardCls }, [
			E('div', { 'class': 'zx133-hw-port-head' }, [
				E('span', { 'class': 'zx133-hw-port-name zx133-hw-mono' }, portTitle),
				E('span', { 'class': 'zx133-hw-badge ' + badgeCls }, badgeText)
			]),
			E('div', { 'class': 'zx133-hw-port-link' }, [
				E('span', { 'class': 'zx133-hw-dot ' + dotCls }),
				E('span', {}, linkText)
			]),
			E('div', { 'class': 'zx133-hw-rate-box zx133-hw-mono' }, [
				E('div', { 'class': 'zx133-hw-rate-row' }, [
					E('span', { 'class': isUp ? 'zx133-hw-rx-label' : 'zx133-hw-muted' }, '↓ ' + _('RX')),
					E('strong', {}, formatMbps(isUp ? rxMbps : 0))
				]),
				E('div', { 'class': 'zx133-hw-rate-row' }, [
					E('span', { 'class': isUp ? 'zx133-hw-tx-label' : 'zx133-hw-muted' }, '↑ ' + _('TX')),
					E('strong', {}, formatMbps(isUp ? txMbps : 0))
				])
			]),
			E('div', { 'class': 'zx133-hw-muted zx133-hw-mono' }, [
				E('div', {}, _('Total RX') + ': ' + formatBytes(port.rx_bytes)),
				E('div', {}, _('Total TX') + ': ' + formatBytes(port.tx_bytes))
			])
		]);
	});

	if (portCards.length === 0) {
		portCards.push(E('div', { 'class': 'zx133-hw-muted' }, _('No physical Ethernet/PON interfaces found.')));
	}

	/* ------------------------------------------------------------------ */
	/* NP hardware offload details (ZX279133 full-source / immortalwrt-Hyfy) */
	/* ------------------------------------------------------------------ */
	var npTm = np.tm || {};
	var npUt = np.ut || {};
	var npPunt = np.punt || {};
	var npMcast = np.mcast || {};
	var npWanid = np.wanid || {};
	var npPuntIdm = np.punt_idm || {};
	var prevNp = prev ? (prev.np || null) : null;
	var prevTm = (prevNp && prevNp.tm) ? prevNp.tm : {};
	var tmInPps = calcPps(prevTm.in_fwd, npTm.in_fwd, dtSec);
	var tmOutPps = calcPps(prevTm.out_fwd, npTm.out_fwd, dtSec);
	var tmAvail = npTm.available === true;
	var npBox;

	function ppCard(title, value, lines) {
		var children = [ E('div', { 'class': 'zx133-hw-muted' }, title) ];

		if (value != null)
			children.push(E('div', { 'class': 'zx133-hw-pp-val zx133-hw-mono' }, value));

		(lines || []).forEach(function(l) {
			if (l)
				children.push(E('div', { 'class': 'zx133-hw-muted zx133-hw-mono' }, l));
		});

		return E('div', { 'class': 'zx133-hw-pp-card' }, children);
	}

	if (!np.available) {
		npBox = E('div', { 'class': 'zx133-hw-pp-box' }, [
			E('div', { 'class': 'zx133-hw-pp-head' }, [
				E('span', { 'class': 'zx133-hw-pp-title' },
					_('NP Hardware Flow Offload (PPU Fast-Path + L2 Bridge + TM/BMU)')),
				E('span', { 'class': 'zx133-hw-badge zx133-hw-badge-muted' }, _('Unavailable'))
			]),
			E('div', { 'class': 'zx133-hw-muted' },
				_('Cannot read /sys/kernel/debug/zx279133-l2br or zx279133-tm. Make sure debugfs is mounted and the zx279133-eth driver is loaded.'))
		]);
	} else {
		var npBadgeCls = np.ppu_armed ? 'zx133-hw-badge-primary' : 'zx133-hw-badge-warning';
		var ppuBadgeText = np.ppu_armed ? _('PPU Armed') : _('PPU Idle');
		var utText = _('UT match %d/%d armed · ext %d · ovf %d').format(
			npUt.armed || 0, npUt.need || 0, npUt.ext_slots || 0, npUt.ovf || 0);
		var tmSummaryText = tmAvail ?
			_('In %s · Out %s · Drop %s').format(
				formatCount(npTm.in_fwd), formatCount(npTm.out_fwd), formatCount(npTm.out_drop)) :
			'--';

		var npuDetailCards = [];

		if (np.source === 'legacy-np') {
			var legacyCap = np.flows_max || 2048;

			npuDetailCards.push(ppCard(_('Legacy NP flow offload'),
				_('%d / %d flows').format(np.flows_active || 0, legacyCap), [
					_('Added %s · Deleted %s · Failed %s').format(
						formatCount(np.flows_added), formatCount(np.flows_deleted), formatCount(np.flows_failed)),
					_('Hash full %s').format(formatCount(np.hash_full)),
					_('SPA %s · HW ready %s').format(onOff(np.spa_active), onOff(np.hw_ready))
				]));
		} else {
			npuDetailCards.push(ppCard(_('PPU fast-path'),
				np.ppu_armed ? _('Armed') : _('Idle'), [
					_('PPU clock %d MHz · L2 bridge %s').format(np.ppu_clk_mhz || 0, onOff(np.vid_key_active)),
					_('d13u %s · active WAN port %s · slots %d').format(
						onOff(np.d13u_armed),
						np.active_wan_port >= 0 ? String(np.active_wan_port) : '--',
						np.active_count || 0),
					_('PON active %d').format(np.pon_active_count || 0)
				]));

			npuDetailCards.push(ppCard(_('Bridge FDB'),
				_('%d hw / %d sw').format(np.fdb_hw || 0, np.fdb_cache || 0), [
					utText,
					_('UT slot full %d · Tag slot full %d').format(
						npUt.ut_slots_full || 0, npUt.tag_slots_full || 0),
					_('OvF busy %s · OvF pc %s').format(
						onOff(npUt.ovf_busy), formatCount(npUt.ovf_pc))
				]));

			npuDetailCards.push(ppCard(_('Traffic Manager (TM)'),
				tmAvail ? (formatPps(tmOutPps) + ' · ' + formatPps(tmInPps)) : '--', [
					tmAvail ? _('In %s · Out %s').format(
						formatCount(npTm.in_fwd), formatCount(npTm.out_fwd)) : '',
					tmAvail ? _('Drop %s (red_up %s · red_dn %s · woe %s)').format(
						formatCount(npTm.out_drop), formatCount(npTm.red_up),
						formatCount(npTm.red_dn), formatCount(npTm.red_woe)) : '',
					npTm.bmu_normal ? _('BMU %d buffer · jumbo %d · bppe %d').format(
						npTm.bmu_normal, npTm.bmu_jumbo, npTm.bppe_cnt) : ''
				]));

			var puntReasonText = [];
			var reasons = npPunt.reasons || {};
			Object.keys(reasons).forEach(function(k) {
				if (reasons[k])
					puntReasonText.push(k + ' ' + formatCount(reasons[k]));
			});

			npuDetailCards.push(ppCard(_('Punt & WAN-ID'),
				_('%s punts').format(formatCount(npPunt.total || 0)), [
					puntReasonText.length ? puntReasonText.join(' · ') : _('No punt events'),
					npWanid.available ? _('WAN-ID %d active (%d slots) · PPPoE %d · SNAT %s').format(
						npWanid.count || 0, npWanid.records_total || 0,
						npWanid.pppoe || 0, formatCount(npWanid.snat)) : '',
					npPuntIdm.available ? _('IDM punt %s · slots %d · ovf %d').format(
						onOff(npPuntIdm.enabled), npPuntIdm.slots || 0, npPuntIdm.overflow || 0) : ''
				]));

			npuDetailCards.push(ppCard(_('Multicast'),
				_('Groups %d · ACL %d').format(npMcast.active_groups || 0, npMcast.active_acls || 0), [
					npMcast.available ? _('Syncs %d · installs %d · updates %d · removals %d · errors %d').format(
						npMcast.syncs || 0, npMcast.installs || 0, npMcast.updates || 0,
						npMcast.removals || 0, npMcast.errors || 0) : '',
					npMcast.available ? _('Wi-Fi %s · CPU copy %s · retry %d').format(
						onOff(npMcast.wifi), onOff(npMcast.cpu_copy), npMcast.retry_pending || 0) : '',
					npMcast.cpu_copy_rx ? _('CPU copy RX %s / TX %s').format(
						formatCount(npMcast.cpu_copy_rx), formatCount(npMcast.cpu_copy_tx)) : ''
				]));
		}

		var slotCards = (Array.isArray(np.slots) ? np.slots : []).map(function(sl) {
			return ppCard(_('Slot %d (%s)').format(sl.index, sl.mode || '--'),
				_('%d hw / %d sw FDB').format(sl.fdb_hw || 0, sl.fdb_sw || 0), [
					_('Bridge %s · ports %s').format(sl.bridge || '--', sl.ports || '--'),
					_('PON %s · Mcast %s · GEM %d').format(sl.pon || '--', sl.mcast || '--', sl.gem || 0),
					_('L3 %s · VF %s · active %s · Wi-Fi %d').format(
						onOff(sl.l3), onOff(sl.vf), onOff(sl.act), sl.wifi || 0)
				]);
		});

		var npuGridChildren = npuDetailCards.concat(slotCards);

		npBox = E('div', { 'class': 'zx133-hw-pp-box' }, [
			E('div', { 'class': 'zx133-hw-pp-head' }, [
				E('span', { 'class': 'zx133-hw-pp-title' },
					_('NP Hardware Flow Offload (PPU Fast-Path + L2 Bridge + TM/BMU)')),
				E('div', { 'class': 'zx133-hw-pp-badges' }, [
					E('span', { 'class': 'zx133-hw-badge ' + npBadgeCls }, ppuBadgeText),
					E('span', { 'class': 'zx133-hw-badge zx133-hw-badge-muted' },
						_('Source') + ': ' + (np.source || '--'))
				])
			]),
			E('div', { 'class': 'zx133-hw-npu-box' }, [
				E('div', { 'class': 'zx133-hw-npu-head' }, [
					E('span', { 'class': 'zx133-hw-pp-title' },
						_('ZX279133 NPU (PPU @ %d MHz · debugfs)').format(np.ppu_clk_mhz || 0)),
					E('span', { 'class': 'zx133-hw-muted zx133-hw-mono' }, tmSummaryText)
				]),
				E('div', { 'class': 'zx133-hw-npu-grid' }, npuGridChildren)
			])
		]);
	}

	/* ------------------------------------------------------------------ */
	/* Wi-Fi hardware offload (QCA WOE)                                   */
	/* ------------------------------------------------------------------ */
	var woe = data.woe || {};
	var woeBox;

	if (!woe.available) {
		woeBox = E('div', { 'class': 'zx133-hw-pp-box' }, [
			E('div', { 'class': 'zx133-hw-pp-head' }, [
				E('span', { 'class': 'zx133-hw-pp-title' }, _('Wi-Fi Hardware Offload (QCA WOE)')),
				E('span', { 'class': 'zx133-hw-badge zx133-hw-badge-muted' }, _('Unavailable'))
			]),
			E('div', { 'class': 'zx133-hw-muted' },
				_('Cannot read /sys/kernel/debug/zx279133_wifi.'))
		]);
	} else {
		var woeIdle = /idle/i.test(woe.mode || '');
		var woeBadgeCls = woe.active ? 'zx133-hw-badge-success' :
			(woeIdle ? 'zx133-hw-badge-warning' : 'zx133-hw-badge-muted');
		var woeBadgeText = woe.mode || (woe.active ? _('Active') : _('Standby'));

		woeBox = E('div', { 'class': 'zx133-hw-pp-box' }, [
			E('div', { 'class': 'zx133-hw-pp-head' }, [
				E('span', { 'class': 'zx133-hw-pp-title' }, _('Wi-Fi Hardware Offload (QCA WOE)')),
				E('div', { 'class': 'zx133-hw-pp-badges' }, [
					E('span', { 'class': 'zx133-hw-badge ' + woeBadgeCls }, woeBadgeText),
					E('span', { 'class': 'zx133-hw-badge zx133-hw-badge-muted' },
						_('Driver') + ': ' + (woe.driver || '--'))
				])
			]),
			E('div', { 'class': 'zx133-hw-pp-grid' }, [
				ppCard(_('WOE state'), woe.mode || '--', [
					_('woe_enable %s · WMM QoS %s').format(woe.woe_enable || '--', onOff(woe.wmm_qos)),
					_('WOE clock %d MHz').format(woe.clk_mhz || 0),
					woe.active ? _('Hardware offload active') : _('AP traffic uses CPU path (WOE idle)')
				]),
				ppCard(_('Datapath flags'),
					_('d17 %s · d18 %s · d21 %s').format(onOff(woe.d17), onOff(woe.d18), onOff(woe.d21)), [
					_('AP %d · STA %d · traffic points %d').format(woe.aps || 0, woe.stas || 0, woe.tp_count || 0),
					_('Radio: ath12k QCN9274 (Wi-Fi 7)')
				]),
				ppCard(_('TX path'),
					woe.active ? _('HW offload') : _('CPU / mac80211'), [
					_('wmm_qos %s · d21 %s').format(onOff(woe.wmm_qos), onOff(woe.d21)),
					_('engines attached: %d').format((Array.isArray(woe.engines) ? woe.engines.length : 0))
				])
			])
		]);
	}

	/* ------------------------------------------------------------------ */
	/* FTTR downlink (ZX279133 FTTR MAC / ZFP)                            */
	/* ------------------------------------------------------------------ */
	var fttr = data.fttr || {};
	var fttrBox;

	if (fttr.available) {
		var fttrBadgeCls = fttr.enabled ? 'zx133-hw-badge-success' : 'zx133-hw-badge-muted';
		var fttrBadgeText = fttr.enabled ? _('Forwarding') : (fttr.zfp_fttr ? _('Ready (idle)') : _('Off'));

		fttrBox = E('div', { 'class': 'zx133-hw-pp-box' }, [
			E('div', { 'class': 'zx133-hw-pp-head' }, [
				E('span', { 'class': 'zx133-hw-pp-title' }, _('FTTR Downlink (ZX279133 FTTR / ZFP)')),
				E('div', { 'class': 'zx133-hw-pp-badges' }, [
					E('span', { 'class': 'zx133-hw-badge ' + fttrBadgeCls }, fttrBadgeText),
					E('span', { 'class': 'zx133-hw-badge zx133-hw-badge-muted' }, 'netdev: fttr0')
				])
			]),
			E('div', { 'class': 'zx133-hw-pp-grid' }, [
				ppCard(_('FTTR port'),
					_('UNI %d · SDT %s').format(fttr.uni || 0, fttr.sdt || '--'), [
						_('zfp_fttr %s · enabled %s').format(onOff(fttr.zfp_fttr), onOff(fttr.enabled)),
						_('Hairpin %s · isolate %s').format(onOff(fttr.hairpin), onOff(fttr.isolate)),
						_('ONU mask %s').format(fttr.onu_mask || '--')
					]),
				ppCard(_('FTTR queues'),
					_('in_pc %d · tx %s').format(fttr.in_pc || 0, fttr.tx_pc || '--'), [
						_('learned %d · zcam %d · fail %d').format(
							fttr.learned || 0, fttr.zcam || 0, fttr.zcam_fail || 0),
						_('GEM tail %s · up_hw %s').format(fttr.gem_tail || '--', fttr.up_hw || '--'),
						_('hp %d · l2hp armed %s').format(fttr.hp || 0, onOff(fttr.l2hp_armed))
					]),
				ppCard(_('FTTR FDB'),
					_('%d / %d').format(fttr.learned || 0, fttr.fdb_max || 0), [
						_('FDB full %d').format(fttr.fdb_full || 0),
						_('rx_no_gem %d · OMCI SP %d').format(fttr.rx_no_gem || 0, fttr.omci_sp || 0),
						_('PON echo drops %d').format(fttr.pon_echo_drops || 0)
					])
			])
		]);
	} else {
		fttrBox = E('div', { 'class': 'zx133-hw-pp-box' }, [
			E('div', { 'class': 'zx133-hw-pp-head' }, [
				E('span', { 'class': 'zx133-hw-pp-title' }, _('FTTR Downlink (ZX279133 FTTR / ZFP)')),
				E('span', { 'class': 'zx133-hw-badge zx133-hw-badge-muted' }, _('Unavailable'))
			]),
			E('div', { 'class': 'zx133-hw-muted' },
				_('Cannot read /sys/kernel/debug/zx279133-fttr.'))
		]);
	}

	/* ------------------------------------------------------------------ */
	/* Optical / PON link detail                                          */
	/* ------------------------------------------------------------------ */
	var optBadge = getOnuBadge(optical);
	var optM = getOpticalMetrics(optical);
	var optBox = E('div', { 'class': 'zx133-hw-pp-box' }, [
		E('div', { 'class': 'zx133-hw-pp-head' }, [
			E('span', { 'class': 'zx133-hw-pp-title' }, _('PON Optical Module & ONU State')),
			E('div', { 'class': 'zx133-hw-pp-badges' }, [
				E('span', { 'class': 'zx133-hw-badge ' + optBadge.cls }, optBadge.text),
				E('span', { 'class': 'zx133-hw-badge zx133-hw-badge-muted' },
					_('Source') + ': ' + (optical.source || '--'))
			])
		]),
		E('div', { 'class': 'zx133-hw-pp-grid' }, [
			ppCard(_('Optical DDM'),
				_('RX %s dBm · TX %s dBm').format(
					optM.rxDbm != null ? optM.rxDbm.toFixed(2) : '--',
					optM.txDbm != null ? ((optM.txDbm >= 0 ? '+' : '') + optM.txDbm.toFixed(2)) : '--'), [
					_('Temp %s °C · VCC %s V · Bias %s mA').format(
						optM.tempC != null ? optM.tempC.toFixed(1) : '--',
						optM.voltV != null ? optM.voltV.toFixed(2) : '--',
						optical.tx_bias_ma != null ? Number(optical.tx_bias_ma).toFixed(2) : '--'),
					_('DDM %s · calibrated %s').format(onOff(optical.ddm_valid), onOff(optical.diag_ok)),
					optical.calib_source ? _('Calib %s · %s').format(
						optical.calib_status || '--', optical.calib_source) : '',
					optical.calib_chip ? _('Chip %s · requested %s').format(
						optical.calib_chip, optical.calib_requested_mode || '--') : ''
				]),
			ppCard(_('PON state'),
				formatPonMode(optical.active_mode || optical.configured_mode), [
					_('ONU state %s · ONU-ID %s').format(
						optical.onu_state_name || '--',
						optical.onu_id_valid ? String(optical.onu_id) : '--'),
					_('RX LOS %s · PLL %s · CDR %s').format(
						optical.rx_los ? _('On') : _('Off'),
						onOff(optical.pll_locked), onOff(optical.cdr_locked)),
					_('DS synced %s · service ready %s').format(
						onOff(optical.ds_synced), onOff(optical.service_ready)),
					_('Keys %s · OMCI MIC %s · flows %d').format(
						onOff(optical.keys_derived), onOff(optical.omci_mic_verified), optical.flow_count || 0)
				]),
			ppCard(_('PON identity'),
				optical.sn || '--', [
					optical.loid ? _('LOID %s').format(optical.loid) : '',
					optical.eqd ? _('EqD %s').format(optical.eqd) : '',
					optical.serdes_sequence ? _('SerDes %s').format(optical.serdes_sequence) : '',
					optical.pon_tag ? _('PON tag %s').format(optical.pon_tag) : '',
					optical.factory_model ? _('Factory %s %s').format(
						optical.factory_model, optical.factory_hw_ver || '') : ''
				]),
			ppCard(_('PON counters'),
				_('PLOAM RX %s / TX %s').format(
					formatCount(optical.ploam_rx), formatCount(optical.ploam_tx)), [
					_('OMCI RX %s / TX %s').format(
						formatCount(optical.omci_rx), formatCount(optical.omci_tx)),
					_('FIFO recoveries %d · O5 stall %d').format(
						optical.fifo_recoveries || 0, optical.o5_stall_recoveries || 0),
					_('Deactivate %d · IRQ %s').format(
						optical.deactivate_cnt || 0, formatCount(optical.irq_cnt))
				])
		])
	]);

	return E('section', { 'class': 'zx133-hw-panel' }, [
		E('div', { 'class': 'zx133-hw-panel-head' }, [
			E('h3', {}, _('Physical Network Interfaces & NP Hardware Acceleration')),
			E('span', { 'class': 'zx133-hw-muted zx133-hw-mono' },
				'ZX279133 NP (PPU ' + (np.ppu_armed ? 'armed' : 'idle') + ' · L2 bridge · TM/BMU · FTTR · QCA WOE)')
		]),
		E('div', { 'class': 'zx133-hw-panel-body' }, [
			E('div', { 'class': 'zx133-hw-ports-grid' }, portCards),
			optBox,
			npBox,
			woeBox,
			fttrBox
		])
	]);
}

return view.extend({
	load: function() {
		return callHwStatus();
	},

	render: function(initialData) {
		var self = this;

		if (!document.getElementById('zx133-hw-css')) {
			var cssHref = L.resource('view/zx279133-hw/status.css');
			var link = document.createElement('link');
			link.id = 'zx133-hw-css';
			link.rel = 'stylesheet';
			link.href = cssHref + (cssHref.indexOf('?') >= 0 ? '&' : '?') + 'v=1';
			document.head.appendChild(link);
		}

		this.prevData = null;
		this.currData = initialData || {};
		this.polling = true;

		var contentBox = E('div', { 'id': 'zx133-hw-content' });
		var pollDot = E('span', { 'class': 'zx133-hw-dot zx133-hw-dot-success' });
		var pollLabel = E('span', {}, _('Auto refresh: On (3s)'));

		var updateView = function(nextData) {
			var prev = self.currData;
			var dtSec = 0;

			if (prev && prev.uptime != null && nextData && nextData.uptime != null)
				dtSec = nextData.uptime - prev.uptime;

			self.prevData = prev;
			self.currData = nextData || {};

			dom.content(contentBox, [
				renderKpiSection(self.currData, self.prevData, dtSec),
				renderPortsAndNpSection(self.currData, self.prevData, dtSec)
			]);
		};

		var doRefresh = function() {
			return callHwStatus().then(function(nextData) {
				updateView(nextData);
			});
		};

		var pollBtn = E('button', {
			'type': 'button',
			'class': 'zx133-hw-btn',
			'click': function() {
				self.polling = !self.polling;
				pollDot.className = 'zx133-hw-dot ' +
					(self.polling ? 'zx133-hw-dot-success' : 'zx133-hw-dot-muted');
				dom.content(pollLabel, self.polling ?
					_('Auto refresh: On (3s)') : _('Auto refresh: Paused'));
			}
		}, [ pollDot, pollLabel ]);

		var refreshBtn = E('button', {
			'type': 'button',
			'class': 'zx133-hw-btn zx133-hw-btn-primary',
			'click': function() {
				doRefresh();
			}
		}, _('Refresh now'));

		var boardModel = (this.currData.cpu && this.currData.cpu.model) ?
			this.currData.cpu.model : 'ZTE ZXHN G7716V6';
		var sysInfo = this.currData.system || {};
		var sysParts = [];

		if (sysInfo.distro)
			sysParts.push(sysInfo.distro + ' ' + (sysInfo.release || ''));
		if (sysInfo.revision)
			sysParts.push(sysInfo.revision);
		if (sysInfo.kernel)
			sysParts.push('Linux ' + sysInfo.kernel);
		if (sysParts.length > 0)
			boardModel += ' · ' + sysParts.join(' · ');

		dom.content(contentBox, [
			renderKpiSection(this.currData, null, 0),
			renderPortsAndNpSection(this.currData, null, 0)
		]);

		window.setTimeout(function() {
			if (self.polling)
				doRefresh();
		}, 900);

		poll.add(function() {
			if (!self.polling)
				return Promise.resolve();
			return doRefresh();
		}, 3);

		return E('div', { 'class': 'zx133-hw-root' }, [
			E('div', { 'class': 'zx133-hw-header' }, [
				E('div', { 'class': 'zx133-hw-title-wrap' }, [
					E('div', { 'class': 'zx133-hw-logo' }, 'ZX'),
					E('div', {}, [
						E('h2', {}, _('ZX279133 Hardware Status')),
						E('div', { 'class': 'zx133-hw-subtitle' }, boardModel)
					])
				]),
				E('div', { 'class': 'zx133-hw-controls' }, [ pollBtn, refreshBtn ])
			]),
			contentBox
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
