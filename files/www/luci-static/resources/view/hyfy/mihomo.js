'use strict';
'require view';
'require form';
'require uci';
return view.extend({
 load: function() { return uci.load('hyfy_mihomo'); },
 render: function() {
  var m = new form.Map('hyfy_mihomo', 'Hyfy 订阅代理', '使用 mihomo 的 IPv4 TCP REDIRECT 模式，不需要 TPROXY。仅接受 HTTPS Clash YAML 订阅（含 proxies 节点）；不支持通用 Base64 / v2ray 订阅。订阅中的 DNS、脚本、监听端口和规则不会直接执行；默认公网 IPv4 TCP 走所选节点，局域网直连。IPv6、UDP/QUIC 保持直连；这不是全流量代理。未配置、配置无效或核心退出时不接管流量。');
  var s = m.section(form.NamedSection, 'main', 'service', '配置');
  s.anonymous = true;
  s.option(form.Flag, 'enabled', '开机自动待命').default = '1';
  var o = s.option(form.Value, 'subscription', 'Clash 订阅 URL');
  o.password = true;
  o.rmempty = true;
  o.description = '粘贴 HTTPS 订阅链接后保存并应用。配置保存在本机，不会写入构建仓库。应用时下载并校验订阅；下载失败保留上次有效节点。';
  o.validate = function(section, value) { return !value || (/^https:\/\/[^\s"\\]+$/.test(value)) ? true : '请输入不含空格的 HTTPS 链接'; };
  o = s.option(form.Value, 'secret', '面板访问密钥');
  o.password = true;
  o.rmempty = true;
  o.description = '首次成功启动时自动生成；面板只应从受信任局域网访问，不要映射到公网。';
  var host = window.location.hostname;
  var panel = E('p', {}, [E('a', {href: 'http://' + host + ':9090/ui/', target: '_blank', rel: 'noopener noreferrer'}, '打开本机 MetaCubeXD 面板（需服务已启动）')]);
  return Promise.resolve(m.render()).then(function(node) { node.appendChild(panel); return node; });
 }
});
