// Сборка конфигов Xray для XKeen: 04_outbounds.json и 05_routing.json.
(function (root) {
  'use strict';

  // ---------- outbounds ----------

  function clean(o) {
    Object.keys(o).forEach((k) => (o[k] === undefined || o[k] === '') && delete o[k]);
    return o;
  }

  function stream(p) {
    const t = p.transport, s = p.tls;
    const st = { network: t.network === 'tcp' ? 'raw' : t.network, security: s.security };
    if (t.network === 'ws') st.wsSettings = clean({ path: t.path, host: t.host });
    if (t.network === 'httpupgrade') st.httpupgradeSettings = clean({ path: t.path, host: t.host });
    if (t.network === 'grpc') st.grpcSettings = { serviceName: t.serviceName, multiMode: !!t.multiMode };
    if (t.network === 'xhttp') st.xhttpSettings = clean({ path: t.path, host: t.host, mode: t.mode });
    if (t.network === 'tcp' && t.headerType === 'http') {
      st.rawSettings = { header: { type: 'http', request: { path: [t.path], headers: t.host ? { Host: [t.host] } : {} } } };
    }
    if (s.security === 'tls') {
      // В Xray 26 allowInsecure удалён: самоподписанный сертификат принимается только по отпечатку.
      st.tlsSettings = clean({ serverName: s.sni, fingerprint: s.fp, alpn: s.alpn.length ? s.alpn : undefined, pinnedPeerCertSha256: s.pin || undefined });
    }
    if (s.security === 'reality') {
      st.realitySettings = clean({ serverName: s.sni, fingerprint: s.fp || 'chrome', publicKey: s.pbk, shortId: s.sid, spiderX: s.spx });
    }
    return st;
  }

  function outbound(p, tag) {
    switch (p.type) {
      case 'vless':
        return {
          tag, protocol: 'vless',
          settings: { vnext: [{ address: p.server, port: p.port, users: [clean({ id: p.uuid, encryption: 'none', flow: p.flow })] }] },
          streamSettings: stream(p),
        };
      case 'vmess':
        return {
          tag, protocol: 'vmess',
          settings: { vnext: [{ address: p.server, port: p.port, users: [{ id: p.uuid, alterId: p.alterId, security: p.cipher }] }] },
          streamSettings: stream(p),
        };
      case 'trojan':
        return {
          tag, protocol: 'trojan',
          settings: { servers: [{ address: p.server, port: p.port, password: p.password }] },
          streamSettings: stream(p),
        };
      case 'ss':
        return {
          tag, protocol: 'shadowsocks',
          settings: { servers: [{ address: p.server, port: p.port, method: p.method, password: p.password }] },
        };
      case 'hysteria2':
        return {
          tag, protocol: 'hysteria',
          settings: { address: p.server, port: p.port, version: 2 },
          streamSettings: {
            network: 'hysteria', security: 'tls',
            hysteriaSettings: { version: 2, auth: p.password, udpIdleTimeout: 60 },
            tlsSettings: clean({ serverName: p.sni, alpn: p.alpn.length ? p.alpn : ['h3'], pinnedPeerCertSha256: p.pinSHA256 || undefined }),
          },
        };
      case 'wireguard':
        return {
          tag, protocol: 'wireguard',
          settings: clean({ secretKey: p.privateKey, address: p.address, mtu: p.mtu, reserved: p.reserved || undefined,
            peers: [clean({ publicKey: p.publicKey, preSharedKey: p.preSharedKey, endpoint: p.server + ':' + p.port, allowedIPs: ['0.0.0.0/0', '::/0'] })] }),
        };
      case 'http': {
        const out = {
          tag, protocol: 'http',
          settings: { servers: [clean({ address: p.server, port: p.port, users: (p.username || p.password) ? [{ user: p.username || '', pass: p.password || '' }] : undefined })] },
        };
        if (p.tls) out.streamSettings = { security: 'tls' };
        return out;
      }
      case 'socks5':
        return {
          tag, protocol: 'socks',
          settings: { servers: [clean({ address: p.server, port: p.port, users: (p.username || p.password) ? [{ user: p.username || '', pass: p.password || '' }] : undefined })] },
        };
      default:
        throw new Error({ tuic: 'TUIC не поддерживается Xray – возьмите генератор Mihomo',
          amneziawg: 'AmneziaWG не поддерживается Xray – возьмите генератор Mihomo',
          mtproto: 'MTProto – это прокси для Telegram, в Xray он не нужен' }[p.type] || 'протокол ' + p.type + ' не поддерживается Xray');
    }
  }

  // ---------- routing ----------

  // Геобазы, которые ставит XKeen (имена файлов в /opt/etc/xray/dat).
  const BASES = {
    zkeen: { label: 'ZKeen', hint: 'ставится XKeen по умолчанию, рекомендуется', site: 'zkeen.dat', ip: 'zkeenip.dat' },
    v2fly: { label: 'V2Fly', hint: 'нужна для отдельных сервисов и для отсева рекламы', site: 'geosite_v2fly.dat', ip: 'geoip_v2fly.dat' },
    refilter: { label: 'Re:filter', hint: 'большой список сайтов', site: 'geosite_refilter.dat', ip: 'geoip_refilter.dat' },
  };

  // Сервис → правила по базам. d: домены, i: IP. Берутся все доступные базы.
  const SERVICES = [
    { id: 'blocked', label: 'Сайты из списка re:filter', on: true,
      zkeen: { d: ['domains', 'other', 'politic'] }, refilter: { d: ['refilter'], i: ['refilter'] } },
    { id: 'youtube', label: 'YouTube', on: true, zkeen: { d: ['youtube'], i: ['youtube'] }, v2fly: { d: ['youtube'] } },
    { id: 'google', label: 'Google', on: true, v2fly: { d: ['google'] } },
    { id: 'telegram', label: 'Telegram', on: true, zkeen: { i: ['telegram'] }, v2fly: { d: ['telegram'] } },
    { id: 'meta', label: 'Instagram, Facebook, WhatsApp', on: true, zkeen: { i: ['meta'] }, v2fly: { d: ['meta'] } },
    { id: 'discord', label: 'Discord', on: true, zkeen: { i: ['discord'] }, v2fly: { d: ['discord'] } },
    { id: 'twitter', label: 'X (Twitter)', on: true, v2fly: { d: ['twitter'] } },
    { id: 'ai', label: 'ChatGPT, Claude и другие ИИ', on: true, v2fly: { d: ['category-ai-!cn'] } },
    { id: 'cdn', label: 'Зарубежные CDN и хостинги', hint: 'Cloudflare, Hetzner, DigitalOcean… – их часто замедляют', on: true,
      zkeen: { i: ['akamai', 'amazon', 'arelion', 'azure', 'bunnycdn', 'cdn77', 'cloudflare', 'cogent', 'colocrossing', 'contabo',
        'datacamp', 'digitalocean', 'fastly', 'frantech', 'gcore', 'hetzner', 'leaseweb', 'linode', 'liquidweb', 'mega', 'melbicom',
        'oracle', 'ovh', 'scaleway', 'vodafone', 'vultr'] } },
    { id: 'tiktok', label: 'TikTok', on: false, v2fly: { d: ['tiktok'] } },
    { id: 'spotify', label: 'Spotify', on: false, v2fly: { d: ['spotify'] } },
    { id: 'netflix', label: 'Netflix', on: false, v2fly: { d: ['netflix'] } },
    { id: 'github', label: 'GitHub', on: false, v2fly: { d: ['github'] } },
    { id: 'twitch', label: 'Twitch', on: false, v2fly: { d: ['twitch'] } },
  ];

  function available(service, bases) {
    return bases.some((b) => service[b]);
  }

  function domains(text) {
    return (text || '').split(/[\s,]+/).map((d) => d.trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '').replace(/^\*\./, ''))
      .filter((d) => /^[a-z0-9.-]+\.[a-z]{2,}$/.test(d));
  }

  // IP-адреса и подсети (CIDR), как маршруты в Keenetic. Голый IP превращается в /32 или /128.
  const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(\/(3[0-2]|[12]?\d))?$/;
  const IPV6 = /^(?=.*:)[0-9a-fA-F:]+(\/(12[0-8]|1[01]\d|\d{1,2}))?$/;
  function cidrs(text) {
    return (text || '').split(/[\s,]+/).map((s) => s.trim()).filter((s) => {
      const m4 = IPV4.exec(s);
      if (m4) return m4.slice(1, 5).every((o) => +o <= 255);
      return IPV6.test(s);
    }).map((s) => (s.includes('/') ? s : s + (s.includes(':') ? '/128' : '/32')));
  }

  // Свои сервисы (как маршрутизация в Keenetic): opts.custom = [{name, domains|text: строка|массив,
  // url: ссылка на список (работает только в Mihomo), dir: proxy|direct, on}].
  function customServices(opts) {
    return (opts.custom || []).map((c, i) => {
      const raw = c.domains !== undefined ? c.domains : c.text;
      const isDirect = c.primary === 'DIRECT' || c.dir === 'direct';
      return {
        name: String(c.name || '').replace(/,/g, '').trim() || 'Сервис ' + (i + 1),
        list: domains(Array.isArray(raw) ? raw.join('\n') : raw),
        ips: cidrs(Array.isArray(raw) ? raw.join('\n') : raw),
        url: String(c.url || '').trim(),
        dir: isDirect ? 'direct' : 'proxy',
        on: c.on !== false,
      };
    });
  }

  function routing(opts, proxyTag) {
    const bases = opts.bases || ['zkeen'];
    const chosen = SERVICES.filter((s) => (opts.services || SERVICES.filter((x) => x.on).map((x) => x.id)).includes(s.id) && available(s, bases));
    const dom = [], ip = [];
    chosen.forEach((s) => bases.forEach((b) => {
      const r = s[b];
      if (!r) return;
      (r.d || []).forEach((c) => dom.push('ext:' + BASES[b].site + ':' + c));
      (r.i || []).forEach((c) => ip.push('ext:' + BASES[b].ip + ':' + c));
    }));
    const uniq = (a) => Array.from(new Set(a));

    // Политика xkeen_full: всё с этих входов – через прокси (как в стандартном конфиге XKeen).
    const rules = [{ inboundTag: ['force-proxy-redirect', 'force-proxy-tproxy'], outboundTag: proxyTag }];
    const dd = domains(opts.directDomains), pd = domains(opts.proxyDomains);
    const custom = customServices(opts).filter((c) => c.on && (c.list.length || c.ips.length));
    if (dd.length) rules.push({ domain: dd.map((d) => 'domain:' + d), outboundTag: 'direct' });
    // Свои сервисы «напрямую» – раньше правил сервисов: явный выбор сильнее геобаз.
    custom.forEach((c) => {
      if (c.dir !== 'direct') return;
      if (c.list.length) rules.push({ domain: c.list.map((d) => 'domain:' + d), outboundTag: 'direct' });
      if (c.ips.length) rules.push({ ip: c.ips, outboundTag: 'direct' });
    });
    if (opts.blockAds && bases.includes('v2fly')) rules.push({ domain: ['ext:geosite_v2fly.dat:category-ads-all'], outboundTag: 'block' });
    if (opts.blockQuic) rules.push({ network: 'udp', port: '443', outboundTag: 'block' });
    if (chosen.some((s) => s.id === 'discord') && bases.includes('zkeen')) {
      // Голосовые каналы Discord ходят по UDP на эти порты.
      rules.push({ network: 'udp', port: '19200-19400,50000-50100', ip: ['ext:zkeenip.dat:discord'], outboundTag: proxyTag });
    }
    if (pd.length) rules.push({ domain: pd.map((d) => 'domain:' + d), outboundTag: proxyTag });
    // Свои сервисы «через прокси» – рядом с «своими сайтами через прокси», до правил геобаз.
    custom.forEach((c) => {
      if (c.dir === 'direct') return;
      if (c.list.length) rules.push({ domain: c.list.map((d) => 'domain:' + d), outboundTag: proxyTag });
      if (c.ips.length) rules.push({ ip: c.ips, outboundTag: proxyTag });
    });
    const directRu = opts.directRu !== false;
    if (directRu) {
      const ruDom = ['domain:ru', 'domain:su', 'domain:xn--p1ai'];
      if (bases.includes('v2fly')) ruDom.push('ext:geosite_v2fly.dat:category-ru');
      rules.push({ domain: ruDom, outboundTag: 'direct' });
    }
    if (dom.length) rules.push({ domain: uniq(dom), outboundTag: proxyTag });
    if (ip.length) rules.push({ ip: uniq(ip), outboundTag: proxyTag });
    if (directRu && bases.includes('v2fly')) rules.push({ ip: ['ext:geoip_v2fly.dat:ru'], outboundTag: 'direct' });
    rules.push({ network: 'tcp,udp', outboundTag: opts.finalProxy ? proxyTag : 'direct' });

    return { routing: { domainStrategy: 'IPIfNonMatch', rules } };
  }

  // ---------- сборка ----------

  // opts: tag, services[], bases[], blockAds, blockQuic, finalProxy, proxyDomains, directDomains,
  //       custom[] (свои сервисы: {name, domains, dir, on})
  function build(proxies, opts) {
    opts = opts || {};
    const mainTag = opts.tag || 'vless-reality';
    const skipped = [];
    const outs = [];
    const warnings = [];
    proxies.forEach((p) => {
      const insecure = (p.tls && p.tls.insecure && !p.tls.pin) || (p.type === 'hysteria2' && p.insecure && !p.pinSHA256);
      if (insecure) warnings.push(p.name + ': в ссылке отключена проверка сертификата, а Xray 26 так не умеет – нужен отпечаток (pcs) или настоящий сертификат');
      try {
        const tag = outs.length === 0 ? mainTag : mainTag + '-' + (outs.length + 1);
        outs.push(outbound(p, tag));
      } catch (e) {
        skipped.push({ name: p.name, error: e.message });
      }
    });
    if (!outs.length) throw new Error(skipped.length ? skipped[0].error : 'Добавьте хотя бы одну ссылку.');

    // Свои сервисы без валидных доменов честно называем пропавшими; внешние/локальные списки – только для Mihomo.
    customServices(opts).forEach((c) => {
      if (!c.on) return;
      if (c.url) warnings.push('Сервис «' + c.name + '»: дополнительный список по ссылке/пути работает только в Mihomo — для Xray учтены только домены и IP из текста');
      if (!c.list.length && !c.ips.length && !c.url) warnings.push('Сервис «' + c.name + '»: нет валидных доменов – в конфиг не попал');
    });

    // Несколько серверов – балансировщик по пингу выбирает лучший.
    const multi = outs.length > 1;
    let obs = null;
    const proxyTarget = mainTag;
    if (multi) {
      obs = { observatory: { subjectSelector: [mainTag], probeUrl: 'https://www.gstatic.com/generate_204', probeInterval: '1m', enableConcurrency: true } };
    }
    outs.push({ tag: 'direct', protocol: 'freedom' });
    outs.push({ tag: 'block', protocol: 'blackhole', settings: { response: { type: 'http' } } });

    const rt = routing(opts, proxyTarget);
    if (multi) {
      // Правила на прокси ведут в балансировщик, а не в один сервер.
      rt.routing.balancers = [{ tag: 'proxy-balancer', selector: [mainTag], strategy: { type: 'leastPing' }, fallbackTag: mainTag }];
      rt.routing.rules.forEach((r) => {
        if (r.outboundTag === mainTag) { delete r.outboundTag; r.balancerTag = 'proxy-balancer'; }
      });
    }
    const files = {
      '04_outbounds.json': Object.assign({ outbounds: outs }, obs || {}),
      '05_routing.json': rt,
    };
    return { files, skipped, warnings, count: outs.length - 2 };
  }

  const api = { buildXray: build, XRAY_SERVICES: SERVICES, XRAY_BASES: BASES, xrayServiceAvailable: available, domains, cidrs };
  if (typeof module === 'object' && module.exports) module.exports = api;
  root.PM = Object.assign(root.PM || {}, api);
})(typeof window !== 'undefined' ? window : globalThis);
