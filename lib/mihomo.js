// Сборка config.yaml для Mihomo (XKeen) из разобранных ссылок.
(function (root) {
  'use strict';

  const META = 'https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/';
  const REFILTER = 'https://github.com/legiz-ru/mihomo-rule-sets/raw/main/re-filter/';

  // Сервисы: какие наборы правил отправлять через прокси.
  const SERVICES = [
    { id: 'blocked', group: 'Re:filter', label: 'Сайты из списка re:filter', hint: 'список re:filter – основные сайты', on: true,
      sets: [['refilter@domain', REFILTER + 'domain-rule.mrs', 'domain'], ['refilter@ipcidr', REFILTER + 'ip-rule.mrs', 'ipcidr']] },
    { id: 'youtube', label: 'YouTube', on: true, sets: [['youtube@domain', META + 'geosite/youtube.mrs', 'domain']] },
    { id: 'google', label: 'Google', on: true,
      sets: [['google@domain', META + 'geosite/google.mrs', 'domain'], ['google@ipcidr', META + 'geoip/google.mrs', 'ipcidr']] },
    { id: 'telegram', label: 'Telegram', on: true,
      sets: [['telegram@domain', META + 'geosite/telegram.mrs', 'domain'], ['telegram@ipcidr', META + 'geoip/telegram.mrs', 'ipcidr']] },
    { id: 'meta', group: 'Meta', label: 'Instagram, Facebook, WhatsApp', on: true,
      sets: [['meta@domain', META + 'geosite/meta.mrs', 'domain'], ['facebook@ipcidr', META + 'geoip/facebook.mrs', 'ipcidr']] },
    { id: 'twitter', group: 'X', label: 'X (Twitter)', on: true,
      sets: [['twitter@domain', META + 'geosite/twitter.mrs', 'domain'], ['twitter@ipcidr', META + 'geoip/twitter.mrs', 'ipcidr']] },
    { id: 'discord', label: 'Discord', on: true, sets: [['discord@domain', META + 'geosite/discord.mrs', 'domain']] },
    { id: 'ai', group: 'ИИ', label: 'ChatGPT, Claude и другие ИИ', on: true, sets: [['ai@domain', META + 'geosite/category-ai-!cn.mrs', 'domain']] },
    { id: 'tiktok', label: 'TikTok', on: false, sets: [['tiktok@domain', META + 'geosite/tiktok.mrs', 'domain']] },
    { id: 'spotify', label: 'Spotify', on: false, sets: [['spotify@domain', META + 'geosite/spotify.mrs', 'domain']] },
    { id: 'netflix', label: 'Netflix', on: false,
      sets: [['netflix@domain', META + 'geosite/netflix.mrs', 'domain'], ['netflix@ipcidr', META + 'geoip/netflix.mrs', 'ipcidr']] },
    { id: 'github', label: 'GitHub', on: false, sets: [['github@domain', META + 'geosite/github.mrs', 'domain']] },
    { id: 'twitch', label: 'Twitch', on: false, sets: [['twitch@domain', META + 'geosite/twitch.mrs', 'domain']] },
  ];

  // ---------- YAML ----------

  const PLAIN = /^[A-Za-z0-9_][A-Za-z0-9_.\/@:+-]*$/;
  const RESERVED = /^(true|false|yes|no|on|off|null|~|y|n|[-+]?[0-9][0-9_.eE+-]*|0x[0-9a-f]+)$/i;

  function scalar(v) {
    if (typeof v === 'number' || typeof v === 'boolean') return String(v);
    const s = String(v);
    return PLAIN.test(s) && !RESERVED.test(s) && !s.includes(': ') ? s : JSON.stringify(s);
  }

  function flow(v) {
    if (Array.isArray(v)) return '[' + v.map(flow).join(', ') + ']';
    if (v && typeof v === 'object') return '{' + Object.keys(v).map((k) => scalar(k) + ': ' + flow(v[k])).join(', ') + '}';
    return scalar(v);
  }

  function yaml(v, ind) {
    ind = ind || '';
    if (Array.isArray(v)) {
      if (!v.length) return ' []\n';
      return '\n' + v.map((x) => {
        if (x && typeof x === 'object' && !Array.isArray(x)) {
          const body = yaml(x, ind + '  ').replace(/^\n/, '');
          return ind + '- ' + body.slice(ind.length + 2);
        }
        return ind + '- ' + scalar(x) + '\n';
      }).join('');
    }
    if (v && typeof v === 'object') {
      return '\n' + Object.keys(v).map((k) => {
        const x = v[k];
        if (x && typeof x === 'object') {
          if (x.__flow) { const c = Object.assign({}, x); delete c.__flow; return ind + scalar(k) + ': ' + flow(c) + '\n'; }
          return ind + scalar(k) + ':' + yaml(x, ind + '  ');
        }
        return ind + scalar(k) + ': ' + scalar(x) + '\n';
      }).join('');
    }
    return ' ' + scalar(v) + '\n';
  }

  function clean(o) {
    Object.keys(o).forEach((k) => {
      const v = o[k];
      if (v === undefined || v === '' || v === false && k !== 'tls' && k !== 'udp' || (Array.isArray(v) && !v.length)) delete o[k];
    });
    return o;
  }

  // ---------- прокси ----------

  function transportOpts(p, o) {
    const t = p.transport;
    if (t.network === 'tcp') {
      if (t.headerType === 'http') {
        o.network = 'http';
        o['http-opts'] = clean({ path: [t.path], headers: t.host ? { Host: [t.host] } : undefined });
      } else o.network = 'tcp';
    } else if (t.network === 'ws' || t.network === 'httpupgrade') {
      o.network = 'ws';
      o['ws-opts'] = clean({ path: t.path, headers: t.host ? { Host: t.host } : undefined, 'v2ray-http-upgrade': t.network === 'httpupgrade' || undefined });
    } else if (t.network === 'grpc') {
      o.network = 'grpc';
      o['grpc-opts'] = { 'grpc-service-name': t.serviceName };
    } else if (t.network === 'xhttp') {
      o.network = 'xhttp';
      o['xhttp-opts'] = clean({ path: t.path, host: t.host, mode: t.mode });
    }
  }

  function tlsOpts(p, o, sniKey) {
    const s = p.tls;
    if (s.security === 'none') { o.tls = false; return; }
    o.tls = true;
    o[sniKey] = s.sni;
    o['client-fingerprint'] = s.fp || undefined;
    o.alpn = s.alpn;
    o['skip-cert-verify'] = s.insecure || undefined;
    if (s.security === 'reality') o['reality-opts'] = clean({ 'public-key': s.pbk, 'short-id': s.sid });
  }

  function proxy(p) {
    const o = { name: p.name, type: p.type, server: p.server, port: p.port, udp: true };
    switch (p.type) {
      case 'vless':
        o.uuid = p.uuid; o.flow = p.flow || undefined;
        transportOpts(p, o); tlsOpts(p, o, 'servername');
        break;
      case 'vmess':
        o.uuid = p.uuid; o.alterId = p.alterId; o.cipher = p.cipher;
        transportOpts(p, o); tlsOpts(p, o, 'servername');
        break;
      case 'trojan':
        o.password = p.password;
        transportOpts(p, o); tlsOpts(p, o, 'sni');
        if (o.network === 'tcp') delete o.network;
        delete o.tls;
        break;
      case 'ss':
        o.cipher = p.method; o.password = p.password;
        break;
      case 'tuic':
        o.uuid = p.uuid; o.password = p.password; o.sni = p.sni; o.alpn = p.alpn;
        o['congestion-controller'] = p.congestion; o['udp-relay-mode'] = p.udpRelay;
        o['skip-cert-verify'] = p.insecure || undefined;
        break;
      case 'wireguard':
      case 'amneziawg':
        o.type = 'wireguard';
        o.ip = p.address.find((a) => a.includes('.'));
        o.ipv6 = p.address.find((a) => a.includes(':'));
        o['private-key'] = p.privateKey; o['public-key'] = p.publicKey;
        o['pre-shared-key'] = p.preSharedKey || undefined; o.mtu = p.mtu;
        o.reserved = p.reserved || undefined;
        // Параметры AmneziaWG в именах Mihomo. Для 3.1 (есть ключ защиты заголовков)
        // обязателен version: 3 – без него Mihomo не подключается к такому серверу.
        if (p.awg) {
          const names = { headerprotectionkey: 'header-protection-key', contentpaddingaddition: 'content-padding-addition',
            rekeyaftertime: 'rekey-after-time', rejectaftertime: 'reject-after-time', rekeytimeout: 'rekey-timeout',
            keepalivetimeout: 'keepalive-timeout', maxhandshakeattempts: 'max-handshake-attempts' };
          const c = {};
          Object.keys(p.awg).forEach((k) => {
            const v = p.awg[k];
            c[names[k] || k] = /^h[1-4]$/.test(k) ? String(v) : v;
          });
          if (c['header-protection-key']) c.version = 3;
          o['amnezia-wg-option'] = c;
        }
        break;
      case 'hysteria2':
        o.password = p.password; o.sni = p.sni; o.alpn = p.alpn;
        o['skip-cert-verify'] = (p.insecure && !p.pinSHA256) || undefined;
        o.fingerprint = p.pinSHA256 || undefined;
        if (p.obfs) { o.obfs = p.obfs; o['obfs-password'] = p.obfsPassword; }
        break;
      case 'http':
        delete o.udp;
        o.username = p.username || undefined;
        o.password = p.password || undefined;
        if (p.tls) o.tls = true;
        break;
      case 'socks5':
        o.username = p.username || undefined;
        o.password = p.password || undefined;
        break;
    }
    return clean(o);
  }

  function randomSecret() {
    const a = new Uint8Array(12);
    (root.crypto || require('crypto').webcrypto).getRandomValues(a);
    return Array.from(a, (b) => b.toString(16).padStart(2, '0')).join('');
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

  // Протокольные группы для выбора «Все Hysteria2», «Все VLESS» и т.п.
  const PROTO_GROUPS = {
    vless: { label: 'Все VLESS', types: ['vless'], filter: '(?i)vless|reality' },
    hysteria2: { label: 'Все Hysteria2', types: ['hysteria2'], filter: '(?i)hy2|hysteria' },
    tuic: { label: 'Все TUIC', types: ['tuic'], filter: '(?i)tuic' },
    wireguard: { label: 'Все WireGuard / AWG', types: ['wireguard', 'amneziawg'], filter: '(?i)wg|wireguard|amnezia|awg' },
    trojan: { label: 'Все Trojan', types: ['trojan'], filter: '(?i)trojan' },
    vmess: { label: 'Все VMess', types: ['vmess'], filter: '(?i)vmess' },
    ss: { label: 'Все Shadowsocks', types: ['ss'], filter: '(?i)(^|\\W)ss(\\W|$)|shadowsocks' },
    http: { label: 'Все HTTP', types: ['http'], filter: '(?i)http' },
    socks5: { label: 'Все SOCKS5', types: ['socks5'], filter: '(?i)socks' },
  };

  // Свои сервисы (как маршрутизация в Keenetic): opts.custom = [{name, domains|text: строка|массив,
  // url: ссылка или локальный путь на роутере (дополнение к списку), primary, backup, dir, on}].
  function customServices(opts) {
    return (opts.custom || []).map((c, i) => {
      const raw = c.domains !== undefined ? c.domains : c.text;
      const primary = String(c.primary !== undefined ? c.primary : (c.dir === 'direct' ? 'DIRECT' : '')).trim();
      const backup = String(c.backup !== undefined ? c.backup : 'auto').trim();
      return {
        name: String(c.name || '').replace(/,/g, '').trim() || 'Сервис ' + (i + 1),
        list: domains(Array.isArray(raw) ? raw.join('\n') : raw),
        ips: cidrs(Array.isArray(raw) ? raw.join('\n') : raw),
        url: String(c.url || '').trim(),
        primary,
        backup,
        dir: primary === 'DIRECT' ? 'direct' : 'proxy',
        on: c.on !== false,
      };
    });
  }

  const isListUrl = (u) => /^https?:\/\/\S+$/.test(u);
  const isLocalPath = (u) => /^(?:\.\/|\/|rules\/)\S+$/.test(u);
  const normalizeLocalPath = (u) => (u.startsWith('rules/') ? './' + u : u);

  /**
   * Определяет format и behavior провайдера по расширению пути/ссылки.
   * @param {string} pathOrUrl
   * @returns {{format: string, behavior: string}}
   */
  function listMeta(pathOrUrl) {
    const cleanPath = String(pathOrUrl || '').split(/[?#]/)[0].toLowerCase();
    if (cleanPath.endsWith('.mrs')) {
      return { format: 'mrs', behavior: /(?:^|[\/._-])ip(?:cidrs?|s)?(?:[._-]|$)/.test(cleanPath) ? 'ipcidr' : 'domain' };
    }
    if (cleanPath.endsWith('.yaml') || cleanPath.endsWith('.yml')) {
      return { format: 'yaml', behavior: 'classical' };
    }
    if (cleanPath.endsWith('.domains.list') || cleanPath.endsWith('-domains.list')) {
      return { format: 'text', behavior: 'domain' };
    }
    if (cleanPath.endsWith('.ips.list') || cleanPath.endsWith('-ips.list')) {
      return { format: 'text', behavior: 'ipcidr' };
    }
    return { format: 'text', behavior: 'classical' };
  }

  // opts: services[], subscription, perService, serviceRoutes, finalProxy, directRu, providersViaProxy,
  //       blockAds, blockQuic, proxyDomains, directDomains, custom[]
  function build(proxies, opts) {
    opts = opts || {};
    const services = SERVICES.filter((s) => (opts.services || SERVICES.filter((x) => x.on).map((x) => x.id)).includes(s.id));
    if (!proxies.length && !opts.subscription) throw new Error('Добавьте хотя бы одну ссылку или подписку.');

    const cfg = {
      'log-level': 'warning',
      'allow-lan': true,
      'redir-port': 5000,
      'tproxy-port': 5001,
      'routing-mark': 255,
      'find-process-mode': 'off',
      'unified-delay': true,
      'external-controller': '0.0.0.0:9090',
      secret: opts.secret || randomSecret(),
      'external-ui': 'zashboard',
      // Версия панели закреплена: «latest» поставил бы на роутер то, что мы не проверяли.
      'external-ui-url': 'https://github.com/Zephyruso/zashboard/releases/download/v3.29.1/dist.zip',
      profile: { 'store-selected': true },
      sniffer: {
        enable: true,
        sniff: { HTTP: { __flow: 1, ports: [80, 8080] }, TLS: { __flow: 1, ports: [443, 8443] }, QUIC: { __flow: 1, ports: [443, 8443] } },
      },
    };
    if (services.some((s) => s.id === 'telegram')) cfg.sniffer['skip-dst-address'] = ['rule-set:telegram@ipcidr'];

    proxies = proxies.filter((p) => p.type !== 'mtproto');
    if (proxies.length) cfg.proxies = proxies.map(proxy);
    const hasSub = Boolean(opts.subscription);
    if (hasSub) {
      cfg['proxy-providers'] = {
        subscription: {
          type: 'http', url: opts.subscription, interval: 3600, path: './providers/subscription.yaml',
          'health-check': { enable: true, url: 'https://www.gstatic.com/generate_204', interval: 300 },
        },
      };
    }

    const PROXY = 'Прокси';
    const warnings = [];
    proxies.forEach((p) => {
      if (/^(localhost|127\.0\.0\.1|::1|0\.0\.0\.0)$/i.test(String(p.server || '').trim())) {
        warnings.push('Сервер «' + p.name + '»: адрес ' + p.server + ':' + p.port + ' указывает на сам роутер (localhost) — укажите внешний IP или домен VPS в ссылке или в 3X-UI');
      }
    });
    const proxyNames = new Set(proxies.map((p) => p.name));
    const taken = { [PROXY]: true, 'Авто': true, DIRECT: true, REJECT: true };
    const uniqueGroupName = (base) => {
      const cleanBase = String(base || '').replace(/,/g, '').trim() || 'Группа';
      let g = cleanBase, k = 2;
      while (taken[g]) g = cleanBase + ' ' + k++;
      taken[g] = true;
      return g;
    };

    const groups = [
      { name: PROXY, type: 'select', proxies: ['Авто'], 'include-all': true },
      { name: 'Авто', type: 'url-test', url: 'https://www.gstatic.com/generate_204', interval: 300, tolerance: 50, lazy: false, 'include-all': true },
    ];
    const protoGroupCache = {};
    const protoGroupsList = [];
    const fbCache = {};
    const fbGroupsList = [];

    function resolveEndpoint(ref, ctxLabel) {
      if (!ref) return PROXY;
      if (ref === 'DIRECT') return 'DIRECT';
      if (ref === 'auto') return 'Авто';
      if (ref.startsWith('@proto:')) {
        const key = ref.slice('@proto:'.length);
        const meta = PROTO_GROUPS[key];
        if (!meta) {
          warnings.push(ctxLabel + ': неизвестная группа протокола «' + key + '» — использован общий прокси');
          return null;
        }
        if (protoGroupCache[key]) return protoGroupCache[key];
        const matched = proxies.filter((p) => meta.types.includes(p.type)).map((p) => p.name);
        if (!matched.length && !hasSub) {
          warnings.push(ctxLabel + ': нет серверов протокола ' + meta.label.replace(/^Все /, '') + ' — использован общий прокси');
          return null;
        }
        const gName = uniqueGroupName(meta.label);
        const grp = { name: gName, type: 'url-test', url: 'https://www.gstatic.com/generate_204', interval: 300, tolerance: 50, lazy: false };
        if (hasSub) {
          grp['include-all'] = true;
          grp.filter = meta.filter;
        } else {
          grp.proxies = matched;
        }
        protoGroupsList.push(grp);
        protoGroupCache[key] = gName;
        return gName;
      }
      if (proxyNames.has(ref)) return ref;
      warnings.push(ctxLabel + ': сервер «' + ref + '» не найден — использован общий прокси');
      return null;
    }

    function ensureFallbackGroup(primaryName, backupName) {
      if (!backupName || backupName === 'none' || backupName === primaryName) return primaryName;
      if (backupName === 'Авто' && !hasSub && proxies.length <= 1) return primaryName;
      const key = primaryName + '\0' + backupName;
      if (fbCache[key]) return fbCache[key];
      const gName = uniqueGroupName('Резерв: ' + primaryName + ' -> ' + backupName);
      fbGroupsList.push({
        name: gName,
        type: 'fallback',
        url: 'https://www.gstatic.com/generate_204',
        interval: 120,
        lazy: false,
        proxies: [primaryName, backupName],
      });
      fbCache[key] = gName;
      return gName;
    }

    const uniq = (arr) => Array.from(new Set(arr.filter(Boolean)));
    function routeTarget(baseLabel, route) {
      const pRef = String((route && route.primary) || '').trim();
      const bRef = route && route.backup !== undefined ? String(route.backup).trim() : 'auto';
      if (pRef === 'DIRECT') {
        if (!opts.perService) return 'DIRECT';
        const g = uniqueGroupName(baseLabel);
        groups.push({ name: g, type: 'select', proxies: ['DIRECT', PROXY], 'include-all': true });
        return g;
      }
      if (pRef && pRef !== PROXY) {
        const pTarget = resolveEndpoint(pRef, baseLabel);
        if (pTarget && pTarget !== PROXY) {
          let bTarget = null;
          if (bRef !== 'none') {
            bTarget = resolveEndpoint(bRef || 'auto', baseLabel + ' (резерв)');
            if (!bTarget) bTarget = 'Авто';
          }
          const head = ensureFallbackGroup(pTarget, bTarget);
          const g = uniqueGroupName(baseLabel);
          groups.push({ name: g, type: 'select', proxies: uniq([head, pTarget, PROXY, 'DIRECT']), 'include-all': true });
          return g;
        }
      }
      if (opts.perService) {
        const g = uniqueGroupName(baseLabel);
        groups.push({ name: g, type: 'select', proxies: [PROXY, 'DIRECT'], 'include-all': true });
        return g;
      }
      return PROXY;
    }

    const serviceRoutes = opts.serviceRoutes || {};
    const target = {};
    services.forEach((s) => {
      target[s.id] = routeTarget(s.group || s.label, serviceRoutes[s.id]);
    });

    const allCustom = customServices(opts);
    const hasExtList = (c) => isListUrl(c.url) || isLocalPath(c.url);
    const custom = allCustom.filter((c) => c.on && (c.list.length || c.ips.length || hasExtList(c)));
    const customTarget = {};
    custom.forEach((c, n) => {
      customTarget[n] = routeTarget(c.name, { primary: c.primary, backup: c.backup });
    });
    cfg['proxy-groups'] = groups.concat(protoGroupsList, fbGroupsList);

    const providers = {};
    const addSet = (name, url, behavior) => {
      providers[name] = clean({
        __flow: 1,
        type: 'http',
        format: 'mrs',
        behavior,
        url,
        path: './rules/' + name.replace('@', '-') + '.mrs',
        interval: 86400,
        proxy: opts.providersViaProxy ? PROXY : undefined,
      });
    };
    services.forEach((s) => s.sets.forEach((x) => addSet(x[0], x[1], x[2])));
    const directRu = opts.directRu !== false;
    if (directRu) {
      addSet('ru@domain', META + 'geosite/category-ru.mrs', 'domain');
      addSet('ru@ipcidr', META + 'geoip/ru.mrs', 'ipcidr');
    }
    if (opts.blockAds) addSet('ads@domain', META + 'geosite/category-ads-all.mrs', 'domain');
    const pd = domains(opts.proxyDomains), dd = domains(opts.directDomains);
    if (pd.length) providers['my-proxy@inline'] = { type: 'inline', behavior: 'domain', payload: pd.map((d) => '+.' + d) };
    if (dd.length) providers['my-direct@inline'] = { type: 'inline', behavior: 'domain', payload: dd.map((d) => '+.' + d) };

    // Свои сервисы: текст (домены/IP) И дополнительный список (URL или локальный файл) работают вместе (аддитивно).
    const localFiles = [];
    const customExtraRules = {};
    custom.forEach((c, n) => {
      const id = n + 1;
      const extra = [];
      if (c.list.length) {
        providers['custom' + id + '@inline'] = { type: 'inline', behavior: 'domain', payload: c.list.map((d) => '+.' + d) };
      }
      if (c.ips.length) {
        providers['custom' + id + '-ip@inline'] = { type: 'inline', behavior: 'ipcidr', payload: c.ips };
      }
      if (isListUrl(c.url)) {
        const m = listMeta(c.url);
        const ext = m.format === 'mrs' ? '.mrs' : (m.format === 'yaml' ? '.yaml' : '.list');
        const key = 'custom' + id + '@url';
        providers[key] = clean({
          type: 'http',
          format: m.format,
          behavior: m.behavior,
          url: c.url,
          interval: 900,
          path: './rules/custom' + id + ext,
          proxy: opts.providersViaProxy ? PROXY : undefined,
        });
        extra.push('RULE-SET,' + key + ',' + customTarget[n] + (m.behavior !== 'domain' ? ',no-resolve' : ''));
      } else if (isLocalPath(c.url)) {
        const lp = normalizeLocalPath(c.url);
        const m = listMeta(lp);
        const key = 'custom' + id + '@file';
        providers[key] = { type: 'file', format: m.format, behavior: m.behavior, path: lp };
        localFiles.push(lp);
        extra.push('RULE-SET,' + key + ',' + customTarget[n] + (m.behavior !== 'domain' ? ',no-resolve' : ''));
      } else if (c.url) {
        warnings.push('Сервис «' + c.name + '»: некорректный путь или ссылка «' + c.url + '» — дополнительный список пропущен');
      }
      customExtraRules[n] = extra;
    });
    if (Object.keys(providers).length) cfg['rule-providers'] = providers;

    const pushCustomRules = (c, n, rules) => {
      const id = n + 1;
      if (c.list.length) rules.push('RULE-SET,custom' + id + '@inline,' + customTarget[n]);
      if (c.ips.length) rules.push('RULE-SET,custom' + id + '-ip@inline,' + customTarget[n] + ',no-resolve');
      (customExtraRules[n] || []).forEach((r) => rules.push(r));
    };

    const rules = [];
    if (dd.length) rules.push('RULE-SET,my-direct@inline,DIRECT');
    custom.forEach((c, n) => { if (c.dir === 'direct') pushCustomRules(c, n, rules); });
    if (opts.blockAds) rules.push('RULE-SET,ads@domain,REJECT');
    if (opts.blockQuic) rules.push('AND,((NETWORK,UDP),(DST-PORT,443)),REJECT');
    if (pd.length) rules.push('RULE-SET,my-proxy@inline,' + PROXY);
    custom.forEach((c, n) => { if (c.dir !== 'direct') pushCustomRules(c, n, rules); });
    if (directRu) {
      rules.push('DOMAIN-SUFFIX,ru,DIRECT');
      rules.push('DOMAIN-SUFFIX,su,DIRECT');
      rules.push('DOMAIN-SUFFIX,xn--p1ai,DIRECT');
      rules.push('RULE-SET,ru@domain,DIRECT');
    }
    const emitServiceRules = (s) => s.sets.forEach((x) => {
      rules.push('RULE-SET,' + x[0] + ',' + target[s.id] + (x[2] === 'ipcidr' ? ',no-resolve' : ''));
    });
    // Конкретные сервисы (Meta, YouTube, Google…) должны идти раньше общего re:filter.
    services.filter((s) => s.id !== 'blocked').forEach(emitServiceRules);
    services.filter((s) => s.id === 'blocked').forEach(emitServiceRules);
    if (directRu) rules.push('RULE-SET,ru@ipcidr,DIRECT,no-resolve');
    rules.push('MATCH,' + (opts.finalProxy ? PROXY : 'DIRECT'));
    cfg.rules = rules;

    // Куда класть файл: XKeen на Keenetic или профиль Nikki на OpenWrt (порты и DNS Nikki подставляет сам).
    const where = opts.target === 'nikki'
      ? '# Для Nikki (OpenWrt): профиль /etc/nikki/profiles/3x-ui-kit.yaml, порты и DNS Nikki подставит сам\n'
      : '# Файл для XKeen: /opt/etc/mihomo/config.yaml, затем xkeen -restart\n';
    const head = '# Сгенерировано: https://github.com/AlDiMiola1/X-Keen-Mihomo-config-for-Keenetic\n' + where +
      '# Панель управления: http://IP-роутера:9090/ui (секрет – поле secret ниже)\n';
    // Свои сервисы без единого правила (ни доменов, ни IP, ни валидной ссылки/пути) честно называем пропавшими.
    allCustom.forEach((c) => {
      if (!c.on || c.list.length || c.ips.length || hasExtList(c)) return;
      if (c.url) warnings.push('Сервис «' + c.name + '»: некорректный путь или ссылка «' + c.url + '» – в конфиг не попал');
      else warnings.push('Сервис «' + c.name + '»: нет валидных доменов – в конфиг не попал');
    });
    return { yaml: head + yaml(cfg).replace(/^\n/, ''), config: cfg, count: proxies.length, warnings, localFiles: uniq(localFiles) };
  }

  const api = {
    buildMihomo: build,
    MIHOMO_SERVICES: SERVICES,
    PROTO_GROUPS,
    toYaml: (v) => yaml(v).replace(/^\n/, ''),
    domains,
    cidrs,
    isListUrl,
    isLocalPath,
  };
  if (typeof module === 'object' && module.exports) module.exports = api;
  root.PM = Object.assign(root.PM || {}, api);
})(typeof window !== 'undefined' ? window : globalThis);
