'use strict';

const fs = require('fs');
const net = require('net');
const path = require('path');

const LISTS_DIR = path.join(__dirname, '..', 'lists');
const OUT_DIR = path.join(LISTS_DIR, 'compiled');

const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(3[0-2]|[12]?\d))?$/;
const DOMAIN_RE = /^[a-z0-9.-]+\.[a-z0-9-]{2,}$/;
const RULE_RE = /^(DOMAIN|DOMAIN-SUFFIX|DOMAIN-KEYWORD|IP-CIDR|IP-CIDR6)\s*,\s*([^,\s]+)(?:\s*,\s*(no-resolve))?$/i;

/**
 * Проверяет и нормализует IPv4/CIDR в формат `a.b.c.d/mask`.
 * @param {string} raw
 * @returns {string|null}
 */
function normalizeIPv4(raw) {
  const m = IPV4_RE.exec(raw);
  if (!m) return null;
  if (!m.slice(1, 5).every((o) => Number(o) <= 255)) return null;
  return raw.includes('/') ? raw : raw + '/32';
}

/**
 * Проверяет и нормализует IPv6/CIDR в формат `addr/mask`.
 * @param {string} raw
 * @returns {string|null}
 */
function normalizeIPv6(raw) {
  const parts = raw.split('/');
  if (parts.length > 2) return null;
  const addr = parts[0];
  if (!net.isIPv6(addr)) return null;
  if (parts.length === 2) {
    if (!/^\d{1,3}$/.test(parts[1])) return null;
    const mask = Number(parts[1]);
    if (mask < 0 || mask > 128) return null;
    return addr + '/' + mask;
  }
  return addr + '/128';
}

/**
 * Очищает домен от протокола, пути и масок `*.`/`+.`.
 * @param {string} raw
 * @returns {string|null}
 */
function normalizeDomain(raw) {
  const d = raw
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/\/.*$/, '')
    .replace(/^(?:\*\.|\+\.)/, '')
    .replace(/\.$/, '');
  return DOMAIN_RE.test(d) ? d : null;
}

/**
 * Преобразует одну строку исходного списка в валидное Mihomo classical-правило.
 * @param {string} line
 * @returns {{rule: string, kind: 'domain'|'ip4'|'ip6'}|null}
 */
function parseLine(line) {
  const clean = line.replace(/\r/g, '').replace(/\s+#.*$/, '').trim();
  if (!clean || clean.startsWith('#')) return null;

  const rm = RULE_RE.exec(clean);
  if (rm) {
    const kind = rm[1].toUpperCase();
    const val = rm[2].trim();
    if (kind === 'IP-CIDR') {
      const ip4 = normalizeIPv4(val);
      return ip4 ? { rule: 'IP-CIDR,' + ip4 + ',no-resolve', kind: 'ip4' } : null;
    }
    if (kind === 'IP-CIDR6') {
      const ip6 = normalizeIPv6(val);
      return ip6 ? { rule: 'IP-CIDR6,' + ip6 + ',no-resolve', kind: 'ip6' } : null;
    }
    if (kind === 'DOMAIN-KEYWORD') {
      return val ? { rule: 'DOMAIN-KEYWORD,' + val, kind: 'domain' } : null;
    }
    const dom = normalizeDomain(val);
    return dom ? { rule: kind + ',' + dom, kind: 'domain' } : null;
  }

  const ip4 = normalizeIPv4(clean);
  if (ip4) return { rule: 'IP-CIDR,' + ip4 + ',no-resolve', kind: 'ip4' };

  const ip6 = normalizeIPv6(clean);
  if (ip6) return { rule: 'IP-CIDR6,' + ip6 + ',no-resolve', kind: 'ip6' };

  const dom = normalizeDomain(clean);
  if (dom) return { rule: 'DOMAIN-SUFFIX,' + dom, kind: 'domain' };

  return undefined;
}

/**
 * Компилирует один файл из `lists/` в `lists/compiled/`.
 * @param {string} fileName
 * @returns {{fileName: string, total: number, domain: number, ip4: number, ip6: number, invalid: number}}
 */
function compileFile(fileName) {
  const srcPath = path.join(LISTS_DIR, fileName);
  const dstPath = path.join(OUT_DIR, fileName);
  const content = fs.readFileSync(srcPath, 'utf8');
  const seen = new Set();
  const rules = [];
  const stats = { fileName, total: 0, domain: 0, ip4: 0, ip6: 0, invalid: 0 };

  content.split(/\r?\n/).forEach((rawLine, idx) => {
    const parsed = parseLine(rawLine);
    if (parsed === null) return;
    if (parsed === undefined) {
      stats.invalid++;
      console.warn(`[warn] ${fileName}:${idx + 1} пропущена некорректная строка: ${rawLine.trim()}`);
      return;
    }
    if (seen.has(parsed.rule)) return;
    seen.add(parsed.rule);
    rules.push(parsed.rule);
    stats[parsed.kind]++;
    stats.total++;
  });

  const header = [
    '# Автосборка для Mihomo (behavior: classical, format: text)',
    `# Источник: lists/${fileName}`,
    `# Правил: ${stats.total} (доменов: ${stats.domain}, IPv4: ${stats.ip4}, IPv6: ${stats.ip6})`,
  ];
  const out = header.concat(rules).join('\n') + '\n';
  fs.mkdirSync(OUT_DIR, { recursive: true });
  fs.writeFileSync(dstPath, out, 'utf8');
  return stats;
}

/**
 * Запускает сборку всех `.list` и `.txt` файлов в папке `lists/`.
 */
function main() {
  if (!fs.existsSync(LISTS_DIR)) {
    console.log('Папка lists/ не найдена.');
    return;
  }
  const files = fs.readdirSync(LISTS_DIR, { withFileTypes: true })
    .filter((d) => d.isFile() && /\.(list|txt)$/i.test(d.name))
    .map((d) => d.name)
    .sort();

  if (!files.length) {
    console.log('В lists/ нет исходных .list/.txt файлов.');
    return;
  }

  files.forEach((f) => {
    const s = compileFile(f);
    console.log(`${s.fileName} -> lists/compiled/${s.fileName}: ${s.total} правил (доменов: ${s.domain}, IPv4: ${s.ip4}, IPv6: ${s.ip6}, пропущено: ${s.invalid})`);
  });
}

if (require.main === module) main();

module.exports = { parseLine, compileFile, normalizeIPv4, normalizeIPv6, normalizeDomain };
