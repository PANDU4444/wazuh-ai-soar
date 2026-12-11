// ipreg.lib.js: IANA address registries -> rows for soar2.ip_registry. Pure (no I/O).
// This replaces every hardcoded private/reserved IP list: an address is public unless the most specific IANA block that
// contains it is marked not globally reachable. Which registries to read, and how each one marks a non-public block,
// comes from soar2.config "ip_registry_sources" (rows: {source, kind, url, ...rule}), so the code holds no ranges and no
// registry vocabulary of its own.
//   kind "special":  IANA IPv4/IPv6 Special-Purpose Address Registry; uses its "Globally Reachable" column
//   kind "space":    IANA IPv4/IPv6 Address Space registry; a row is non-public when the column named by `column`
//                    has one of the values in `not_public` (or is NOT one of `public`)

// RFC 4180 CSV: quoted fields, doubled quotes, commas and newlines inside quotes
function parseCsv(text) {
  const s = String(text == null ? '' : text).replace(/^﻿/, '');
  const rows = [];
  let row = [];
  let cell = '';
  let q = false;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (q) {
      if (ch === '"') { if (s[i + 1] === '"') { cell += '"'; i++; } else q = false; } else cell += ch;
    } else if (ch === '"') q = true;
    else if (ch === ',') { row.push(cell); cell = ''; }
    else if (ch === '\n' || ch === '\r') {
      if (ch === '\r' && s[i + 1] === '\n') i++;
      row.push(cell); rows.push(row); row = []; cell = '';
    } else cell += ch;
  }
  if (cell !== '' || row.length) { row.push(cell); rows.push(row); }
  return rows.filter((r) => r.some((c) => String(c).trim() !== ''));
}

const clean = (v) => String(v == null ? '' : v).replace(/\[[^\]]*\]/g, ' ').replace(/\s+/g, ' ').trim();   // drops "[2]" footnotes

// a cell may hold several blocks and footnotes ("192.0.0.0/24 [2]", "2001:db8::/32, 3fff::/20")
function blocksIn(cell) {
  return clean(cell).split(/[\s,]+/).map(normalizeBlock).filter(Boolean);
}
// "000/8" (IPv4 address-space notation) -> "0.0.0.0/8"; IPv4 and IPv6 CIDRs pass through when well formed
function normalizeBlock(tok) {
  const t = String(tok || '').trim();
  let m = /^(\d{1,3})\/(\d{1,2})$/.exec(t);
  if (m && Number(m[1]) <= 255) return Number(m[1]) + '.0.0.0/' + Number(m[2]);
  m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/.exec(t);
  if (m && m.slice(1, 5).every((o) => Number(o) <= 255) && Number(m[5]) <= 32) return m.slice(1, 5).map(Number).join('.') + '/' + Number(m[5]);
  m = /^([0-9a-f:]+)\/(\d{1,3})$/i.exec(t);
  if (m && m[1].includes(':') && Number(m[2]) <= 128) return m[1].toLowerCase() + '/' + Number(m[2]);
  return '';
}
function col(header, name) {
  const want = String(name || '').toLowerCase();
  return header.findIndex((h) => clean(h).toLowerCase() === want || clean(h).toLowerCase().startsWith(want));
}
const truthy = (v) => /^true\b/i.test(clean(v));

// one registry CSV + its source definition -> [{cidr, name, globally_reachable}]
function rowsFrom(def, text) {
  const d = def || {};
  const rows = parseCsv(text);
  if (rows.length < 2) return [];
  const header = rows[0];
  const out = [];
  if (d.kind === 'special') {
    const iBlock = col(header, d.block_column || 'Address Block');
    const iName = col(header, d.name_column || 'Name');
    const iReach = col(header, d.reach_column || 'Globally Reachable');
    if (iBlock < 0 || iReach < 0) throw new Error(d.source + ': expected columns not found in ' + header.join(','));
    for (const r of rows.slice(1)) {
      for (const cidr of blocksIn(r[iBlock])) out.push({ cidr, name: clean(r[iName]), globally_reachable: truthy(r[iReach]) });
    }
  } else if (d.kind === 'space') {
    const iBlock = col(header, d.block_column);
    const iName = col(header, d.name_column);
    const iVal = col(header, d.column);
    if (iBlock < 0 || iVal < 0) throw new Error(d.source + ': expected columns not found in ' + header.join(','));
    const notPublic = (d.not_public || []).map((x) => String(x).toLowerCase());
    const pub = (d.public || []).map((x) => String(x).toLowerCase());
    for (const r of rows.slice(1)) {
      const v = clean(r[iVal]).toLowerCase();
      const hidden = notPublic.length ? notPublic.includes(v) : (pub.length ? !pub.includes(v) : false);
      if (!hidden) continue;                                   // public space: no row needed (public is the default)
      for (const cidr of blocksIn(r[iBlock])) out.push({ cidr, name: clean(r[iName >= 0 ? iName : iVal]), globally_reachable: false });
    }
  } else {
    throw new Error('unknown registry kind ' + d.kind + ' for ' + d.source);
  }
  return out;
}

/* @export */ module.exports = { parseCsv, rowsFrom, normalizeBlock, blocksIn };
