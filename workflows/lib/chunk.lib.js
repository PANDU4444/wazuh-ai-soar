// chunk.lib.js: turns thousands of alerts into a few chunks an AI can read, without losing one. Pure (no I/O).
//
// This is chunk_logs_for_ai.py (v2, "fully dynamic") for n8n: the same steps, the same rules and the same text, so a chunk made here
// and one made by the script are identical (tests/chunk-test.js compares both, byte for byte, when Python and the script are there).
//   categories  discovered from the data (rule.groups, decoder.name, …), never from a list
//   LOGs        rows that agree on a few key fields; what is the same in all of them is written once, what differs as variants
//   "~" lines   values that say nothing on their own (record ids, counters, copies of the event time) are summarised, and marked
//   chunks      filled up to a token budget; every chunk explains itself and repeats the shared fields of what is in it
//   proof       verify() reads the chunks back and compares every field of every row
//
// What the report engine adds to it:
//   fit()       a local model has a small window and takes a minute per chunk. Until the data fits into the chunks it may read, the
//               field that costs the most and repeats the least is summarised as well (the script's own advice: --summarize <field>).
//               Alerts are never left out for that.
//   style       'file' = the script's files. 'prompt' = the same without file names, row numbers and reading guide (the system prompt
//               has that), and a summary shows the most frequent values with their counts, values that match "telling" first.
//   weight      what matters most comes first, so a limit cuts off the least important end.

const DEFAULT_MAX_TOKENS = 10000;
const DEFAULT_DEPTH = 2;                 // "syslog, sshd, authentication_failed" -> "syslog/sshd"
const DEFAULT_MAX_CATEGORIES = 150;
const EMPTY = new Set(['', '-', 'N/A', 'null', 'None']);          // cell values that mean "no value"
// where a category may live, most specific first; the categories themselves always come from the data
const TAXONOMY = ['rule.groups', 'rule.group', 'event.category', 'event.dataset', 'event.module', 'data_stream.dataset', 'alert.category',
  'category', 'sourcetype', 'log_type', 'logtype', 'decoder.name', 'location'];
const UNCATEGORIZED = 'uncategorized';
const MISC = 'misc (small categories)';
const SAMPLE_PER_COLUMN = 200;
const STATS_MAX_DISTINCT = 50000;
const STATS_MAX_CHARS = 2000000;
const KEY_SAMPLE_ROWS = 2000;
const NEAR_UNIQUE = 0.9;
const MIN_ROWS_FOR_COUNTER = 8;
const MIN_CELLS_FOR_RECORD_ID = 50;
const MIN_ROWS_FOR_TIME_COPY = 10;
const INLINE_ROWSPEC_MAX = 90;
const SUMMARY_LIST_MAX = 12;
const FAMILY_OVERHEAD = 60;
const VARIANT_OVERHEAD = 30;
const INDEX_NAME = '02_ROW_INDEX.csv';

// ─── small helpers ──────────────────────────────────────────────────────────
// Python's idea of white space (JavaScript's \s differs in a few control characters)
const WS = '\\t-\\r\\x1c-\\x20\\x85\\xa0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000';
const TOKEN_RE = new RegExp('[A-Za-z]{1,6}|[0-9]{1,3}|[^' + WS + 'A-Za-z0-9]', 'gu');
const STRIP_RE = new RegExp('^[' + WS + ']+|[' + WS + ']+$', 'g');
const SPACES_RE = new RegExp('[' + WS + ']+', 'g');
const strip = (s) => s.replace(STRIP_RE, '');
const SURROGATE = /[\ud800-\udfff]/;
const len = (s) => (SURROGATE.test(s) ? Array.from(s).length : s.length);                       // characters, not UTF-16 units
const cut = (s, n) => (SURROGATE.test(s) ? Array.from(s).slice(0, n).join('') : s.slice(0, n));
const num = (n) => String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ',');

// "characters / 4" badly under-counts addresses, hashes, paths and numbers: count word pieces, digit groups and signs (plus line breaks)
function estimateTokens(text) {
  const m = text.match(TOKEN_RE);
  let n = m ? m.length : 0;
  for (let i = text.indexOf('\n'); i !== -1; i = text.indexOf('\n', i + 1)) n++;
  return n;
}
function cleanValue(val) {
  if (val === null || val === undefined || val === '') return '';
  let v = String(val);
  if (v.includes('\r')) v = v.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  v = strip(v);
  return EMPTY.has(v) ? '' : v;
}

// timestamps as written by Wazuh, Kibana, syslog and web servers -> microseconds since 1970 (UTC), or null
const MONTH = { jan: 1, feb: 2, mar: 3, apr: 4, may: 5, jun: 6, jul: 7, aug: 8, sep: 9, oct: 10, nov: 11, dec: 12 };
const TS_HINT = /\d\s*[-/:@T]\s*\d/;
const ISO = /^(\d{4})-(\d{1,2})-(\d{1,2})(?:[T ](\d{1,2})(?::(\d{1,2})(?::(\d{1,2})(?:[.,](\d+))?)?)?)?([+-]\d{2}(?::?\d{2})?)?$/;
const ISO_BASIC = /^(\d{4})(\d{2})(\d{2})[T ](\d{2})(?:(\d{2})(?:(\d{2})(?:[.,](\d+))?)?)?([+-]\d{2}(?::?\d{2})?)?$/;
const KIBANA = /^([A-Za-z]{3})\s+(\d{1,2}),\s+(\d{4})\s+@\s+(\d{1,2}):(\d{1,2}):(\d{1,2})(?:\.(\d{1,6}))?$/;
const SLASHED = /^(\d{4})\/(\d{1,2})\/(\d{1,2})\s+(\d{1,2}):(\d{1,2}):(\d{1,2})$/;
const ACCESS_LOG = /^(\d{1,2})\/([A-Za-z]{3})\/(\d{4}):(\d{1,2}):(\d{1,2}):(\d{1,2})\s+([+-]\d{2}:?\d{2})$/;
const SYSLOG = /^([A-Za-z]{3})\s+(\d{1,2})\s+(\d{1,2}):(\d{1,2}):(\d{1,2})$/;
function instant(y, mo, d, h, mi, s, frac, off) {
  const n = [y, mo, d, h || 0, mi || 0, s || 0].map(Number);
  if (n[1] < 1 || n[1] > 12 || n[2] < 1 || n[3] > 23 || n[4] > 59 || n[5] > 59 || n[0] < 1) return null;
  const t = new Date(0);
  t.setUTCFullYear(n[0], n[1] - 1, n[2]);
  if (t.getUTCDate() !== n[2]) return null;                       // 30 February
  t.setUTCHours(n[3], n[4], n[5], 0);
  let us = t.getTime() * 1000 + Number(String(frac || '0').slice(0, 6).padEnd(6, '0'));
  if (off) {
    const o = off.replace(/:/g, '');
    us -= (o[0] === '-' ? -1 : 1) * (Number(o.slice(1, 3)) * 60 + Number(o.slice(3, 5) || 0)) * 60e6;
  }
  return us;
}
function readTs(ts) {
  if (len(ts) < 8 || !TS_HINT.test(ts)) return null;
  const z = ts.replace(/Z/g, '+00:00');
  let m;
  if ((m = ISO.exec(z)) || (m = ISO_BASIC.exec(z))) return instant(m[1], m[2], m[3], m[4], m[5], m[6], m[7], m[8]);
  if ((m = KIBANA.exec(ts))) return instant(m[3], MONTH[m[1].toLowerCase()] || 0, m[2], m[4], m[5], m[6], m[7]);
  if ((m = SLASHED.exec(ts))) return instant(m[1], m[2], m[3], m[4], m[5], m[6]);
  if ((m = ACCESS_LOG.exec(ts))) return instant(m[3], MONTH[m[2].toLowerCase()] || 0, m[1], m[4], m[5], m[6], '', m[7]);
  if ((m = SYSLOG.exec(ts))) return instant(2000, MONTH[m[1].toLowerCase()] || 0, m[2], m[3], m[4], m[5]);       // no year: a fixed leap year
  return null;
}
let TS_CACHE = new Map();
function parseTs(ts) {
  let v = TS_CACHE.get(ts);
  if (v === undefined) {
    if (TS_CACHE.size > 200000) TS_CACHE = new Map();
    v = readTs(ts);
    TS_CACHE.set(ts, v);
  }
  return v;
}
// chronological order ("Jun 10" comes after "Jun 9"); what is no time comes last, in text order
function tsCompare(a, b) {
  const x = parseTs(a);
  const y = parseTs(b);
  if (x !== null && y !== null) return x - y;
  if (x !== null) return -1;
  if (y !== null) return 1;
  return a < b ? -1 : a > b ? 1 : 0;
}
function tsMin(values) { let best; for (const v of values) if (best === undefined || tsCompare(v, best) < 0) best = v; return best; }
function tsMax(values) { let best; for (const v of values) if (best === undefined || tsCompare(v, best) > 0) best = v; return best; }

function compressRows(rows) {                                      // [1,2,3,7,9,10] -> "1-3,7,9-10"
  const out = [];
  let start = null;
  let prev = null;
  const put = () => out.push(start === prev ? String(start) : start + '-' + prev);
  for (const r of rows) {
    if (start === null) start = prev = r;
    else if (r === prev + 1) prev = r;
    else { put(); start = prev = r; }
  }
  if (start !== null) put();
  return out.join(',');
}
function slugify(text, max) {
  const s = text.replace(/[^A-Za-z0-9._]+/g, '-').replace(/^[-.]+|[-.]+$/g, '').toLowerCase();
  return s.slice(0, max || 40).replace(/[-.]+$/, '') || 'category';
}
function splitTags(value) {                                        // 'ossec, syscheck' or '["ossec","syscheck"]' -> ['ossec', 'syscheck']
  let v = strip(value);
  if (v.startsWith('[') && v.endsWith(']')) v = v.slice(1, -1);
  return v.split(',').map((p) => strip(strip(p).replace(/^["']+|["']+$/g, ''))).filter(Boolean);
}
function firstLine(text, limit) {
  const n = limit || 100;
  const line = text.split('\n', 1)[0];
  return len(line) <= n ? line : cut(line, n) + '...';
}

// ─── rows ───────────────────────────────────────────────────────────────────
// "_source.rule.level" -> "rule.level"; unique, and never mistaken for a line marker
function displayKeys(headers) {
  const used = new Set();
  return headers.map((header, i) => {
    let key = strip(String(header || '').replace(SPACES_RE, ' '));
    if (key.startsWith('_source.') && key.length > 8) key = key.slice(8);
    key = key.replace(new RegExp(':[' + WS + ']+', 'g'), ':') || 'column_' + (i + 1);
    if ('~[|#='.includes(key[0])) key = '_' + key;
    const base = key;
    for (let n = 2; used.has(key); n++) key = base + '#' + n;
    used.add(key);
    return key;
  });
}
// {columns: [...], rows: [[...], ...]} -> {keys, rows: [Map(field -> value)]}: only cells that hold something
function readTable(table) {
  const keys = displayKeys(table.columns);
  const rows = table.rows.map((cells) => {
    const row = new Map();
    cells.forEach((c, i) => { const v = i < keys.length ? cleanValue(c) : ''; if (v) row.set(keys[i], v); });
    return row;
  });
  return { keys, rows };
}

// ─── what the columns are ───────────────────────────────────────────────────
const NUM_RE = /^-?\d+(?:\.\d+)?$/;
const ID_NAME_RE = /(?:^|[._-])(?:id|uuid|guid)$|[a-z0-9](?:ID|Id|UUID|Guid|GUID)$/;
const MACHINE_ID_RE = /^[A-Za-z0-9_\-+/=.:{}]{6,}$/;
const bump = (m, k, n) => m.set(k, (m.get(k) || 0) + (n === undefined ? 1 : n));

function profile(rows) {
  const p = { count: new Map(), values: new Map(), sample: new Map(), unique: new Map(), chars: new Map() };
  for (const row of rows) for (const [key, val] of row) {
    bump(p.count, key);
    let seen = p.unique.get(key);
    if (seen === undefined) { seen = ID_NAME_RE.test(key) ? new Set() : null; p.unique.set(key, seen); }
    if (seen !== null) { if (seen.has(val)) p.unique.set(key, null); else seen.add(val); }         // it repeats: no id of a record
    let sample = p.sample.get(key);
    if (!sample) p.sample.set(key, sample = []);
    if (sample.length < SAMPLE_PER_COLUMN) sample.push(val);
    let counter = p.values.get(key);
    if (counter === null) continue;
    if (counter === undefined) p.values.set(key, counter = new Map());
    if (counter.has(val)) counter.set(val, counter.get(val) + 1);
    else {
      counter.set(val, 1);
      bump(p.chars, key, len(val));
      if (counter.size > STATS_MAX_DISTINCT || p.chars.get(key) > STATS_MAX_CHARS) p.values.set(key, null);        // too many to count
    }
  }
  return p;
}
function classify(p) {
  const types = new Map();
  for (const [key, sample] of p.sample) {
    const n = sample.length;
    if (sample.filter((v) => NUM_RE.test(v)).length >= 0.95 * n) types.set(key, 'num');
    else if (sample.filter((v) => parseTs(v) !== null).length >= 0.9 * n) types.set(key, 'ts');
    else types.set(key, ID_NAME_RE.test(key) ? 'id' : 'text');
  }
  return types;
}
function primaryTimestamp(keys, types, p, total) {
  let best = null;
  let rank = null;
  for (const k of keys) {
    if (types.get(k) !== 'ts') continue;
    const low = k.toLowerCase();
    const n = p.count.get(k) || 0;
    const r = [n < 0.5 * total ? 9 : low === '@timestamp' ? 0 : low === 'timestamp' ? 1 : low.endsWith('timestamp') ? 2 : low.endsWith('time') ? 3 : 4, -n];
    if (!rank || r[0] < rank[0] || (r[0] === rank[0] && r[1] < rank[1])) { best = k; rank = r; }
  }
  return best;
}
// values that mean nothing on their own: ids that never repeat, and copies of the event time (one constant offset in every row)
function noiseFields(keys, rows, p, types, primary) {
  const noise = new Map();
  for (const [key, seen] of p.unique) {
    if (seen === null || p.count.get(key) < MIN_CELLS_FOR_RECORD_ID) continue;
    const sample = p.sample.get(key);
    if (sample.filter((v) => MACHINE_ID_RE.test(v) && /\d/.test(v)).length >= 0.95 * sample.length) noise.set(key, 'record identifier (never repeats in the file)');
  }
  if (primary) {
    const tracking = new Map(keys.filter((k) => k !== primary && types.get(k) === 'ts').map((k) => [k, { offset: null, seen: 0 }]));
    for (const row of rows) {
      if (!tracking.size) break;
      const event = parseTs(row.get(primary) || '');
      if (event === null) continue;
      for (const key of [...tracking.keys()]) {
        const other = row.get(key);
        if (other === undefined) continue;
        const stamp = parseTs(other);
        const state = tracking.get(key);
        const offset = stamp === null ? null : (stamp - event) / 1e6;
        if (state.offset === null) state.offset = offset;
        if (offset === null || Math.abs(offset - state.offset) > 1) tracking.delete(key);            // it differs: it carries information
        else state.seen++;
      }
    }
    for (const [key, s] of tracking) if (s.seen >= MIN_ROWS_FOR_TIME_COPY) noise.set(key, 'copy of the event time (' + primary + ') in every row');
  }
  return noise;
}

// ─── categories: whatever the data says ─────────────────────────────────────
function isListLike(sample) {
  const multi = sample.filter((v) => v.includes(',') || (v.startsWith('[') && v.endsWith(']')));
  return multi.length > 0 && multi.slice(0, 50).every((v) => splitTags(v).every((t) => !t.includes(' ')));
}
function makeLabel(value, listlike, depth) {
  const v = listlike ? splitTags(value).slice(0, depth).join('/') : value;
  return cut(strip(v.replace(SPACES_RE, ' ').replace(/\|/g, '/')), 80);
}
function resolveColumns(names, keys, headers) {
  return (names || []).map((raw) => {
    const name = strip(String(raw));
    if (keys.includes(name)) return name;
    if (headers && headers.includes(name)) return keys[headers.indexOf(name)];
    const low = name.toLowerCase();
    return keys.find((k) => k.toLowerCase() === low || k.toLowerCase().endsWith('.' + low)) || null;
  });
}
// no known column? The one that splits the data best: well filled, few short values, highest entropy
function discoverColumn(keys, p, types, total) {
  let best = null;
  let score = 0;
  const max = Math.min(40, Math.max(2, Math.floor(total / 5)));
  for (const key of keys) {
    const counter = p.values.get(key);
    if (!counter || !counter.size || types.get(key) !== 'text') continue;
    const covered = p.count.get(key);
    if (counter.size < 2 || counter.size > max || covered < 0.6 * total) continue;
    let chars = 0;
    let entropy = 0;
    for (const [v, n] of counter) { chars += len(v); entropy -= (n / covered) * Math.log2(n / covered); }
    if (chars / counter.size > 40) continue;
    const s = (covered / total) * entropy;
    if (s > score) { best = key; score = s; }
  }
  return best;
}
function categoryPlan(keys, headers, p, types, total, by) {
  let columns = [];
  let mode = 'auto';
  let describe;
  if (by && by.length) {
    columns = resolveColumns(by, keys, headers);
    if (columns.includes(null)) throw new Error('category column not found: ' + by[columns.indexOf(null)]);
    mode = 'user';
    describe = 'column(s) chosen with --category-by: ' + columns.join(', ');
  } else {
    for (const hint of TAXONOMY) for (const key of keys) {
      const low = key.toLowerCase();
      if ((low === hint || low.endsWith('.' + hint)) && (p.count.get(key) || 0) > 0 && !columns.includes(key)) columns.push(key);
    }
    if (columns.length) describe = 'first populated of: ' + columns.join(' -> ') + " -> '" + UNCATEGORIZED + "'";
    else {
      const found = discoverColumn(keys, p, types, total);
      if (found) { columns = [found]; mode = 'discovered'; describe = "no known taxonomy column in this CSV; '" + found + "' was auto-selected as the best grouping column"; }
      else describe = 'no usable grouping column found; all rows are kept together in one category';
    }
  }
  const listlike = new Map(columns.map((c) => [c, mode === 'auto' || isListLike(p.sample.get(c) || [])]));
  return { mode, columns, listlike, describe };
}
function categorize(rows, plan, depth, maxCategories) {
  const how = new Map();
  let labels = rows.map((row) => {
    let label = null;
    let reason = null;
    if (plan.mode === 'user') {
      const parts = plan.columns.map((c) => (row.has(c) ? makeLabel(row.get(c), plan.listlike.get(c), depth) : ''));
      if (parts.some(Boolean)) { label = parts.map((x) => x || '(none)').join(' + '); reason = 'value of ' + plan.columns.join(' + '); }
    } else {
      for (let i = 0; i < plan.columns.length; i++) {
        const col = plan.columns[i];
        const piece = row.has(col) ? makeLabel(row.get(col), plan.listlike.get(col), depth) : '';
        if (!piece) continue;
        label = i === 0 ? piece : col + '=' + piece;
        reason = i === 0 ? (plan.listlike.get(col) ? col + ' (first ' + depth + ' value(s))' : col) : col + ' (fallback: ' + plan.columns[0] + ' is empty in these rows)';
        break;
      }
    }
    if (label === null) {
      label = plan.columns.length ? UNCATEGORIZED : 'all';
      reason = plan.columns.length ? 'no category signal populated in these rows' : 'no grouping column available';
    }
    if (!how.has(label)) how.set(label, reason);
    return label;
  });
  let folded = 0;
  const counts = new Map();
  for (const l of labels) bump(counts, l);
  if (counts.size > maxCategories) {
    const keep = new Set([...counts].sort((a, b) => b[1] - a[1]).slice(0, maxCategories - 1).map((x) => x[0]));
    folded = counts.size - keep.size;
    labels = labels.map((l) => (keep.has(l) ? l : MISC));
    how.set(MISC, folded + ' small categories folded together (raise --max-categories to keep them apart)');
  }
  return { labels, how, folded };
}

// ─── rows -> LOGs ───────────────────────────────────────────────────────────
// key fields only decide how short the text gets, never what is in it: a poor guess costs tokens, not data
const groupKey = (row, key) => key.map((c) => { const v = row.get(c); return v === undefined ? '-' : '+' + v; }).join('\u0000');
function partitionCost(sample, sizes, key) {
  const groups = new Map();
  sample.forEach((row, i) => { const k = groupKey(row, key); const g = groups.get(k); if (g) g.push(i); else groups.set(k, [i]); });
  let cost = 0;
  for (const idxs of groups.values()) {
    if (idxs.length === 1) { cost += FAMILY_OVERHEAD + sizes[idxs[0]]; continue; }
    const same = new Map(sample[idxs[0]]);
    for (let i = 1; i < idxs.length && same.size; i++) {
      const row = sample[idxs[i]];
      for (const [k, v] of same) if (row.get(k) !== v) same.delete(k);
    }
    let constSize = 0;
    for (const [k, v] of same) constSize += len(k) + len(v) + 4;
    cost += FAMILY_OVERHEAD + constSize;
    for (const i of idxs) cost += sizes[i] - constSize + VARIANT_OVERHEAD;
  }
  return cost;
}
function chooseKey(sample, exclude) {
  const n = sample.length;
  if (n < 2) return [];
  const cap = Math.max(2, Math.floor(n / 2));
  const seen = new Map();
  const present = new Map();
  for (const row of sample) for (const [k, v] of row) {
    bump(present, k);
    let values = seen.get(k);
    if (values === null) continue;
    if (values === undefined) seen.set(k, values = new Set());
    values.add(v);
    if (values.size > cap) seen.set(k, null);
  }
  const candidates = [];
  for (const [k, values] of seen) {
    if (values === null || exclude.has(k)) continue;
    const distinct = values.size + (present.get(k) < n ? 1 : 0);
    if (distinct >= 2 && distinct <= cap) candidates.push([distinct, k]);
  }
  candidates.sort((a, b) => a[0] - b[0]);
  const sizes = sample.map((row) => { let s = 0; for (const [k, v] of row) s += len(k) + len(v) + 4; return s; });
  const key = [];
  let cost = partitionCost(sample, sizes, key);
  for (const [, k] of candidates) {
    const c = partitionCost(sample, sizes, key.concat([k]));
    if (c < cost * 0.98) { key.push(k); cost = c; }
  }
  return key;
}
// numbers that only count up with the time inside one LOG (rule.firedtimes, sequence numbers)
function findCounters(items, same, types, primary, skip) {
  const out = new Set();
  if (!primary || items.length < MIN_ROWS_FOR_COUNTER) return out;
  const series = new Map();
  for (const [, row] of items) {
    const when = row.get(primary);
    if (when === undefined) continue;
    for (const [k, v] of row) if (types.get(k) === 'num' && !same.has(k) && !skip.has(k)) { const s = series.get(k); if (s) s.push([when, v]); else series.set(k, [[when, v]]); }
  }
  for (const [k, pairs] of series) {
    if (pairs.length < MIN_ROWS_FOR_COUNTER || new Set(pairs.map((x) => x[1])).size < NEAR_UNIQUE * pairs.length) continue;
    const ordered = pairs.map(([w, v]) => [w, Number(v)]);
    if (ordered.some((x) => Number.isNaN(x[1]))) continue;
    ordered.sort((a, b) => tsCompare(a[0], b[0]) || a[1] - b[1]);
    let rising = 0;
    for (let i = 1; i < ordered.length; i++) if (ordered[i][1] >= ordered[i - 1][1]) rising++;
    if (rising >= 0.95 * (ordered.length - 1)) out.add(k);
  }
  return out;
}
function buildFamily(items, noise, types, lossless, primary, mergeTime) {
  const same = new Map(items[0][1]);
  for (let i = 1; i < items.length && same.size; i++) for (const [k, v] of same) if (items[i][1].get(k) !== v) same.delete(k);
  let famNoise = new Set();
  let mergeTs = null;
  if (!lossless && items.length > 1) {
    famNoise = new Set([...noise].filter((k) => !same.has(k)));
    for (const k of findCounters(items, same, types, primary, famNoise)) famNoise.add(k);
    if (mergeTime && primary && !same.has(primary)) mergeTs = primary;
  }
  const byIdent = new Map();                                       // rows that agree in every remaining field are one variant
  const summ = new Map([...famNoise].map((k) => [k, new Map()]));
  for (const [rowNumber, row] of items) {
    const fields = new Map();
    let ident = '';
    for (const [k, v] of row) if (!same.has(k) && !famNoise.has(k) && k !== mergeTs) { fields.set(k, v); ident += k + '\u0000' + v + '\u0001'; }
    let holder = byIdent.get(ident);
    if (!holder) byIdent.set(ident, holder = { rows: [], fields, times: new Map(), summ: new Map(), t0: null, t1: null });
    holder.rows.push(rowNumber);
    if (mergeTs && row.has(mergeTs)) bump(holder.times, row.get(mergeTs));
    for (const k of famNoise) if (row.has(k)) bump(summ.get(k), row.get(k));
  }
  for (const [k, seen] of summ) if (!seen.size) summ.delete(k);
  const holders = [...byIdent.values()];
  for (const h of holders) {
    const times = h.times;
    delete h.times;
    h.t0 = h.t1 = (primary && same.get(primary)) || null;
    if (mergeTs && times.size) {
      let n = 0;
      for (const c of times.values()) n += c;
      if (times.size === 1 && n === h.rows.length) { const only = times.keys().next().value; h.fields.set(mergeTs, only); h.t0 = h.t1 = only; }
      else { h.summ.set(mergeTs, times); h.t0 = tsMin(times.keys()); h.t1 = tsMax(times.keys()); }
    } else if (primary && h.fields.has(primary)) h.t0 = h.t1 = h.fields.get(primary);
  }
  const flat = holders.length === 1;
  if (flat) { for (const [k, v] of holders[0].fields) same.set(k, v); holders[0].fields = new Map(); }
  return { const: same, summ, holders, flat, rows: items.length };
}
function factorCategory(items, noise, types, lossless, primary, mergeTime) {
  const step = Math.max(1, Math.ceil(items.length / KEY_SAMPLE_ROWS));
  const sample = [];
  for (let i = 0; i < items.length; i += step) sample.push(items[i][1]);
  const exclude = new Set(noise);
  if (primary && mergeTime && !lossless) exclude.add(primary);
  const key = chooseKey(sample, exclude);
  const groups = new Map();
  for (const item of items) { const k = groupKey(item[1], key); const g = groups.get(k); if (g) g.push(item); else groups.set(k, [item]); }
  const families = [...groups.values()].map((g) => buildFamily(g, noise, types, lossless, primary, mergeTime));
  let shared = new Map();                                          // what every LOG of the category has in common moves to its heading
  if (families.length >= 3) {
    shared = new Map(families[0].const);
    for (let i = 1; i < families.length && shared.size; i++) for (const [k, v] of shared) if (families[i].const.get(k) !== v) shared.delete(k);
    for (const f of families) for (const k of shared.keys()) f.const.delete(k);
  }
  return { key, families, shared };
}

// ─── LOGs -> text ───────────────────────────────────────────────────────────
const LEGEND_COMMON = [
  'HOW TO READ THIS FILE:',
  '- "## LOG L<n> | x<count>" is one alert pattern standing for <count> rows of the source CSV.',
  '- Fields listed directly under a LOG are identical in all of its rows.',
  '- "[v<k>] x<count>" is a variant: the fields that differ between the rows of that LOG.',
  '  Full alert = SHARED FIELDS of its category + LOG fields + variant fields.',
  '- "rows" are CSV record numbers (1 = first record after the header), so every row is traceable.',
];
const LEGEND_SUMMARY = [
  '- A line starting with "~" SUMMARISES a per-occurrence value across the rows it covers:',
  '  record ids, counters, copies of the event time, and the event time of identical rows.',
  '  Every other value is exact and complete - nothing is sampled or hidden.',
];
const LEGEND_LOSSLESS = ['- LOSSLESS MODE: nothing is summarised; every field of every row is written out.'];
const LEGEND_TAIL = [
  '- Lines starting with "| " continue a multi-line value. Empty fields are omitted.',
  '- Read ALL chunks for the complete picture.',
];
const pad = (n) => ' '.repeat(n);
const byOrder = (order) => (a, b) => (order.has(a[0]) ? order.get(a[0]) : 1073741824) - (order.has(b[0]) ? order.get(b[0]) : 1073741824);

function renderFields(fields, indent, o, count) {
  const lines = [];
  for (const [key, val] of [...fields].sort(byOrder(o.order))) {
    if (count) bump(o.cost, key, len(key) + len(val) + indent + 2);
    if (val.includes('\n')) {
      const parts = val.split('\n');
      lines.push(pad(indent) + key + ': ' + parts[0]);
      for (const line of parts.slice(1)) lines.push(pad(indent + 4) + '| ' + line);
    } else lines.push(pad(indent) + key + ': ' + val);
  }
  return lines;
}
function renderSummaries(summ, nrows, indent, o) {
  const lines = [];
  for (const [key, seen] of [...summ].sort(byOrder(o.order))) {
    const values = [...seen.keys()];
    if (o.prompt && o.types.get(key) === 'ts') { lines.push(pad(indent) + '~' + key + ': ' + tsMin(values) + ' to ' + tsMax(values)); continue; }
    let line = pad(indent) + '~' + key + ': ' + num(values.length) + ' distinct values';
    let present = 0;
    for (const n of seen.values()) present += n;
    if (present < nrows) line += ' (present in ' + num(present) + ' of ' + num(nrows) + ' rows)';
    const kind = o.types.get(key);
    if (kind === 'ts') line += ' | ' + firstLine(tsMin(values), 60) + ' -> ' + firstLine(tsMax(values), 60);
    else if (kind === 'num' && values.every((v) => v !== '' && !Number.isNaN(Number(v)))) {
      const nums = values.slice().sort((a, b) => Number(a) - Number(b));
      line += ' | range ' + nums[0] + ' .. ' + nums[nums.length - 1];
    }
    if (o.prompt) {                                                // a model learns more from "which ones, how often" than from one example
      if (kind !== 'ts' && kind !== 'num') line += ' | ' + topValues(seen, o.top, o.telling);
    } else if (o.listAll.has(key) && values.length <= SUMMARY_LIST_MAX && values.every((v) => !v.includes('\n')) && values.reduce((s, v) => s + len(v), 0) <= 240) {
      line += ' | all: ' + values.join('; ');
    } else if (kind !== 'ts' && kind !== 'num') line += ' | e.g. ' + firstLine(values[0]);
    lines.push(line);
  }
  return lines;
}
// "198.51.100.3 x57; 10.1.2.3 x12; and 118 more", or examples when hardly anything repeats (one or two of a long text, more of a short one)
function topValues(seen, top, telling) {
  let all = [...seen].sort((a, b) => b[1] - a[1]);
  const special = telling ? all.filter((x) => telling.test(x[0])).slice(0, 2) : [];
  if (special.length) all = special.concat(all.filter((x) => !special.includes(x)));
  const often = all.slice(special.length).filter((x) => x[1] > 1);
  const long = all.slice(0, 5).reduce((s, x) => s + len(x[0]), 0) / Math.min(5, all.length) > 50;
  const show = all.slice(0, long ? Math.max(special.length, often.length ? 2 : 1) : often.length ? top : 3);
  const text = show.map(([v, n]) => firstLine(v, long ? 160 : 60) + (n > 1 ? ' x' + num(n) : '')).join('; ');
  return (often.length || all.length <= show.length ? '' : 'e.g. ') + text + (all.length > show.length ? '; and ' + num(all.length - show.length) + ' more' : '');
}
function rowSpec(rows) {
  const spec = compressRows(rows);
  return spec.length <= INLINE_ROWSPEC_MAX ? spec : rows[0] + '..' + rows[rows.length - 1] + ' (' + num(rows.length) + ' rows, full list in ' + INDEX_NAME + ')';
}
const rowsPart = (rows, o) => (o.prompt ? '' : ' | rows ' + rowSpec(rows));
function renderVariant(number, h, o) {
  return ['  [v' + number + '] x' + h.rows.length + rowsPart(h.rows, o)].concat(renderSummaries(h.summ, h.rows.length, 4, o), renderFields(h.fields, 4, o, true));
}
function renderFlat(fam, o) {
  const h = fam.holders[0];
  const n = h.rows.length;
  const lines = ['## LOG L' + fam.id + ' | x' + n + rowsPart(h.rows, o)].concat(renderSummaries(h.summ, n, 2, o), renderFields(fam.const, 2, o, true), renderSummaries(fam.summ, n, 2, o));
  if (lines.length === 1) lines.push('# (no fields of its own: see SHARED FIELDS, or the row is empty)');
  return lines;
}
function logHeader(fam, first, last) {
  const total = fam.holders.length;
  let line = '## LOG L' + fam.id + ' | x' + fam.rows + ' | ' + total + ' variants';
  if (first > 1 || last < total) {
    line += ' | this chunk: v' + first + '-v' + last;
    if (first > 1) line += ' (continued from previous chunk)';
    if (last < total) line += ' (continues in next chunk)';
  }
  return line;
}
function sectionHeader(cat, continued, o) {
  const first = cat.families[0].id;
  const last = cat.families[cat.families.length - 1].id;
  const lines = ['#### CATEGORY C' + cat.id + ': ' + cat.label + ' | ' + num(cat.rows) + ' rows | logs L' + first + '-L' + last + (continued ? ' | CONTINUED from previous chunk' : '') + ' ####'];
  if (!o.prompt) lines.push('# Category derived from: ' + cat.how);
  if (cat.shared.size) lines.push('# SHARED FIELDS - true for EVERY log of this category (not repeated below):', ...renderFields(cat.shared, 2, o, false));
  return lines.concat(['']);
}
function chunkHeader(number, total, file, source, c, totalRows, catsById, lossless, o) {
  const names = c.cats.map((id) => catsById.get(id).label + ' (C' + id + ')').join(', ');
  if (o.prompt) return ['=== CHUNK ' + number + ' of ' + total + ' | ' + num(c.rows) + ' of ' + num(totalRows) + ' ' + source + ' | ' + (c.t0 || '?') + ' to ' + (c.t1 || '?') + ' ==='];
  return ['=== CHUNK ' + number + ' of ' + total + ' | ' + file + ' ===',
    'Source: ' + source + ' | rows covered here: ' + num(c.rows) + ' of ' + num(totalRows) + ' | logs here: ' + num(c.logs),
    'Time range: ' + (c.t0 || 'N/A') + ' -> ' + (c.t1 || 'N/A'),
    'Categories here: ' + names].concat(LEGEND_COMMON, lossless ? LEGEND_LOSSLESS : LEGEND_SUMMARY, LEGEND_TAIL, ['']);
}
function chunkFooter(number, total, next, o) {
  if (o.prompt) return ['=== END OF CHUNK ' + number + ' of ' + total + ' ==='];
  return ['=== END OF CHUNK ' + number + ' of ' + total + ' | ' + (next ? 'NEXT: ' + next : 'THIS IS THE FINAL CHUNK') + ' ==='];
}

// ─── filling the chunks ─────────────────────────────────────────────────────
// in sequence, so small categories share one. A LOG stays in one piece when it fits into an empty chunk, else it is split between
// variants and its own fields are repeated. A single row larger than the budget gets a chunk of its own: nothing is ever cut off.
function packer(maxTokens, source, o, lossless) {
  const estimate = o.count;
  const dummy = { rows: 10000000, logs: 100000, cats: [], t0: 'Jan 01, 2026 @ 00:00:00.000', t1: 'Dec 31, 2026 @ 23:59:59.999' };
  const name = 'chunk_0000_some-category-name_and_12_more.txt';
  const frame = chunkHeader(9999, 9999, name, source, dummy, 100000000, new Map(), lossless, o).concat(chunkFooter(9999, 9999, name, o));
  const budget = Math.max(300, maxTokens - estimate(frame.join('\n')) - 40);
  const chunks = [];
  let cur;
  const fresh = () => { cur = { lines: [], tokens: 0, cats: [], index: [], oversized: false, t0: null, t1: null, logIds: new Set(), rows: 0 }; };
  fresh();
  const flush = () => { if (cur.lines.length) { cur.logs = cur.logIds.size; chunks.push(cur); } fresh(); };
  const sectionCost = (cat) => {
    if (cat.secTokens === undefined) cat.secTokens = estimate(sectionHeader(cat, true, o).join('\n')) + 2 + estimate(cat.label + ' (C' + cat.id + '), ');
    return cat.secTokens;
  };
  const room = (cat) => budget - cur.tokens - (cur.cats.includes(cat.id) ? 0 : sectionCost(cat));
  const emit = (cat, lines, tokens, fam, picked) => {
    if (!cur.cats.includes(cat.id)) {
      cur.lines.push(...sectionHeader(cat, Boolean(cat.started), o));
      cur.tokens += sectionCost(cat);
      cur.cats.push(cat.id);
      cat.started = true;
    }
    for (const l of lines) cur.lines.push(l);
    cur.lines.push('');
    cur.tokens += tokens + 1;
    cur.logIds.add(fam.id);
    for (const [variant, h] of picked) {
      cur.index.push({ log: fam.id, variant, cat: cat.id, rows: h.rows });
      cur.rows += h.rows.length;
      if (h.t0 && (cur.t0 === null || tsCompare(h.t0, cur.t0) < 0)) cur.t0 = h.t0;
      if (h.t1 && (cur.t1 === null || tsCompare(h.t1, cur.t1) > 0)) cur.t1 = h.t1;
    }
  };
  const add = (cat, fam) => {
    if (fam.flat) {
      const lines = renderFlat(fam, o);
      const tokens = estimate(lines.join('\n')) + 1;
      if (tokens > room(cat) && cur.lines.length) flush();
      if (tokens > room(cat)) cur.oversized = true;
      emit(cat, lines, tokens, fam, [[0, fam.holders[0]]]);
      return;
    }
    const constLines = renderFields(fam.const, 2, o, true).concat(renderSummaries(fam.summ, fam.rows, 2, o));
    const constTokens = estimate(constLines.join('\n')) + 45;
    const blocks = fam.holders.map((h, i) => { const lines = renderVariant(i + 1, h, o); return { lines, tokens: estimate(lines.join('\n')) + 1 }; });
    const total = constTokens + blocks.reduce((s, b) => s + b.tokens, 0);
    if (total > room(cat) && cur.lines.length && total <= budget - sectionCost(cat)) flush();
    let i = 0;
    while (i < blocks.length) {
      const space = room(cat) - constTokens;
      let j = i;
      let used = 0;
      while (j < blocks.length && used + blocks[j].tokens <= space) used += blocks[j++].tokens;
      if (j === i) {
        if (cur.lines.length) { flush(); continue; }               // no room left here: start a new chunk
        j = i + 1;                                                 // one variant larger than a chunk
        used = blocks[i].tokens;
        cur.oversized = true;
      }
      const lines = [logHeader(fam, i + 1, j)].concat(constLines);
      for (const b of blocks.slice(i, j)) lines.push(...b.lines);
      emit(cat, lines, constTokens + used, fam, fam.holders.slice(i, j).map((h, k) => [i + k + 1, h]));
      i = j;
      if (i < blocks.length) flush();                              // the LOG goes on in the next chunk
    }
  };
  return { add, flush, chunks };
}

// ─── the whole way ──────────────────────────────────────────────────────────
// what is the same for every try of fit(): the rows, what the columns are, the categories. opts: categoryBy, depth, maxCategories, lossless,
// names [columns whose digits are names, like a rule id: never a counter, never a range]
function study(table, opts) {
  const o = opts || {};
  const { keys, rows } = readTable(table);
  const total = rows.length;
  const p = profile(rows);
  const types = classify(p);
  for (const k of resolveColumns(o.names, keys, table.columns)) if (k && types.has(k)) types.set(k, 'text');
  const primary = primaryTimestamp(keys, types, p, total);
  const plan = categoryPlan(keys, table.columns, p, types, total, o.categoryBy);
  const cats = categorize(rows, plan, Math.max(1, o.depth || DEFAULT_DEPTH), Math.max(2, o.maxCategories || DEFAULT_MAX_CATEGORIES));
  return { keys, headers: table.columns, rows, total, profile: p, types, primary, plan, ...cats, noise: o.lossless ? new Map() : noiseFields(keys, rows, p, types, primary) };
}
// opts: maxTokens, countTokens(text), lossless, summarize [field], keep [field], source (name), style 'file'|'prompt', top (values per summary), telling (pattern), weight(i)
function build(s, opts) {
  const x = Object.assign({ maxTokens: DEFAULT_MAX_TOKENS, source: 'alerts', style: 'file', top: 4 }, opts || {});
  const lossless = Boolean(x.lossless);
  const noise = new Map(s.noise);
  let mergeTime = !lossless;
  if (!lossless) {
    for (const [what, names] of [['summarize', x.summarize], ['keep', x.keep]]) {
      const fields = resolveColumns(names, s.keys, s.headers);
      if (fields.includes(null)) throw new Error(what + ' column not found: ' + names[fields.indexOf(null)]);
      for (const f of fields) {
        if (what === 'keep') { noise.delete(f); if (f === s.primary) mergeTime = false; }
        else if (f !== s.primary) noise.set(f, 'chosen with --summarize');
      }
    }
  }
  const byLabel = new Map();
  s.labels.forEach((l, i) => { const b = byLabel.get(l); if (b) b.push(i); else byLabel.set(l, [i]); });
  const tail = [UNCATEGORIZED, MISC];
  const weigh = x.weight;
  const heaviest = (idxs) => idxs.reduce((m, i) => Math.max(m, weigh(i)), -Infinity);
  const text = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
  const ordered = [...byLabel.keys()].sort((a, b) => (weigh ? heaviest(byLabel.get(b)) - heaviest(byLabel.get(a)) || byLabel.get(b).length - byLabel.get(a).length : 0)
    || (tail.includes(a) - tail.includes(b)) || text(a.toLowerCase(), b.toLowerCase()) || text(a, b));
  const order = new Map(s.keys.map((k, i) => [k, i]));
  if (s.primary) order.set(s.primary, -1);                         // the event time is written first
  const listAll = new Set([...noise].filter((n) => n[1].startsWith('chosen')).map((n) => n[0]).concat([s.primary]));
  const o = { order, types: s.types, cost: new Map(), listAll, prompt: x.style === 'prompt', top: x.top, telling: x.telling, count: x.countTokens || estimateTokens };
  const universal = new Set(s.keys.filter((k) => (s.profile.count.get(k) || 0) >= 0.5 * s.total));
  const noiseSet = new Set(noise.keys());
  let next = 1;
  let holders = 0;
  const cats = ordered.map((label, n) => {
    const idxs = byLabel.get(label);
    const items = idxs.map((i) => [i + 1, s.rows[i]]);
    const fieldCount = new Map();
    for (const [, row] of items) for (const k of row.keys()) bump(fieldCount, k);
    const f = factorCategory(items, noiseSet, s.types, lossless, s.primary, mergeTime);
    if (weigh) {
      const w = new Map(f.families.map((fam) => [fam, fam.holders.reduce((m, h) => Math.max(m, heaviest(h.rows.map((r) => r - 1))), -Infinity)]));
      f.families.sort((a, b) => w.get(b) - w.get(a) || b.rows - a.rows);
    }
    for (const fam of f.families) { fam.id = next++; holders += fam.holders.length; }
    const names = [...fieldCount].sort((a, b) => b[1] - a[1]).map((e) => e[0]);
    return { id: n + 1, label, rows: idxs.length, how: s.how.get(label), key: f.key, families: f.families, shared: f.shared, fieldNames: names, specific: names.filter((k) => !universal.has(k)) };
  });
  const pack = packer(x.maxTokens, x.source, o, lossless);
  for (const cat of cats) for (const fam of cat.families) pack.add(cat, fam);
  pack.flush();

  const catsById = new Map(cats.map((c) => [c.id, c]));
  const chunks = pack.chunks;
  const width = Math.max(3, String(chunks.length).length);
  chunks.forEach((c, i) => {
    c.number = i + 1;
    const extra = c.cats.length - 1;
    c.file = 'chunk_' + String(i + 1).padStart(width, '0') + '_' + slugify(catsById.get(c.cats[0]).label) + (extra ? '_and_' + extra + '_more' : '') + '.txt';
  });
  chunks.forEach((c, i) => {
    const lines = chunkHeader(c.number, chunks.length, c.file, x.source, c, s.total, catsById, lossless, o).concat(c.lines, chunkFooter(c.number, chunks.length, i + 1 < chunks.length ? chunks[i + 1].file : '', o));
    c.text = lines.join('\n') + '\n';
    c.tokens = o.count(c.text);
    c.logs = [...c.logIds];
    delete c.lines;
    delete c.logIds;
  });
  return { chunks, cats, total: s.total, logs: next - 1, variants: holders, primary: s.primary, noise, types: s.types, cost: o.cost, categoryPlan: s.plan.describe, folded: s.folded,
    style: x.style, lossless, maxTokens: x.maxTokens };
}
const chunk = (table, opts) => build(study(table, opts), opts);

// opts also: maxChunks, protect [fields that are given up last]. Returns build()'s result plus summarized [fields], in the order they were given up.
function fit(table, opts) {
  const s = study(table, opts);
  const protect = new Set(resolveColumns(opts.protect, s.keys, s.headers).filter(Boolean).concat([s.primary]));
  const given = resolveColumns(opts.summarize, s.keys, s.headers).filter(Boolean);
  let extra = [];
  const go = (list) => { const r = build(s, Object.assign({}, opts, { summarize: given.concat(list) })); r.summarized = list.slice(); return r; };
  const max = Math.max(1, opts.maxChunks);
  let r;
  for (;;) {
    r = go(extra);
    if (r.chunks.length <= max || opts.lossless) break;
    // how much a field costs, times how little it repeats: free text goes first, the host an alert is about last
    const score = (k, c) => { const v = s.profile.values.get(k); return c * (v ? v.size / s.profile.count.get(k) : 1); };
    const left = [...r.cost].filter(([k]) => k !== s.primary && !r.noise.has(k)).map(([k, c]) => [k, score(k, c)]).sort((a, b) => b[1] - a[1]);
    const next = left.some(([k]) => !protect.has(k)) ? left.filter(([k]) => !protect.has(k)) : left;
    if (!next.length) return r;                                    // as short as it gets
    for (const [k] of next.slice(0, r.chunks.length > 4 * max ? 2 : 1)) extra.push(k);
  }
  for (const k of extra.slice().reverse().slice(0, 12)) {          // the last step often gave more room than needed: take fields back while it still fits
    const without = extra.filter((x) => x !== k);
    const t = go(without);
    if (t.chunks.length <= max) { r = t; extra = without; }
  }
  return r;
}

// ─── proof ──────────────────────────────────────────────────────────────────
const CAT_RE = /^#### CATEGORY C(\d+): /;
const LOG_RE = /^## LOG L(\d+) \| x(\d+)(?: \| (?:rows (.+)|\d+ variants.*))?$/;
const VAR_RE = /^ {2}\[v(\d+)\] x(\d+)(?: \| rows (.+))?$/;
function parseChunk(text) {
  const records = new Map();
  const problems = [];
  let shared = null;
  let same = null;
  let target = null;
  let summ = null;
  let last = null;
  let logSumm = null;
  let indent0 = 2;
  let log = null;
  let inBody = false;
  const make = (variant, count, fields) => {
    const key = log + '.' + variant;
    if (records.has(key)) problems.push('LOG L' + log + ' variant ' + variant + ' appears twice');
    const rec = { count, shared, same, fields, summ: new Set(), logSumm };
    records.set(key, rec);
    return rec.summ;
  };
  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.startsWith('=== END OF CHUNK')) break;
    let m = CAT_RE.exec(line);
    if (m) { shared = new Map(); same = null; target = shared; indent0 = 2; summ = last = null; inBody = true; continue; }
    if (!inBody) continue;
    if (last && line.startsWith(last.pre)) { last.map.set(last.key, last.map.get(last.key) + '\n' + line.slice(last.pre.length)); continue; }
    if (last && line === last.pre.trimEnd()) { last.map.set(last.key, last.map.get(last.key) + '\n'); continue; }
    if (line === '') { target = summ = last = null; continue; }
    if (line.startsWith('# ')) continue;
    if (line.startsWith('## LOG L')) {
      m = LOG_RE.exec(line);
      if (!m) { problems.push('line ' + (i + 1) + ': malformed LOG header'); target = summ = last = null; continue; }
      log = Number(m[1]); same = new Map(); logSumm = new Set(); target = same; indent0 = 2; last = summ = null;
      if (!/ variants/.test(line)) make(0, Number(m[2]), new Map());                                // a LOG without variants holds its rows itself
      continue;
    }
    m = VAR_RE.exec(line);
    if (m && same && target) { const fields = new Map(); summ = make(Number(m[1]), Number(m[2]), fields); target = fields; indent0 = 4; last = null; continue; }
    const indent = /^ {4}[^ ]/.test(line) ? 4 : /^ {2}[^ ]/.test(line) ? 2 : 0;
    if (!indent) { problems.push('line ' + (i + 1) + ': unexpected text'); continue; }
    if (!target || indent !== indent0) { problems.push('line ' + (i + 1) + ': field outside of a block'); continue; }
    const body = line.slice(indent);
    const at = body.indexOf(': ');
    if (body.startsWith('~')) {
      const where = indent === 4 ? summ : target === shared ? null : logSumm;
      if (!where) problems.push('line ' + (i + 1) + ': summary line outside of a LOG'); else where.add(body.slice(1, at === -1 ? undefined : at));
      last = null;
      continue;
    }
    if (at === -1 || target.has(body.slice(0, at))) { problems.push('line ' + (i + 1) + ': malformed or duplicate field'); continue; }
    target.set(body.slice(0, at), body.slice(at + 2));
    last = { map: target, key: body.slice(0, at), pre: pad(indent + 4) + '| ' };
  }
  return { records, problems };
}
// Proves from the chunk texts alone that no row is missing, none is there twice, and every value is the one of its row (only fields
// marked "~" may differ). Returns {ok, rows, values, errors}.
function verify(result, table) {
  const errors = [];
  const { rows } = readTable(table);
  const owner = new Array(rows.length + 1).fill(null);
  let onDisk = 0;
  const mayDiffer = new Set([...result.noise.keys(), result.primary, ...[...result.types].filter((t) => t[1] === 'num').map((t) => t[0])]);
  result.chunks.forEach((c, i) => {
    if (!c.text.startsWith('=== CHUNK ' + (i + 1) + ' of ' + result.chunks.length + ' |')) errors.push(c.file + ': wrong chunk header');
    if (!c.text.trimEnd().split('\n').pop().startsWith('=== END OF CHUNK ' + (i + 1) + ' of ' + result.chunks.length)) errors.push(c.file + ': the end is missing');
    const { records, problems } = parseChunk(c.text);
    problems.slice(0, 5).forEach((p) => errors.push(c.file + ': ' + p));
    const seen = new Set();
    for (const e of c.index) {
      const rec = records.get(e.log + '.' + e.variant);
      seen.add(e.log + '.' + e.variant);
      if (!rec) { errors.push('L' + e.log + ' v' + e.variant + ': not in ' + c.file); continue; }
      if (rec.count !== e.rows.length) errors.push('L' + e.log + ' v' + e.variant + ': the chunk says x' + rec.count + ', there are ' + e.rows.length + ' rows');
      const used = new Set([...rec.summ, ...rec.logSumm]);
      if ([...used].some((k) => result.lossless || !mayDiffer.has(k))) errors.push('L' + e.log + ': a field is summarised that must not be');
      rec.skip = rec.count > 1 ? used : rec.logSumm;
      for (const r of e.rows) {
        if (!(r >= 1 && r <= rows.length)) errors.push('row ' + r + ' does not exist');
        else if (owner[r]) errors.push('row ' + r + ' is listed twice');
        else owner[r] = rec;
      }
    }
    for (const [k, rec] of records) { onDisk += rec.count; if (!seen.has(k)) errors.push(c.file + ': LOG L' + k + ' belongs to no row'); }
  });
  let ok = 0;
  let values = 0;
  for (let r = 1; r <= rows.length; r++) {
    const rec = owner[r];
    if (!rec) { errors.push('row ' + r + ' is in no chunk'); continue; }
    let matched = 0;
    let bad = '';
    for (const [k, v] of rows[r - 1]) {
      if (rec.skip.has(k)) continue;
      if (rec.fields.get(k) === v || rec.same.get(k) === v || rec.shared.get(k) === v) matched++;
      else { bad = "field '" + k + "' is missing or different"; break; }
    }
    if (!bad && matched !== rec.shared.size + rec.same.size + rec.fields.size) bad = 'the chunk shows a field this row does not have';
    if (bad) errors.push('row ' + r + ': ' + bad); else { ok++; values += matched; }
  }
  if (onDisk !== rows.length) errors.push('the chunks stand for ' + onDisk + ' rows, there are ' + rows.length);
  return { ok: errors.length === 0, rows: ok, values, errors: errors.slice(0, 25) };
}

/* @export */ module.exports = { chunk, fit, study, build, verify, estimateTokens, cleanValue, parseTs, displayKeys, topValues, firstLine, compressRows, INDEX_NAME };
