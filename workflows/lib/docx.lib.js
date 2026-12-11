// docx.lib.js: a list of blocks -> a Word file (.docx), base64. Pure, without any package: n8n's code nodes may not load one.
//   {t:'title', text, sub}                       {t:'h1'|'h2', text}             {t:'p', text, look:'lead'|'note'}
//   {t:'ul', items}                              {t:'kv', rows: [[label, cell]]}  two columns, the left one shaded
//   {t:'table', head, rows, widths (%)}          {t:'bars', rows: [{label, parts: [[n, tone], …], text}], max}
// A cell is a text or {text, tone, bold}. Tones: critical high medium low info ok (severities), strong, soft.
// "**bold**" works in every text.

const INK = '1B2333';
const SOFT = '5B6472';
const HEAD = '1F2A44';
const LINE = 'D5DAE3';
const PALE = 'F3F5F9';
const TONE = { critical: ['A61B1B', 'FBE9E9'], high: ['B5460F', 'FDEFE6'], medium: ['8A6100', 'FCF4DC'], low: ['1F6B45', 'E8F5EE'], info: ['4A5568', 'EEF1F5'], ok: ['1F6B45', 'E8F5EE'], strong: [INK, null], soft: [SOFT, null],
  block: ['C2410C', null], review: ['D9A21B', null], rest: ['94A3B8', null] };
const WIDTH = 9360;                                                // text width on Letter with one-inch margins, in twentieths of a point

// ─── XML ────────────────────────────────────────────────────────────────────
const bad = /[\u0000-\u0008\u000b\u000c\u000e-\u001f￾￿]|[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/g;       // characters XML does not allow
const esc = (s) => String(s === null || s === undefined ? '' : s).replace(bad, '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
function run(text, o) {
  const x = o || {};
  const p = (x.font ? '<w:rFonts w:ascii="' + x.font + '" w:hAnsi="' + x.font + '" w:cs="' + x.font + '"/>' : '') + (x.bold ? '<w:b/>' : '') + (x.italic ? '<w:i/>' : '') + (x.color ? '<w:color w:val="' + x.color + '"/>' : '') + (x.size ? '<w:sz w:val="' + x.size + '"/><w:szCs w:val="' + x.size + '"/>' : '');
  return '<w:r>' + (p ? '<w:rPr>' + p + '</w:rPr>' : '') + '<w:t xml:space="preserve">' + esc(text) + '</w:t></w:r>';
}
const runs = (text, o) => String(text === null || text === undefined ? '' : text).split(/(\*\*[^*]+\*\*)/).filter(Boolean).map((s) => (/^\*\*[^*]+\*\*$/.test(s) ? run(s.slice(2, -2), Object.assign({}, o, { bold: true })) : run(s, o))).join('');
const para = (inner, style, extra) => '<w:p><w:pPr>' + (style ? '<w:pStyle w:val="' + style + '"/>' : '') + (extra || '') + '</w:pPr>' + inner + '</w:p>';
function cell(v, width, o) {
  const c = v !== null && typeof v === 'object' ? v : { text: v };
  const tone = TONE[c.tone];
  const fill = (o || {}).fill || (tone && tone[1]) || null;
  const lines = String(c.text === null || c.text === undefined ? '' : c.text).split('\n');
  const look = { bold: Boolean(c.bold || (o || {}).bold || (tone && tone[1])), color: (o || {}).color || (tone && tone[0]) || undefined };
  return '<w:tc><w:tcPr><w:tcW w:w="' + width + '" w:type="dxa"/>' + (fill ? '<w:shd w:val="clear" w:color="auto" w:fill="' + fill + '"/>' : '') + '</w:tcPr>'
    + (c.xml || lines.map((l) => para(runs(l, look), 'Cell')).join('')) + '</w:tc>';
}
function grid(widths, rows, slim) {
  const gap = slim ? 8 : 50;
  return '<w:tbl><w:tblPr><w:tblW w:w="' + WIDTH + '" w:type="dxa"/><w:tblBorders>' + ['top', 'left', 'bottom', 'right', 'insideH', 'insideV'].map((s) => '<w:' + s + ' w:val="' + (slim ? 'nil' : 'single') + '" w:sz="4" w:space="0" w:color="' + LINE + '"/>').join('')
    + '</w:tblBorders><w:tblLayout w:type="fixed"/><w:tblCellMar><w:top w:w="' + gap + '" w:type="dxa"/><w:left w:w="100" w:type="dxa"/><w:bottom w:w="' + gap + '" w:type="dxa"/><w:right w:w="100" w:type="dxa"/></w:tblCellMar></w:tblPr><w:tblGrid>'
    + widths.map((w) => '<w:gridCol w:w="' + w + '"/>').join('') + '</w:tblGrid>' + rows.join('') + '</w:tbl>' + para('', 'Gap');
}
const row = (cells, head) => '<w:tr><w:trPr><w:cantSplit/>' + (head ? '<w:tblHeader/>' : '') + '</w:trPr>' + cells.join('') + '</w:tr>';
function split(percent, n) {                                        // column widths that add up to the full width
  const p = percent && percent.length === n ? percent : Array(n).fill(100 / n);
  const sum = p.reduce((a, b) => a + b, 0);
  const w = p.map((x) => Math.round((WIDTH * x) / sum));
  w[n - 1] += WIDTH - w.reduce((a, b) => a + b, 0);
  return w;
}
function bars(b) {
  const w = split([29, 61, 10], 3);
  const most = Math.max(1, b.max || 0, ...b.rows.map((r) => r.parts.reduce((s, p) => s + p[0], 0)));
  const CELLS = 75;
  return grid(w, b.rows.map((r) => {                                // thin lines, no grid
    const total = r.parts.reduce((s, p) => s + p[0], 0);
    const width = total ? Math.max(1, Math.round((CELLS * total) / most)) : 0;
    let left = width;
    const list = r.parts.filter((p) => p[0] > 0);
    const ink = list.map((p, i) => { const n = i === list.length - 1 ? left : Math.min(left - (list.length - 1 - i > 0 && left > 1 ? 1 : 0), Math.max(1, Math.round((width * p[0]) / total))); left -= n; return n > 0 ? run('█'.repeat(n), { font: 'Consolas', size: 13, color: TONE[p[1]][0] }) : ''; }).join('');
    return row([cell({ text: r.label, tone: 'soft' }, w[0]), cell({ xml: para(ink, 'Cell') }, w[1]), cell({ text: r.text }, w[2])]);
  }), true);
}
function block(b) {
  switch (b.t) {
    case 'title': return para(run(b.text), 'Title') + (b.sub ? para(runs(b.sub), 'Subtitle') : '');
    case 'h1': return para(run(b.text), 'Heading1');
    case 'h2': return para(run(b.text), 'Heading2');
    case 'ul': return b.items.map((i) => para(runs(i), 'ListBullet')).join('');
    case 'kv': { const w = split(b.widths || [24, 76], 2); return grid(w, b.rows.map(([k, v]) => row([cell({ text: k, bold: true }, w[0], { fill: PALE }), cell(v, w[1])]))); }
    case 'table': { const w = split(b.widths, b.head.length); return grid(w, [row(b.head.map((h, i) => cell(h, w[i], { fill: HEAD, color: 'FFFFFF', bold: true })), true)].concat(b.rows.map((r) => row(b.head.map((h, i) => cell(r[i], w[i])))))); }
    case 'bars': return bars(b);
    default: return para(runs(b.text, b.look === 'note' ? { color: SOFT, size: 18 } : {}), b.look === 'lead' ? 'Lead' : '');
  }
}

// ─── the parts of the file ──────────────────────────────────────────────────
const NS = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"';
const XML = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n';
function styles() {
  const s = (id, name, based, ppr, rpr, extra) => '<w:style w:type="paragraph" w:styleId="' + id + '"' + (extra || '') + '><w:name w:val="' + name + '"/>' + (based ? '<w:basedOn w:val="' + based + '"/>' : '') + '<w:qFormat/><w:pPr>' + ppr + '</w:pPr><w:rPr>' + rpr + '</w:rPr></w:style>';
  const size = (n) => '<w:sz w:val="' + n + '"/><w:szCs w:val="' + n + '"/>';
  const color = (c) => '<w:color w:val="' + c + '"/>';
  return XML + '<w:styles ' + NS + '><w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri" w:eastAsia="Calibri" w:cs="Calibri"/>' + color(INK) + size(21) + '<w:lang w:val="en-US"/></w:rPr></w:rPrDefault><w:pPrDefault><w:pPr><w:spacing w:after="120" w:line="264" w:lineRule="auto"/></w:pPr></w:pPrDefault></w:docDefaults>'
    + s('Normal', 'Normal', '', '', '', ' w:default="1"')
    + s('Title', 'Title', 'Normal', '<w:spacing w:before="0" w:after="60"/>', '<w:b/>' + color(HEAD) + size(44))
    + s('Subtitle', 'Subtitle', 'Normal', '<w:pBdr><w:bottom w:val="single" w:sz="8" w:space="8" w:color="' + HEAD + '"/></w:pBdr><w:spacing w:after="240"/>', color(SOFT) + size(24))
    + s('Heading1', 'heading 1', 'Normal', '<w:keepNext/><w:spacing w:before="360" w:after="120"/><w:outlineLvl w:val="0"/>', '<w:b/>' + color(HEAD) + size(30))
    + s('Heading2', 'heading 2', 'Normal', '<w:keepNext/><w:spacing w:before="260" w:after="90"/><w:outlineLvl w:val="1"/>', '<w:b/>' + color(HEAD) + size(24))
    + s('Lead', 'Lead', 'Normal', '<w:spacing w:after="160"/>', '<w:b/>' + size(24))
    + s('ListBullet', 'List Bullet', 'Normal', '<w:numPr><w:ilvl w:val="0"/><w:numId w:val="1"/></w:numPr><w:spacing w:after="60"/>', '')
    + s('Cell', 'Cell', 'Normal', '<w:spacing w:after="0" w:line="245" w:lineRule="auto"/>', size(19))
    + s('Gap', 'Gap', 'Normal', '<w:spacing w:after="0" w:line="160" w:lineRule="exact"/>', size(8))
    + s('Footer', 'footer', 'Normal', '<w:tabs><w:tab w:val="right" w:pos="' + WIDTH + '"/></w:tabs><w:spacing w:after="0"/>', color(SOFT) + size(17)) + '</w:styles>';
}
const field = (code) => '<w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText xml:space="preserve"> ' + code + ' </w:instrText></w:r><w:r><w:fldChar w:fldCharType="separate"/></w:r><w:r><w:t>1</w:t></w:r><w:r><w:fldChar w:fldCharType="end"/></w:r>';
function files(blocks, meta) {
  const ct = (part, type) => '<Override PartName="' + part + '" ContentType="application/vnd.openxmlformats-' + type + '+xml"/>';
  const rel = (id, type, target) => '<Relationship Id="' + id + '" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/' + type + '" Target="' + target + '"/>';
  const RELS = 'xmlns="http://schemas.openxmlformats.org/package/2006/relationships"';
  return [
    ['[Content_Types].xml', XML + '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>'
      + ct('/word/document.xml', 'officedocument.wordprocessingml.document.main') + ct('/word/styles.xml', 'officedocument.wordprocessingml.styles') + ct('/word/numbering.xml', 'officedocument.wordprocessingml.numbering')
      + ct('/word/settings.xml', 'officedocument.wordprocessingml.settings') + ct('/word/footer1.xml', 'officedocument.wordprocessingml.footer') + ct('/docProps/core.xml', 'package.core-properties') + ct('/docProps/app.xml', 'officedocument.extended-properties') + '</Types>'],
    ['_rels/.rels', XML + '<Relationships ' + RELS + '>' + rel('rId1', 'officeDocument', 'word/document.xml') + '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>' + rel('rId3', 'extended-properties', 'docProps/app.xml') + '</Relationships>'],
    ['word/_rels/document.xml.rels', XML + '<Relationships ' + RELS + '>' + rel('rId1', 'styles', 'styles.xml') + rel('rId2', 'numbering', 'numbering.xml') + rel('rId3', 'settings', 'settings.xml') + rel('rId4', 'footer', 'footer1.xml') + '</Relationships>'],
    ['word/document.xml', XML + '<w:document ' + NS + '><w:body>' + blocks.map(block).join('') + '<w:sectPr><w:footerReference w:type="default" r:id="rId4"/><w:pgSz w:w="12240" w:h="15840"/><w:pgMar w:top="1200" w:right="1440" w:bottom="1100" w:left="1440" w:header="600" w:footer="560" w:gutter="0"/></w:sectPr></w:body></w:document>'],
    ['word/styles.xml', styles()],
    ['word/numbering.xml', XML + '<w:numbering ' + NS + '><w:abstractNum w:abstractNumId="0"><w:multiLevelType w:val="hybridMultilevel"/><w:lvl w:ilvl="0"><w:start w:val="1"/><w:numFmt w:val="bullet"/><w:lvlText w:val="•"/><w:lvlJc w:val="left"/><w:pPr><w:ind w:left="360" w:hanging="240"/></w:pPr><w:rPr><w:color w:val="' + SOFT + '"/></w:rPr></w:lvl></w:abstractNum><w:num w:numId="1"><w:abstractNumId w:val="0"/></w:num></w:numbering>'],
    ['word/settings.xml', XML + '<w:settings ' + NS + '><w:zoom w:percent="100"/><w:defaultTabStop w:val="720"/><w:compat><w:compatSetting w:name="compatibilityMode" w:uri="http://schemas.microsoft.com/office/word" w:val="15"/></w:compat></w:settings>'],
    ['word/footer1.xml', XML + '<w:ftr ' + NS + '>' + para(run(meta.footer || '') + '<w:r><w:tab/></w:r>' + run('Page ') + field('PAGE') + run(' of ') + field('NUMPAGES'), 'Footer') + '</w:ftr>'],
    ['docProps/core.xml', XML + '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><dc:title>' + esc(meta.title) + '</dc:title><dc:creator>' + esc(meta.author || 'SOAR pipeline') + '</dc:creator>'
      + (meta.created ? '<dcterms:created xsi:type="dcterms:W3CDTF">' + esc(meta.created) + '</dcterms:created>' : '') + '</cp:coreProperties>'],
    ['docProps/app.xml', XML + '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"><Application>SOAR pipeline</Application></Properties>'],
  ];
}

// ─── ZIP with deflate (fixed Huffman codes) ─────────────────────────────────
function utf8(s) {
  const out = [];
  for (const ch of s) {
    const c = ch.codePointAt(0);
    if (c < 0x80) out.push(c);
    else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 63));
    else if (c < 0x10000) out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
    else out.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 63), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
  }
  return Uint8Array.from(out);
}
let CRC = null;
function crc32(b) {
  if (!CRC) CRC = Array.from({ length: 256 }, (_, n) => { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; return c >>> 0; });
  let c = 0xffffffff;
  for (let i = 0; i < b.length; i++) c = CRC[(c ^ b[i]) & 255] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
const LEN_BASE = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
const LEN_EXTRA = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const DIST_BASE = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
const DIST_EXTRA = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
function deflate(src) {
  const out = [];
  let hold = 0;
  let bits = 0;
  const put = (v, n) => { hold |= v << bits; bits += n; while (bits >= 8) { out.push(hold & 255); hold >>>= 8; bits -= 8; } };       // n <= 16
  const code = (v, n) => { let r = 0; for (let i = 0; i < n; i++) r |= ((v >> i) & 1) << (n - 1 - i); put(r, n); };                // Huffman codes go in with the highest bit first
  const symbol = (s) => { if (s < 144) code(48 + s, 8); else if (s < 256) code(400 + s - 144, 9); else if (s < 280) code(s - 256, 7); else code(192 + s - 280, 8); };
  put(1, 1);
  put(1, 2);
  const head = new Int32Array(32768).fill(-1);
  const prev = new Int32Array(src.length);
  const hash = (i) => ((src[i] << 10) ^ (src[i + 1] << 5) ^ src[i + 2]) & 32767;
  const remember = (i) => { if (i + 2 < src.length) { const h = hash(i); prev[i] = head[h]; head[h] = i; } };
  for (let i = 0; i < src.length;) {
    let best = 0;
    let dist = 0;
    if (i + 2 < src.length) {
      for (let j = head[hash(i)], tries = 48; j >= 0 && i - j <= 32768 && tries > 0; j = prev[j], tries--) {
        let n = 0;
        while (n < 258 && i + n < src.length && src[j + n] === src[i + n]) n++;
        if (n > best) { best = n; dist = i - j; if (n === 258) break; }
      }
    }
    if (best < 3) { symbol(src[i]); remember(i); i++; continue; }
    let l = 28;
    while (LEN_BASE[l] > best) l--;
    symbol(257 + l);
    if (LEN_EXTRA[l]) put(best - LEN_BASE[l], LEN_EXTRA[l]);
    let d = 29;
    while (DIST_BASE[d] > dist) d--;
    code(d, 5);
    if (DIST_EXTRA[d]) put(dist - DIST_BASE[d], DIST_EXTRA[d]);
    for (let k = 0; k < best; k++) remember(i + k);
    i += best;
  }
  symbol(256);
  if (bits) out.push(hold & 255);
  return Uint8Array.from(out);
}
function zip(list) {
  const out = [];
  const central = [];
  const u16 = (a, v) => a.push(v & 255, (v >>> 8) & 255);
  const u32 = (a, v) => a.push(v & 255, (v >>> 8) & 255, (v >>> 16) & 255, (v >>> 24) & 255);
  const add = (a, bytes) => { for (let i = 0; i < bytes.length; i++) a.push(bytes[i]); };
  for (const [name, text] of list) {
    const raw = utf8(text);
    const data = deflate(raw);
    const n = utf8(name);
    const at = out.length;
    const meta = [];
    u16(meta, 20); u16(meta, 0x0800); u16(meta, 8); u16(meta, 0); u16(meta, 33); u32(meta, crc32(raw)); u32(meta, data.length); u32(meta, raw.length); u16(meta, n.length); u16(meta, 0);       // 1 January 1980: a file made from the same report is the same file
    u32(out, 0x04034b50); add(out, meta); add(out, n); add(out, data);
    u32(central, 0x02014b50); u16(central, 20); add(central, meta); u16(central, 0); u16(central, 0); u16(central, 0); u32(central, 0); u32(central, at); add(central, n);
  }
  const start = out.length;
  add(out, central);
  u32(out, 0x06054b50); u16(out, 0); u16(out, 0); u16(out, list.length); u16(out, list.length); u32(out, central.length); u32(out, start); u16(out, 0);
  return Uint8Array.from(out);
}
const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
function base64(b) {
  const out = [];
  for (let i = 0; i < b.length; i += 3) {
    const v = (b[i] << 16) | ((b[i + 1] || 0) << 8) | (b[i + 2] || 0);
    out.push(B64[v >> 18] + B64[(v >> 12) & 63] + (i + 1 < b.length ? B64[(v >> 6) & 63] : '=') + (i + 2 < b.length ? B64[v & 63] : '='));
  }
  return out.join('');
}
// meta: {title, footer, author, created (ISO time)}
const docx = (blocks, meta) => base64(zip(files(blocks, meta || {})));

/* @export */ module.exports = { docx, files, zip, deflate, crc32, base64, utf8, esc, MIME: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document' };
