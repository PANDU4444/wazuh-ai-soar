// whole.lib.js: what a step hands on can be stored and sent. A text that was shortened in the middle of an emoji ends in half a character, and text from
// outside can hold the character NUL. The database refuses both, and with them the whole step: somebody could stop an incident or a report that way.
// So both are taken out of everything a Code node returns (code() in deploy.js puts this around every one of them). Pure.

const SEEN = /\\u(?:0000|d[89a-f])/;                                     // how JSON writes them; also found in a harmless "\\u0000", then nothing is taken out
const OUT = /\u0000|[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/g;

const text = (s) => s.replace(OUT, '');
function value(v) {
  if (typeof v === 'string') return text(v);
  if (Array.isArray(v)) return v.map(value);
  if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [text(k), value(x)]));
  return v;
}
// the items of a Code node: [{json, …}, …] or one of them
function items(out) {
  const one = (i) => { const t = i && i.json ? JSON.stringify(i.json) : ''; return SEEN.test(t) ? Object.assign({}, i, { json: value(JSON.parse(t)) }) : i; };
  return Array.isArray(out) ? out.map(one) : one(out);
}

/* @export */ module.exports = { items, value };
