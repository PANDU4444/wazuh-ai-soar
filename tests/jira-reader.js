// How Jira reads the text of a ticket. A small copy of the rules of Atlassian's own reader (@atlaskit/editor-wikimarkup-transformer 12.2.4,
// dist/es2019/parser), so that the tests can see what a text becomes without a ticket. Only what matters here: which marks take effect, and what people read.
//   show(markup) -> { text, marks }      marks: ['link http://…', 'picture x.png', 'macro adf', 'style *', 'list', 'noformat', …]

const ESCAPED = '-#*_+?^~|%{}[]()!@';
const MACROS = /^\{(adf|anchor|code|quote|noformat|panel|color|loremipsum)/i;
const PAIRED = ['adf', 'code', 'quote', 'noformat', 'panel', 'color'];
const LINK = /^((?:(?:https?|ftps?):\/\/)|irc:\/\/|mailto:)([\w?!~^/\\#$%&'()*+,\-.:;<=@]*[\w~^/\\#$%&'()*+,\-:;<=@])/i;
const SMILEYS = [':)', ':-)', ':(', ':-(', ':P', ':-P', ':p', ':-p', ':D', ':-D', ';)', ';-)', '(y)', '(n)', '(i)', '(/)', '(x)', '(!)', '(+)', '(-)', '(?)', '(on)', '(off)',
  '(*)', '(*y)', '(*r)', '(*g)', '(*b)', '(flag)', '(flagoff)'];
const STYLES = ['{-}', '{+}', '{*}', '{^}', '{~}', '{_}', '{??}', '-', '+', '*', '^', '~', '_', '{{', '??', '!'];      // "!" = a picture, read by the same code
const WORD = /[a-zA-Z0-9]|[^\u0000-\u007f]/;                                                                                // a style cannot start or end next to these
const word = (c) => WORD.test(c) && c !== ' ';

// \X shows X, but not when another \ stands in front of that \
const escaped = (s, i) => (ESCAPED.includes(s.charAt(i + 1)) && s.charAt(i + 1) && s.charAt(i - 1) !== '\\' ? s.charAt(i + 1) : s.charAt(i) + s.charAt(i + 1));

// {name:options}…{name}; without the closing part only the opening one is taken, and the rest is read as marks again
function macro(s) {
  const m = /^\{([a-z]+)(?::([^{\n}]*))?\}/i.exec(s);
  if (!m || !MACROS.test(s) || !/^(adf|anchor|code|quote|noformat|panel|color|loremipsum)$/i.test(m[1])) return null;
  const name = m[1];
  if (!PAIRED.includes(name.toLowerCase())) return { name: name.toLowerCase(), inner: '', length: m[0].length };
  const end = s.indexOf('{' + name + '}', m[0].length);
  return { name: name.toLowerCase(), options: m[2] || '', inner: end < 0 ? '' : s.slice(m[0].length, end), length: end < 0 ? m[0].length : end + name.length + 2 };
}

// *bold* and the like at position i -> { inner, length } or null. Escapes inside are resolved here, and what is inside is then read once more.
function style(s, i, open) {
  const close = open === '{{' ? '}}' : open;
  const wrapped = open.length > 2 && open.startsWith('{');
  if (i > 0 && !wrapped && word(s.charAt(i - 1))) return null;
  if (s.charAt(i + open.length) === ' ') return null;
  let k = i + open.length;
  let inner = '';
  while (k < s.length) {
    const c = s.charAt(k);
    if (c === '\n' || c === '\r') return null;
    if (s.startsWith(close, k)) {
      if (!inner) return null;
      const after = s.charAt(k + close.length);
      if (after && !wrapped && word(after)) { inner += close; k += close.length; continue; }
      return inner.endsWith(' ') ? null : { inner, length: k + close.length - i };
    }
    if (s.startsWith('{{', k)) { inner += '{{'; k += 2; continue; }
    if (c === '{') {
      const m = macro(s.slice(k));
      if (!m) { inner += c; k += 1; continue; }
      if (m.name !== 'color') return null;
      inner += s.substr(k, m.length); k += m.length; continue;
    }
    if (c === '[') {
      const m = /^\[([^[\]\n]+)]/.exec(s.slice(k));
      inner += m ? m[0] : c; k += m ? m[0].length : 1; continue;
    }
    if (c === '\\') { inner += escaped(s, k); k += 2; continue; }
    inner += c; k += 1;
  }
  return null;
}

function list(s, i, marks) {                                         // all bullets that follow each other -> { text, length }
  let k = i;
  let item = '';
  let out = '';
  const done = () => { out += (out && !out.endsWith('\n') ? '\n' : '') + '• ' + read(item, marks, { inList: true }); item = ''; };
  let first = true;
  let start = true;
  while (k < s.length) {
    if (start) {
      const m = /^ *([*\-#]{1,20}) /.exec(s.slice(k));
      if (m) { if (!first) done(); first = false; k += m[0].length; }
      if (/^[ \t]*\r?\n/.test(s.slice(k))) break;                    // an empty line ends the list
      start = false;
      continue;
    }
    const c = s.charAt(k);
    if (c === '\n') { item += c; k += 1; start = true; continue; }
    // the list looks for macros without minding a \ in front of them: what stands between two of them is one item, lines and all
    const m = c === '{' ? macro(s.slice(k)) : null;
    if (m) { item += s.substr(k, m.length); k += m.length; continue; }
    item += c; k += 1;
  }
  done();
  marks.push('list');
  return { text: out, length: k - i };
}

function read(s, marks, o) {
  let i = 0;
  let out = '';
  let start = true;
  let last = '';                                                     // what was taken last, as it stands in the text (a "{" keeps the next macro from being seen)
  const take = (text, length) => { out += text; last = text; i += length; start = false; };
  while (i < s.length) {
    const rest = s.slice(i);
    const c = s.charAt(i);
    if (start) {
      if (c === ' ' || c === '\t') { if (o && o.inList) out += c; i += 1; continue; }
      let m;
      if ((m = /^(bq)\.(.*)/.exec(rest))) { marks.push('quote'); take(read(m[2], marks), m[0].length); continue; }
      if ((m = /^h([1-6])\.(.*)/.exec(rest))) { marks.push('heading'); take(read(m[2], marks), m[0].length); continue; }
      if ((m = /^-{4,5}(\s|$)/.exec(rest))) { marks.push('line'); take('', m[0].length); continue; }
      if (!(o && o.inList) && /^([*#]{1,20}|-) /.test(rest)) { const l = list(s, i, marks); take(l.text, l.length); start = true; continue; }
      if (!(o && o.inList) && /^\|{1,2}/.test(rest)) { marks.push('table'); take('|', 1); continue; }
      start = false;
    }
    if (c === '\n' || c === '\r') { out += '\n'; last = '\n'; i += 1; start = true; continue; }
    const m = last.endsWith('{') ? null : macro(rest);
    if (m) {
      marks.push(m.name === 'noformat' || m.name === 'code' ? (m.length > m.name.length + 2 && m.inner ? 'noformat' : 'noformat left open') : 'macro ' + m.name);
      take(m.name === 'noformat' || m.name === 'code' ? m.inner.trim() : m.name === 'adf' ? '(' + m.inner + ')' : read(m.inner, marks), m.length);
      continue;
    }
    if (c === '[') {
      const l = /^\[([^[\]\n]+)]/.exec(rest);
      if (!l) { take('[', 1); continue; }
      const parts = l[1].split('|');
      const to = parts[parts.length - 1];
      if (to.startsWith('~')) marks.push('mention ' + to.slice(1));
      else if (/^(https?|ftps?|mailto|irc|file|[a-z]+):|^[#^\\/]|^www\./i.test(to) || parts.length > 1) marks.push('link ' + to);
      else { take(l[0], l[0].length); continue; }
      take(parts[0], l[0].length);
      continue;
    }
    if (/^(http|ftp|irc|mailto)/.test(rest)) {
      const l = LINK.exec(rest);
      if (!l) { take(c, 1); continue; }
      const url = l[0].replace(/[.,>)\];}"'!]*$/, '');
      marks.push('link ' + url);
      take(url, url.length);
      continue;
    }
    if (rest.startsWith('\\\\')) {                                   // a forced new line, unless a third \ stands next to it or another one follows in the same word
      if (s.charAt(i - 1) !== '\\' && /^\\{2}(?!\S*\\)/.test(rest)) { marks.push('new line'); take('\n', 2); } else take('\\\\', 2);
      continue;
    }
    const dash = /^-{2,3}(?!-)/.exec(rest);
    if (dash && (i === 0 || /\s/.test(s.charAt(i - 1))) && /^(\s|$)/.test(rest.slice(dash[0].length))) { marks.push('dash'); take(dash[0].length === 2 ? '–' : '—', dash[0].length); continue; }
    if (dash || rest.startsWith('----')) { const n = dash ? dash[0].length : 4; take(rest.slice(0, n), n); continue; }
    const open = STYLES.find((x) => rest.startsWith(x));
    if (open) {
      const f = style(s, i, open);
      if (!f) { take(rest.slice(0, open.length), open.length); continue; }
      marks.push(open === '!' ? 'picture ' + f.inner.split('|')[0] : 'style ' + open);
      take(open === '!' ? '' : read(f.inner, marks), f.length);
      continue;
    }
    if (':(;'.includes(c)) {
      const x = SMILEYS.find((y) => rest.startsWith(y) && !/[A-Za-z0-9]/.test(rest.charAt(y.length)));
      if (x) { marks.push('smiley ' + x); take('☺', x.length); continue; }
    }
    if (c === '\\') { take(escaped(s, i), 2); continue; }
    take(c, 1);
  }
  return out;
}

function show(markup) {
  const marks = [];
  const text = read(String(markup), marks);
  return { text, marks };
}

module.exports = { show };
