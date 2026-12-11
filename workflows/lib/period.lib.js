// period.lib.js: which period does somebody mean? "yesterday", "last 8 hours", "2026-12-01 08:00 to 17:00" -> from and to. Pure.
// Used for the n8n form, the API and messages in Slack. Times are wall-clock times "YYYY-MM-DD HH:MM" in the time zone of the
// installation; soar2.report_request() checks them and turns them into instants.

const arr = (v) => (Array.isArray(v) ? v : []);
const str = (v) => (v === null || v === undefined ? '' : String(v));
const clip = (s, n) => { const t = str(s).replace(/\s+/g, ' ').trim(); return t.length > n ? t.slice(0, n - 1).trimEnd() + '…' : t; };

const DAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
const DAY_NAMES = ['sunday', 'monday', 'tuesday', 'wednesday', 'thursday', 'friday', 'saturday'];
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const two = (n) => String(n).padStart(2, '0');
const toDate = (s) => { const m = /^(\d{4})-(\d\d)-(\d\d)(?:[ T](\d\d):(\d\d))?/.exec(str(s)); return m ? new Date(Date.UTC(+m[1], +m[2] - 1, +m[3], +(m[4] || 0), +(m[5] || 0))) : null; };
const toText = (d) => d.getUTCFullYear() + '-' + two(d.getUTCMonth() + 1) + '-' + two(d.getUTCDate()) + ' ' + two(d.getUTCHours()) + ':' + two(d.getUTCMinutes());
const plus = (d, min) => new Date(d.getTime() + min * 60000);
const midnight = (d) => new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate()));
function human(s, year, weekday) {
  const d = toDate(s);
  if (!d) return str(s);
  return (weekday === false ? '' : DAYS[d.getUTCDay()] + ' ') + d.getUTCDate() + ' ' + MONTHS[d.getUTCMonth()] + (year ? ' ' + d.getUTCFullYear() : '') + ', ' + two(d.getUTCHours()) + ':' + two(d.getUTCMinutes());
}
function periodLabel(from, to) {
  const a = toDate(from);
  const b = toDate(to);
  if (!a || !b) return str(from) + ' to ' + str(to);
  const sameDay = midnight(a).getTime() === midnight(b).getTime();
  if (sameDay) return DAYS[a.getUTCDay()] + ' ' + a.getUTCDate() + ' ' + MONTHS[a.getUTCMonth()] + ' ' + a.getUTCFullYear() + ', ' + two(a.getUTCHours()) + ':' + two(a.getUTCMinutes()) + ' to ' + two(b.getUTCHours()) + ':' + two(b.getUTCMinutes());
  return human(from, a.getUTCFullYear() !== b.getUTCFullYear()) + ' to ' + human(to, true);
}

// ─── which period? ──────────────────────────────────────────────────────────
const HELP = 'Write for example "report last 24 hours", "report yesterday", "report 2026-12-01 08:00 to 17:00" or "report 1 Dec 8am to 2 Dec 5pm".';
const MONTH_RE = '(jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sept?(?:ember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)';
const CLOCK = '(?:(\\d{1,2}):(\\d{2})(?::\\d{2})?\\s*(am|pm)?|(\\d{1,2})\\s*(am|pm))';
function clock(m, i) {                                              // the groups of CLOCK from position i on -> minutes, null = none, NaN = no such time
  const h = m[i] !== undefined ? +m[i] : m[i + 3] !== undefined ? +m[i + 3] : null;
  if (h === null) return null;
  const min = m[i] !== undefined ? +m[i + 1] : 0;
  const ap = m[i + 2] || m[i + 4] || '';
  if (min > 59 || h > 24 || (h === 24 && min) || (ap && (h < 1 || h > 12))) return NaN;
  return ((ap ? (h % 12) + (ap === 'pm' ? 12 : 0) : h) * 60) + min;
}
// one end of a period -> {day, min (null = only the day was named), timeOnly} | {error}
function readMoment(text, now) {
  const t = text.trim().toLowerCase().replace(/^(on|at)\s+/, '').replace(/,/g, ' ').replace(/\s+at\s+/, ' ').replace(/\s+/g, ' ');
  if (t === 'now') return { day: midnight(now), min: now.getUTCHours() * 60 + now.getUTCMinutes() };
  let m = new RegExp('^' + CLOCK + '$').exec(t);
  if (m) { const min = clock(m, 1); return Number.isNaN(min) ? { error: '"' + text.trim() + '" is not a time.' } : { day: midnight(now), min, timeOnly: true }; }
  const rest = '(?:[ t]+' + CLOCK + ')?$';
  const at = (y, mo, d, i) => {
    const day = new Date(Date.UTC(y, mo, d));
    const min = clock(m, i);
    if (day.getUTCMonth() !== mo || day.getUTCDate() !== d) return { error: '"' + text.trim() + '" is not a date.' };
    return Number.isNaN(min) ? { error: '"' + text.trim() + '" is not a time.' } : { day, min };
  };
  if ((m = new RegExp('^(\\d{4})-(\\d{1,2})-(\\d{1,2})' + rest).exec(t))) return at(+m[1], +m[2] - 1, +m[3], 4);
  const monthOf = (s) => MONTHS.findIndex((x) => x.toLowerCase() === s.slice(0, 3));
  const year = (y, mo, d) => (y ? +y : Date.UTC(now.getUTCFullYear(), mo, d) > plus(midnight(now), 1440).getTime() ? now.getUTCFullYear() - 1 : now.getUTCFullYear());      // "28 Dec" in January was last year
  if ((m = new RegExp('^(\\d{1,2})(?:st|nd|rd|th)?\\s+' + MONTH_RE + '\\.?(?:\\s+(\\d{4}))?' + rest).exec(t))) { const mo = monthOf(m[2]); return at(year(m[3], mo, +m[1]), mo, +m[1], 4); }
  if ((m = new RegExp('^' + MONTH_RE + '\\.?\\s+(\\d{1,2})(?:st|nd|rd|th)?(?:\\s+(\\d{4}))?' + rest).exec(t))) { const mo = monthOf(m[1]); return at(year(m[3], mo, +m[2]), mo, +m[2], 4); }
  if ((m = new RegExp('^(today|yesterday|' + DAY_NAMES.join('|') + ')' + rest).exec(t))) {
    const back = m[1] === 'today' ? 0 : m[1] === 'yesterday' ? 1 : (now.getUTCDay() - DAY_NAMES.indexOf(m[1]) + 7) % 7 || 7;
    const day = plus(midnight(now), -1440 * back);
    const min = clock(m, 2);
    return Number.isNaN(min) ? { error: '"' + text.trim() + '" is not a time.' } : { day, min };
  }
  if (/^\d{1,2}[/.]\d{1,2}([/.]\d{2,4})?/.test(t)) return { error: '"' + text.trim() + '" can be read in two ways. Write the date like 2026-12-01.' };
  return { error: '"' + clip(text, 40) + '" is not a date or time I know.' };
}
const UNIT = { m: 1, min: 1, mins: 1, minute: 1, minutes: 1, h: 60, hr: 60, hrs: 60, hour: 60, hours: 60, d: 1440, day: 1440, days: 1440, w: 10080, week: 10080, weeks: 10080 };
// text: what follows the word "report"; now: "YYYY-MM-DD HH:MM". -> {ok, from, to, type, label} (from/to empty = the usual period) | {ok: false, error}
function understand(text, nowText) {
  const now = toDate(nowText);
  let t = str(text).toLowerCase().replace(/[“”"'!?]/g, ' ').replace(/[–—]/g, '-').replace(/\bplease\b|\bsoc\b/g, ' ').replace(/\s+/g, ' ').trim().replace(/[.;]+$/, '');
  let type = 'on_demand';
  if (/\b(shift|hand ?over)\b/.test(t)) { type = 'shift_handover'; t = t.replace(/\b(for|of) the (last|past) shift\b|\b(shift|hand ?over)\b/g, ' ').replace(/\s+/g, ' ').trim(); }
  t = t.replace(/^(daily|full|new)\b/, '').trim().replace(/^(for|about|of|on|covering|over|from|between|please)\s+(?=\S)/, (w) => (/^(from|between)/.test(w) ? w : '')).replace(/^the\s+/, '');
  const done = (a, b) => (a.getTime() > now.getTime() ? { ok: false, error: 'That period has not begun yet.' } : a.getTime() >= b.getTime() ? { ok: false, error: 'The start (' + human(toText(a)) + ') must be before the end (' + human(toText(b)) + ').' }
    : { ok: true, from: toText(a), to: toText(b), type, label: periodLabel(toText(a), toText(b)) });
  if (!t || t === 'now') return { ok: true, from: '', to: '', type, label: '' };
  let m = /^(?:(?:last|past|previous)\s+)?(\d{1,4}(?:\.\d+)?)\s*([a-z]+)$/.exec(t);
  if (m && UNIT[m[2]]) return done(plus(now, -Math.round(Number(m[1]) * UNIT[m[2]])), now);
  if ((m = /^(?:last|past|previous)\s+(hour|day|24h)$/.exec(t))) return done(plus(now, m[1] === 'hour' ? -60 : -1440), now);
  const today = midnight(now);
  const monday = plus(today, -1440 * ((now.getUTCDay() + 6) % 7));
  const first = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 1));
  const named = { today: [today, now], yesterday: [plus(today, -1440), today], 'this week': [monday, now], 'last week': [plus(monday, -10080), monday], week: [plus(now, -10080), now], 'this month': [first, now],
    'last month': [new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - 1, 1)), first], 'last night': [plus(today, -360), plus(today, 360)] }[t.replace(/^previous /, 'last ')];
  if (named) return done(named[0], named[1].getTime() > now.getTime() ? now : named[1]);
  m = /^since\s+(.+)$/.exec(t);
  const span = m ? [m[1], 'now'] : (/^(?:from\s+|between\s+)?(.+?)\s*(?:\s(?:to|until|till|and|through)\s|\s-\s|(?<=\d|m)-(?=\d{1,2}(?::\d{2}|\s*[ap]m)))\s*(.+)$/.exec(t) || []).slice(1, 3);
  const a = readMoment(span.length ? span[0] : t.replace(/^from\s+/, ''), now);
  if (a.error) return { ok: false, error: a.error + ' ' + HELP };
  if (!span.length) {                                               // one day ("2026-12-01", "monday"), or from a time on until now
    if (a.min === null) return done(a.day, Math.min(plus(a.day, 1440).getTime(), now.getTime()) === now.getTime() ? now : plus(a.day, 1440));
    return done(plus(a.day, a.min), now);
  }
  const b = readMoment(span[1], now);
  if (b.error) return { ok: false, error: b.error + ' ' + HELP };
  let from = plus(a.day, a.min || 0);
  if (a.timeOnly && from.getTime() > now.getTime()) from = plus(from, -1440);                        // "22:00 to 06:00" in the morning: yesterday evening
  let to = b.timeOnly ? plus(midnight(from), b.min) : plus(b.day, b.min === null ? 1440 : b.min);     // a day without a time ends at midnight
  if (b.timeOnly && to.getTime() <= from.getTime()) to = plus(to, 1440);
  return done(from, to.getTime() > now.getTime() ? now : to);
}
// What the n8n form and the API may send: {from, to}, {hours}, {period: "yesterday"} or {text: "last 8 hours"}; type and by
function askOf(body, nowText, source) {
  const b = body && typeof body === 'object' ? body : {};
  const pick = (...k) => { for (const x of k) { const v = str(b[x]).slice(0, 300).replace(/[\u0000-\u001f\u007f]+/g, ' ').trim(); if (v) return v; } return ''; };
  const type = ['daily_24h', 'shift_handover', 'on_demand'].includes(pick('type')) ? pick('type') : /shift|handover/i.test(pick('type', 'Kind')) ? 'shift_handover' : 'on_demand';
  const out = { type, by: clip(pick('by', 'requested_by', 'Your name', 'name'), 80), source };
  if (/^from\b/i.test(pick('Period')) || (!pick('Period') && pick('From date', 'From time', 'To date', 'To time'))) {
    const day = (s) => (s.match(/^\d{4}-\d\d-\d\d/) || [''])[0];
    const f = day(pick('From date'));
    if (!f) return { ok: false, error: 'Pick the day on which the period begins.' };
    const t = day(pick('To date'));
    const r = understand(f + ' ' + (pick('From time') || '00:00') + ' to ' + (t || (pick('To time') ? f : 'now')) + (t || pick('To time') ? ' ' + pick('To time') : ''), nowText);
    return r.ok ? Object.assign(out, { ok: true, from: r.from, to: r.to }) : r;
  }
  if (pick('from', 'to')) return Object.assign(out, { ok: true, from: pick('from'), to: pick('to') });        // the database checks them, offsets and all
  if (pick('hours')) return Number(pick('hours')) > 0 ? Object.assign(out, { ok: true, hours: Number(pick('hours')) }) : { ok: false, error: 'hours must be a number above 0.' };
  const words = pick('period', 'Period', 'text');
  if (!words) return Object.assign(out, { ok: true });
  const r = understand(words, nowText);
  return r.ok ? Object.assign(out, { ok: true, from: r.from, to: r.to, type: r.type === 'shift_handover' ? r.type : type }) : r;
}
// Messages of a Slack channel -> requests for a report: "report yesterday", "@app soc report last 8 hours". What is no request is left alone;
// one that names the app but no period it knows gets an answer.
function asksInSlack(messages, me, nowText) {
  const out = [];
  for (const m of arr(messages)) {
    if (!m || m.bot_id || m.subtype || !m.ts || !m.user || (m.thread_ts && m.thread_ts !== m.ts)) continue;
    const text = str(m.text).replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
    const x = /^\s*(?:<@([A-Z0-9]+)(?:\|[^>]*)?>[\s:,]*)?(?:(?:give|send|make|show|create|get|post|prepare)\s+(?:me|us)?\s*(?:a|an|the)?\s*)?(soc\s+)?(?:(shift)\s+)?(report|handover)\b[:,]?\s*([\s\S]*)$/i.exec(text);
    if (!x || (x[1] && me && x[1] !== me)) continue;
    const words = (x[3] || /^handover$/i.test(x[4]) ? 'handover ' : '') + x[5];
    const r = understand(words, nowText);
    const meant = Boolean(x[1] || x[2]);                            // addressed to the app, or "SOC report": surely meant as a request
    if (!r.ok && !meant) continue;
    out.push(Object.assign({ asked: { channel: str(m.channel), ts: str(m.ts), user: str(m.user) }, source: 'slack' }, r));
  }
  return out;
}

/* @export */ module.exports = { understand, askOf, asksInSlack, human, periodLabel, two, HELP };
