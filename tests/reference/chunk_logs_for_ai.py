#!/usr/bin/env python3
"""
==========================================================================
  LARGE CSV --> AI-FRIENDLY CHUNK LOGS CONVERTER   (v2 - FULLY DYNAMIC)
==========================================================================
Converts huge SIEM alert CSVs (Wazuh / Kibana / OpenSearch exports, or any
other log CSV) into token-aware chunk files that an AI/LLM can read without
a single log entry going missing.

Nothing about the data is hard-coded any more:

  * COLUMNS     - every column found in the CSV is used. There is no column
                  whitelist, so a field can never be silently dropped.
  * CATEGORIES  - discovered from the data itself (rule.groups, decoder.name,
                  event.category, ... or any column you choose). A brand-new
                  alert type automatically becomes its own category. Rows
                  with no category signal go to "uncategorized" - they are
                  never dropped.
  * DEDUP       - rows are factored into "LOG" patterns: fields shared by all
                  rows are written once, the fields that differ are listed as
                  variants. No "first 5 samples" - every distinct value is kept.
                  Only per-occurrence noise (event times of identical rows,
                  counters, record ids) is summarised, each such line is
                  marked with "~", and the manifest lists exactly which fields.
  * PROOF       - every LOG/variant records the CSV row numbers it stands for.
                  After writing, the chunks are re-read FROM DISK, the source
                  CSV is re-read, and every row is rebuilt and compared field
                  by field. Each CSV row must be found exactly once.

Usage:
    python chunk_logs_for_ai.py                        # WATCH MODE ('input_files' folder)
    python chunk_logs_for_ai.py --once                 # process folder once, then exit
    python chunk_logs_for_ai.py -i alerts.csv          # single file
    python chunk_logs_for_ai.py -i alerts.csv -t 8000  # smaller chunks
    python chunk_logs_for_ai.py -i a.csv --category-by decoder.name
    python chunk_logs_for_ai.py -i a.csv --category-depth 3   # finer categories
    python chunk_logs_for_ai.py -i a.csv --lossless    # summarise nothing at all
    python chunk_logs_for_ai.py -i a.csv --summarize full_log  # merge harder
    python chunk_logs_for_ai.py -i a.csv --keep data.srcport   # never summarise it
    python chunk_logs_for_ai.py --verify chunked_logs/<run_folder>  # re-check an output
"""

import argparse
import csv
import glob
import json
import math
import os
import re
import shutil
import sys
import time
import traceback
from array import array
from collections import Counter, OrderedDict, defaultdict
from datetime import datetime
from functools import lru_cache

# Force UTF-8 for stdout/stderr (prevents UnicodeEncodeError on Windows terminals)
if sys.platform.startswith("win"):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass


# ──────────────────────────── CONFIGURATION ────────────────────────────

TOOL_VERSION = "2.0-dynamic"

DEFAULT_OUTPUT_DIR = "chunked_logs"
DEFAULT_MAX_TOKENS = 10000      # ~10K tokens per chunk (Claude Console sweet spot)
DEFAULT_CATEGORY_DEPTH = 2      # "syslog, sshd, authentication_failed" -> "syslog/sshd"
DEFAULT_MAX_CATEGORIES = 150    # beyond this the smallest categories are folded together

# Folder paths for watch mode (created automatically next to this script)
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
INPUT_FOLDER = os.path.join(SCRIPT_DIR, "input_files")
OUTPUT_FOLDER = os.path.join(SCRIPT_DIR, "chunked_logs")
PROCESSED_FOLDER = os.path.join(SCRIPT_DIR, "processed_files")
WATCH_INTERVAL = 3              # seconds between folder scans

# Cell values that mean "no value" in CSV exports
EMPTY_MARKERS = {"", "-", "N/A", "null", "None"}

# Columns that usually carry an alert taxonomy, most specific source first.
# These are only HINTS about WHERE a category may live - the categories
# themselves always come from the data. Matching is by column-name suffix.
# No hint present? A suitable column is discovered automatically.
TAXONOMY_HINTS = [
    "rule.groups", "rule.group", "event.category", "event.dataset",
    "event.module", "data_stream.dataset", "alert.category", "category",
    "sourcetype", "log_type", "logtype", "decoder.name", "location",
]

UNCATEGORIZED = "uncategorized"
MISC_CATEGORY = "misc (small categories)"

SAMPLE_PER_COLUMN = 200         # values sampled per column to detect its type
STATS_MAX_DISTINCT = 50000      # stop counting a column's values beyond this
STATS_MAX_CHARS = 2_000_000     # ... or beyond this many characters
KEY_SAMPLE_ROWS = 2000          # rows sampled per category to choose LOG keys
NEAR_UNIQUE = 0.9               # ">=90% distinct" = a per-occurrence field
MIN_ROWS_FOR_COUNTER = 8        # rows needed before a field is called a counter
MIN_CELLS_FOR_RECORD_ID = 50    # cells needed before a field is called a record id
MIN_ROWS_FOR_TIME_COPY = 10     # rows needed before a field is called a time copy
INLINE_ROWSPEC_MAX = 90         # longer row lists are abbreviated in chunks
SUMMARY_LIST_MAX = 12           # summaries list all values up to this many
FAMILY_OVERHEAD = 60            # cost model: chars for one LOG header
VARIANT_OVERHEAD = 30           # cost model: chars for one variant header

MANIFEST_NAME = "00_MANIFEST.txt"
STATS_NAME = "01_QUICK_STATS.txt"
INDEX_NAME = "02_ROW_INDEX.csv"
META_NAME = "manifest.json"

_MISSING = object()


# ──────────────────────────── SMALL HELPERS ────────────────────────────

_TOKEN_RE = re.compile(r"[A-Za-z]{1,6}|[0-9]{1,3}|[^\sA-Za-z0-9]")


def estimate_tokens(text: str) -> int:
    """Token estimate tuned for log data.

    'chars / 4' badly under-counts IPs, hashes, paths and numbers, so count
    word pieces, digit groups and punctuation marks instead (plus newlines).
    """
    return len(_TOKEN_RE.findall(text)) + text.count("\n")


def clean_value(val) -> str:
    """Canonical cell value: trimmed, line endings normalised, empties -> ''."""
    if not val:
        return ""
    if "\r" in val:
        val = val.replace("\r\n", "\n").replace("\r", "\n")
    val = val.strip()
    return "" if val in EMPTY_MARKERS else val


# Timestamp formats seen in Wazuh / Kibana / syslog / web-server exports
TS_FORMATS = [
    "%b %d, %Y @ %H:%M:%S.%f",      # Jun 5, 2026 @ 12:09:19.526  (Kibana)
    "%b %d, %Y @ %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S.%f%z",
    "%Y-%m-%dT%H:%M:%S%z",
    "%Y-%m-%d %H:%M:%S.%f",
    "%Y-%m-%d %H:%M:%S",
    "%Y/%m/%d %H:%M:%S",
    "%d/%b/%Y:%H:%M:%S %z",         # 05/Jun/2026:12:09:19 +0000 (access logs)
]
SYSLOG_FORMAT = "%Y %b %d %H:%M:%S"  # 'Jun  5 12:09:19' has no year: one is added
_TS_HINT_RE = re.compile(r"\d\s*[-/:@T]\s*\d")


@lru_cache(maxsize=200000)
def parse_ts(ts: str):
    """Parse a timestamp string to a naive UTC datetime, or None."""
    if len(ts) < 8 or not _TS_HINT_RE.search(ts):
        return None
    dt = None
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        for fmt in TS_FORMATS:
            try:
                dt = datetime.strptime(ts, fmt)
                break
            except ValueError:
                continue
    if dt is None:
        try:                        # fixed leap year, so 'Feb 29' parses too
            dt = datetime.strptime("2000 " + ts, SYSLOG_FORMAT)
        except ValueError:
            return None
    if dt.tzinfo is not None:
        dt = (dt - dt.utcoffset()).replace(tzinfo=None)
    return dt


def ts_key(ts: str):
    """Chronological sort key. Plain string comparison is WRONG for formats
    like 'Jun 10...' < 'Jun 9...'. Unparseable values sort after parsed ones."""
    dt = parse_ts(ts)
    if dt is not None:
        return (0, dt, "")
    return (1, datetime.min, ts)


def compress_rows(rows) -> str:
    """[1,2,3,7,9,10] -> '1-3,7,9-10'  (rows must be sorted ascending)."""
    out, start, prev = [], None, None
    for r in rows:
        if start is None:
            start = prev = r
        elif r == prev + 1:
            prev = r
        else:
            out.append(str(start) if start == prev else f"{start}-{prev}")
            start = prev = r
    if start is not None:
        out.append(str(start) if start == prev else f"{start}-{prev}")
    return ",".join(out)


def expand_rows(spec: str):
    """'1-3,7' -> 1, 2, 3, 7"""
    for part in spec.split(","):
        if not part:
            continue
        lo, _, hi = part.partition("-")
        yield from range(int(lo), int(hi or lo) + 1)


def slugify(text: str, max_len: int = 40) -> str:
    """File-name-safe version of a category label."""
    s = re.sub(r"[^A-Za-z0-9._]+", "-", text).strip("-.").lower()
    return s[:max_len].rstrip("-.") or "category"


def split_tags(value: str) -> list:
    """'ossec, syscheck' or '["ossec","syscheck"]' -> ['ossec', 'syscheck']"""
    v = value.strip()
    if v.startswith("[") and v.endswith("]"):
        v = v[1:-1]
    parts = (p.strip().strip("\"'").strip() for p in v.split(","))
    return [p for p in parts if p]


def first_line(text: str, limit: int = 100) -> str:
    line = text.split("\n", 1)[0]
    return line if len(line) <= limit else line[:limit] + "..."


# ──────────────────────────── CSV READING ──────────────────────────────

def set_csv_field_limit():
    """The csv module rejects cells over 128 KB by default; a huge full_log
    would crash the run. Raise the limit as far as the platform allows."""
    limit = sys.maxsize
    while True:
        try:
            csv.field_size_limit(limit)
            return
        except OverflowError:
            limit //= 10


def open_csv(path: str):
    # utf-8-sig tolerates a BOM; newline="" is required by the csv module for
    # embedded newlines; errors="replace" keeps a visible marker instead of
    # crashing on the odd invalid byte.
    return open(path, "r", encoding="utf-8-sig", errors="replace", newline="")


def detect_delimiter(path: str) -> str:
    """Pick the delimiter that splits the header line into the most fields."""
    with open_csv(path) as f:
        header_line = f.readline()
    best, best_n = ",", 0
    for delim in (",", ";", "\t", "|"):
        try:
            n = len(next(csv.reader([header_line], delimiter=delim)))
        except (csv.Error, StopIteration):
            n = 0
        if n > best_n:
            best, best_n = delim, n
    return best


def make_display_keys(headers: list, used: set = None) -> list:
    """Turn raw CSV headers into short, UNIQUE, parse-safe field names.

    '_source.rule.level' -> 'rule.level'. Unlike the old short_key() the
    'data.' part is kept, so '_source.id' and '_source.data.id' can no longer
    collide and overwrite each other. Duplicate headers get a '#2' suffix.
    """
    used = set() if used is None else used
    keys = []
    for idx, header in enumerate(headers):
        key = re.sub(r"\s+", " ", header or "").strip()
        if key.startswith("_source.") and len(key) > 8:
            key = key[8:]
        key = re.sub(r":\s+", ":", key)         # ': ' separates key from value
        if not key:
            key = f"column_{idx + 1}"
        if key[0] in "~[|#=":                   # reserved line markers
            key = "_" + key
        base, n = key, 2
        while key in used:
            key = f"{base}#{n}"
            n += 1
        used.add(key)
        keys.append(key)
    return keys


class CsvSource:
    """Streams a CSV as (row_number, {field: value}) with ONLY non-empty cells.

    Row numbers are CSV record numbers: 1 = first record after the header
    (so spreadsheet row = number + 1 when no cell contains a line break).
    """

    def __init__(self, path: str):
        self.path = path
        self.delimiter = detect_delimiter(path)
        self.raw_headers = []
        self.keys = []
        self._used = set()
        self.blank_records = 0
        self.total_rows = 0

    def _grow(self, width: int):
        """A record has more cells than the header: keep them under synthetic
        columns instead of throwing them away."""
        while len(self.keys) < width:
            self.raw_headers.append("")
            name = f"_extra_cell_{len(self.keys) + 1}"
            self.keys.extend(make_display_keys([name], self._used))

    def rows(self):
        self.blank_records = 0
        count = 0
        with open_csv(self.path) as f:
            reader = csv.reader(f, delimiter=self.delimiter)
            try:
                header = next(reader)
            except StopIteration:
                header = []
            self.raw_headers = list(header)
            self._used = set()
            self.keys = make_display_keys(header, self._used)
            for cells in reader:
                if not cells:               # completely blank line, not a record
                    self.blank_records += 1
                    continue
                if len(cells) > len(self.keys):
                    self._grow(len(cells))
                count += 1
                row = {}
                for key, cell in zip(self.keys, cells):
                    val = clean_value(cell)
                    if val:
                        row[key] = val
                yield count, row
        self.total_rows = count


# ──────────────────────────── COLUMN PROFILING ─────────────────────────

class Profile:
    """Per-column facts learned from the data (drives every dynamic decision)."""

    def __init__(self):
        self.count = Counter()              # field -> number of non-empty cells
        self.values = {}                    # field -> Counter(value), None = too many
        self.sample = defaultdict(list)     # field -> first N values seen
        self.unique = {}                    # id-named field -> value hashes, or
        self._chars = Counter()             #   None once a value has repeated

    def add(self, row: dict):
        for key, val in row.items():
            self.count[key] += 1
            hashes = self.unique.get(key, _MISSING)
            if hashes is _MISSING:
                hashes = self.unique[key] = set() if _ID_NAME_RE.search(key) else None
            if hashes is not None:
                h = hash(val)
                if h in hashes:
                    self.unique[key] = None     # repeats: not a per-record id
                else:
                    hashes.add(h)
            sample = self.sample[key]
            if len(sample) < SAMPLE_PER_COLUMN:
                sample.append(val)
            counter = self.values.get(key, _MISSING)
            if counter is None:
                continue
            if counter is _MISSING:
                counter = self.values[key] = Counter()
            if val in counter:
                counter[val] += 1
            else:
                counter[val] = 1
                self._chars[key] += len(val)
                if (len(counter) > STATS_MAX_DISTINCT
                        or self._chars[key] > STATS_MAX_CHARS):
                    self.values[key] = None     # high-cardinality: stop counting


_NUM_RE = re.compile(r"^-?\d+(?:\.\d+)?$")
_ID_NAME_RE = re.compile(
    r"(?:^|[._\-])(?:id|uuid|guid)$|[a-z0-9](?:ID|Id|UUID|Guid|GUID)$")


def classify_columns(profile: Profile) -> dict:
    """field -> 'num' | 'ts' | 'id' | 'text', decided from sampled values.

    Only num/ts/id fields may ever be summarised when rows are merged, and
    even then only if they turn out to be per-occurrence inside a LOG.
    """
    types = {}
    for key, sample in profile.sample.items():
        n = len(sample)
        if sum(1 for v in sample if _NUM_RE.match(v)) >= 0.95 * n:
            types[key] = "num"
        elif sum(1 for v in sample if parse_ts(v) is not None) >= 0.9 * n:
            types[key] = "ts"
        elif _ID_NAME_RE.search(key):
            types[key] = "id"
        else:
            types[key] = "text"
    return types


def pick_primary_timestamp(keys: list, types: dict, profile: Profile, total: int):
    """The event-time column: best-named timestamp column with good coverage."""
    candidates = [k for k in keys if types.get(k) == "ts"]
    if not candidates:
        return None

    def rank(key):
        low = key.lower()
        if profile.count[key] < 0.5 * total:
            name = 9
        elif low == "@timestamp":
            name = 0
        elif low == "timestamp":
            name = 1
        elif low.endswith("timestamp"):
            name = 2
        elif low.endswith("time"):
            name = 3
        else:
            name = 4
        return (name, -profile.count[key])

    return min(candidates, key=rank)


_MACHINE_ID_RE = re.compile(r"^[A-Za-z0-9_\-+/=.:{}]{6,}$")


def detect_noise_fields(source: CsvSource, rows: list, profile: Profile,
                        types: dict, primary_ts) -> dict:
    """Fields with no analytical value per occurrence -> {field: reason}.

    Deliberately conservative, because these are the only fields that get
    summarised when rows are merged:
      * record identifiers: an id-named column whose value never repeats in
        the whole file and looks machine-made (_id, eventRecordID, ...).
        'agent.id' or a user id repeat, so they never qualify;
      * copies of the event time: timestamp columns that sit at one constant
        offset from the event time in EVERY row (e.g. the same instant in
        another time zone). A single row that deviates - say a file mtime
        far from its alert time - keeps the column exact everywhere.
    """
    noise = {}
    for key, hashes in profile.unique.items():
        if hashes is None or profile.count[key] < MIN_CELLS_FOR_RECORD_ID:
            continue
        sample = profile.sample[key]
        machine = sum(1 for v in sample
                      if _MACHINE_ID_RE.match(v) and any(c.isdigit() for c in v))
        if machine >= 0.95 * len(sample):
            noise[key] = "record identifier (never repeats in the file)"
    if primary_ts:
        tracking = {k: [None, 0] for k in source.keys      # [offset, rows seen]
                    if k != primary_ts and types.get(k) == "ts"}
        for row in rows:
            if not tracking:
                break
            event = parse_ts(row.get(primary_ts, ""))
            if event is None:
                continue
            for key in list(tracking):
                other = row.get(key)
                if other is None:
                    continue
                stamp = parse_ts(other)
                state = tracking[key]
                offset = None if stamp is None else (stamp - event).total_seconds()
                if state[0] is None:
                    state[0] = offset
                if offset is None or abs(offset - state[0]) > 1.0:
                    del tracking[key]           # deviates: it carries information
                else:
                    state[1] += 1
        for key, (_, seen) in tracking.items():
            if seen >= MIN_ROWS_FOR_TIME_COPY:
                noise[key] = f"copy of the event time ({primary_ts}) in every row"
    return noise


def load_csv(path: str):
    """Read the whole CSV. Returns (source, rows, profile); rows[i] is the
    dict of non-empty fields of CSV record i+1."""
    source = CsvSource(path)
    rows, profile = [], Profile()
    for _, row in source.rows():
        rows.append(row)
        profile.add(row)
    return source, rows, profile


# ──────────────────────────── DYNAMIC CATEGORIES ───────────────────────
#
# A category is whatever the DATA says it is. For every row the first
# populated "signal" column wins:
#     rule.groups -> ... -> decoder.name -> location -> "uncategorized"
# A multi-value signal ("syslog, sshd, authentication_failed") is cut to its
# first N values (--category-depth), giving labels such as "syslog/sshd".
# New alert types therefore create new categories with no code change.

def is_listlike(sample: list) -> bool:
    """True if the column holds comma/JSON lists of short tags."""
    multi = [v for v in sample
             if "," in v or (v.startswith("[") and v.endswith("]"))]
    if not multi:
        return False
    return all(" " not in tag for v in multi[:50] for tag in split_tags(v))


def make_label(value: str, listlike: bool, depth: int) -> str:
    if listlike:
        value = "/".join(split_tags(value)[:depth])
    label = re.sub(r"\s+", " ", value).replace("|", "/").strip()
    return label[:80]


def resolve_columns(names: list, source: CsvSource):
    """Map user-supplied column names (short, raw or suffix) to field names.
    Returns (fields, None) or (None, first_unknown_name)."""
    fields = []
    for name in names:
        name = name.strip()
        if not name:
            continue
        if name in source.keys:
            fields.append(name)
        elif name in source.raw_headers:
            fields.append(source.keys[source.raw_headers.index(name)])
        else:
            low = name.lower()
            hits = [k for k in source.keys
                    if k.lower() == low or k.lower().endswith("." + low)]
            if not hits:
                return None, name
            fields.append(hits[0])
    return fields, None


def discover_category_column(source: CsvSource, profile: Profile,
                             types: dict, total: int):
    """No known taxonomy column? Pick the column that best partitions the
    data: well populated, few distinct short text values, highest entropy."""
    best, best_score = None, 0.0
    max_distinct = min(40, max(2, total // 5))
    for key in source.keys:
        counter = profile.values.get(key)
        if not counter or types.get(key) != "text":
            continue
        distinct = len(counter)
        covered = profile.count[key]
        if not 2 <= distinct <= max_distinct or covered < 0.6 * total:
            continue
        if sum(len(v) for v in counter) / distinct > 40:
            continue
        entropy = -sum((n / covered) * math.log2(n / covered)
                       for n in counter.values())
        score = (covered / total) * entropy
        if score > best_score:
            best, best_score = key, score
    return best


def build_category_plan(source: CsvSource, profile: Profile, types: dict,
                        total: int, category_by: list) -> dict:
    """Decide WHERE categories come from. Returns
    {'mode', 'columns', 'listlike', 'describe'} or {'error': ...}."""
    if category_by:
        columns, unknown = resolve_columns(category_by, source)
        if columns is None:
            return {"error": f"--category-by column not found: '{unknown}'"}
        mode = "user"
        describe = "column(s) chosen with --category-by: " + ", ".join(columns)
    else:
        columns = []
        for hint in TAXONOMY_HINTS:
            for key in source.keys:
                low = key.lower()
                if ((low == hint or low.endswith("." + hint))
                        and profile.count[key] > 0 and key not in columns):
                    columns.append(key)
        mode = "auto"
        if columns:
            describe = ("first populated of: " + " -> ".join(columns)
                        + " -> '" + UNCATEGORIZED + "'")
        else:
            found = discover_category_column(source, profile, types, total)
            if found:
                columns = [found]
                mode = "discovered"
                describe = (f"no known taxonomy column in this CSV; '{found}' "
                            f"was auto-selected as the best grouping column")
            else:
                describe = ("no usable grouping column found; all rows are "
                            "kept together in one category")
    listlike = {}
    for col in columns:
        hinted = mode == "auto"
        listlike[col] = hinted or is_listlike(profile.sample.get(col, []))
    return {"mode": mode, "columns": columns, "listlike": listlike,
            "describe": describe}


def categorize_rows(rows: list, plan: dict, depth: int, max_categories: int):
    """Give EVERY row a category label. Returns (labels, how, folded) where
    how[label] explains the derivation and folded = number of merged labels."""
    columns, listlike = plan["columns"], plan["listlike"]
    labels, how = [], {}
    for row in rows:
        label, reason = None, None
        if plan["mode"] == "user":
            parts = [make_label(row[c], listlike[c], depth) if c in row else ""
                     for c in columns]
            if any(parts):
                label = " + ".join(p or "(none)" for p in parts)
                reason = "value of " + " + ".join(columns)
        else:
            for pos, col in enumerate(columns):
                val = row.get(col)
                if not val:
                    continue
                piece = make_label(val, listlike[col], depth)
                if not piece:
                    continue
                if pos == 0:
                    label = piece
                    reason = (f"{col} (first {depth} value(s))"
                              if listlike[col] else col)
                else:
                    label = f"{col}={piece}"
                    reason = f"{col} (fallback: {columns[0]} is empty in these rows)"
                break
        if label is None:
            label = UNCATEGORIZED if columns else "all"
            reason = ("no category signal populated in these rows"
                      if columns else "no grouping column available")
        labels.append(label)
        if label not in how:
            how[label] = reason

    folded = 0
    counts = Counter(labels)
    if len(counts) > max_categories:
        keep = {label for label, _ in counts.most_common(max_categories - 1)}
        folded = len(counts) - len(keep)
        labels = [l if l in keep else MISC_CATEGORY for l in labels]
        how[MISC_CATEGORY] = (f"{folded} small categories folded together "
                              f"(raise --max-categories to keep them apart)")
    return labels, how, folded


# ──────────────────────────── FACTORING ROWS INTO LOGS ─────────────────
#
# Inside a category the rows are factored, losslessly, into "LOG" patterns:
#
#   LOG      = rows that agree on a set of key fields chosen from the data
#   const    = fields identical in every row of the LOG   (written once)
#   variant  = one distinct combination of the remaining fields, with the
#              CSV row numbers that carry it              (written once each)
#
# Which fields become the key only changes how compact the output is - never
# what it contains - so a poor guess can cost tokens but cannot lose data.

def partition_cost(sample: list, sizes: list, key: list) -> int:
    """Estimated output size (chars) if `sample` is grouped by `key`."""
    groups = defaultdict(list)
    for i, row in enumerate(sample):
        groups[tuple(row.get(c) for c in key)].append(i)
    cost = 0
    for idxs in groups.values():
        if len(idxs) == 1:
            cost += FAMILY_OVERHEAD + sizes[idxs[0]]
            continue
        const = dict(sample[idxs[0]])
        for i in idxs[1:]:
            row = sample[i]
            for k in [k for k, v in const.items() if row.get(k) != v]:
                del const[k]
            if not const:
                break
        const_size = sum(len(k) + len(v) + 4 for k, v in const.items())
        cost += FAMILY_OVERHEAD + const_size
        cost += sum(sizes[i] - const_size + VARIANT_OVERHEAD for i in idxs)
    return cost


def choose_family_key(sample: list, exclude: set) -> list:
    """Greedily pick the fields that define a LOG pattern for this category:
    try low-cardinality fields first and keep each one only if grouping by it
    makes the output smaller (i.e. it really identifies a repeating pattern)."""
    n = len(sample)
    if n < 2:
        return []
    cap = max(2, n // 2)
    seen, present = {}, Counter()
    for row in sample:
        for k, v in row.items():
            present[k] += 1
            values = seen.get(k, _MISSING)
            if values is None:
                continue
            if values is _MISSING:
                values = seen[k] = set()
            values.add(v)
            if len(values) > cap:
                seen[k] = None
    candidates = []
    for k, values in seen.items():
        if values is None or k in exclude:
            continue
        distinct = len(values) + (1 if present[k] < n else 0)   # absent = a value
        if 2 <= distinct <= cap:
            candidates.append((distinct, k))
    candidates.sort(key=lambda c: c[0])

    sizes = [sum(len(k) + len(v) + 4 for k, v in row.items()) for row in sample]
    key = []
    cost = partition_cost(sample, sizes, key)
    for _, k in candidates:
        new_cost = partition_cost(sample, sizes, key + [k])
        if new_cost < cost * 0.98:
            key.append(k)
            cost = new_cost
    return key


def find_counters(items: list, const: dict, types: dict, primary_ts, skip: set) -> set:
    """Numeric fields that just count upwards with the event time inside one
    LOG (rule.firedtimes, sequence numbers, epoch stamps). Needs enough rows
    to be sure: 8 values in rising order do not happen by chance."""
    if not primary_ts or len(items) < MIN_ROWS_FOR_COUNTER:
        return set()
    series = defaultdict(list)
    for _, row in items:
        when = row.get(primary_ts)
        if when is None:
            continue
        for k, v in row.items():
            if types.get(k) == "num" and k not in const and k not in skip:
                series[k].append((when, v))
    counters = set()
    for k, pairs in series.items():
        if len(pairs) < MIN_ROWS_FOR_COUNTER:
            continue
        if len({v for _, v in pairs}) < NEAR_UNIQUE * len(pairs):
            continue
        try:
            ordered = sorted((ts_key(when), float(v)) for when, v in pairs)
        except ValueError:
            continue
        rising = sum(1 for a, b in zip(ordered, ordered[1:]) if b[1] >= a[1])
        if rising >= 0.95 * (len(ordered) - 1):
            counters.add(k)
    return counters


def build_family(items: list, noise: set, types: dict, lossless: bool,
                 primary_ts, merge_time: bool = True) -> dict:
    """Turn rows that share the key values into one LOG.

    items = [(row_number, row_dict), ...] in file order.

    Compact mode summarises exactly two kinds of values, both marked "~":
      * NOISE fields - record ids, copies of the event time, counters and
        --summarize columns - are summarised once for the whole LOG;
      * the event time of rows that are otherwise identical becomes a range.
    Every other field is written out exactly, for every row.
    """
    const = dict(items[0][1])
    for _, row in items[1:]:
        if not const:
            break
        for k in [k for k, v in const.items() if row.get(k) != v]:
            del const[k]
    n = len(items)

    fam_noise, merge_ts = set(), None
    if not lossless and n > 1:
        fam_noise = {k for k in noise if k not in const}
        fam_noise |= find_counters(items, const, types, primary_ts, fam_noise)
        if merge_time and primary_ts and primary_ts not in const:
            merge_ts = primary_ts
    skip = fam_noise | ({merge_ts} if merge_ts else set())

    # Rows identical in every remaining field collapse into one variant.
    holders = OrderedDict()
    summ = {k: {} for k in fam_noise}           # field -> {value: occurrences}
    for row_number, row in items:
        ident = tuple((k, v) for k, v in row.items()
                      if k not in const and k not in skip)
        holder = holders.get(ident)
        if holder is None:
            holder = holders[ident] = {"rows": [], "fields": dict(ident),
                                       "times": {}}
        holder["rows"].append(row_number)
        if merge_ts:
            when = row.get(merge_ts)
            if when is not None:
                holder["times"][when] = holder["times"].get(when, 0) + 1
        for k in fam_noise:
            v = row.get(k)
            if v is not None:
                summ[k][v] = summ[k].get(v, 0) + 1
    summ = {k: seen for k, seen in summ.items() if seen}

    holders = list(holders.values())
    for holder in holders:
        times = holder.pop("times")
        holder["summ"] = {}
        t0 = t1 = const.get(primary_ts) if primary_ts else None
        if merge_ts and times:
            if len(times) == 1 and sum(times.values()) == len(holder["rows"]):
                t0 = t1 = holder["fields"][merge_ts] = next(iter(times))  # exact
            else:
                holder["summ"][merge_ts] = times
                t0, t1 = min(times, key=ts_key), max(times, key=ts_key)
        elif primary_ts in holder["fields"]:
            t0 = t1 = holder["fields"][primary_ts]
        holder["t0"], holder["t1"] = t0, t1

    flat = len(holders) == 1
    if flat:                    # one variant only: its fields are constants too
        const.update(holders[0]["fields"])
        holders[0]["fields"] = {}
    return {"const": const, "summ": summ, "holders": holders, "flat": flat,
            "rows": n}


def factor_category(items: list, noise: set, types: dict, lossless: bool,
                    primary_ts, merge_time: bool = True):
    """Factor one category. Returns (key_fields, families, shared_fields)."""
    n = len(items)
    step = max(1, -(-n // KEY_SAMPLE_ROWS))
    sample = [row for _, row in items[::step]]
    exclude = set(noise)
    if primary_ts and merge_time and not lossless:
        exclude.add(primary_ts)
    key = choose_family_key(sample, exclude)

    groups = OrderedDict()
    for item in items:
        row = item[1]
        groups.setdefault(tuple(row.get(c) for c in key), []).append(item)
    families = [build_family(group, noise, types, lossless, primary_ts, merge_time)
                for group in groups.values()]

    # Fields identical in EVERY log of the category move to the section header.
    shared = {}
    if len(families) >= 3:
        shared = dict(families[0]["const"])
        for fam in families[1:]:
            if not shared:
                break
            const = fam["const"]
            for k in [k for k, v in shared.items() if const.get(k) != v]:
                del shared[k]
        for fam in families:
            for k in shared:
                del fam["const"][k]
    return key, families, shared


# ──────────────────────────── RENDERING ────────────────────────────────
#
# The chunk format is line-oriented and unambiguous, so that the verifier
# can parse the files back and rebuild every source row:
#
#   #### CATEGORY C3: syslog/sshd | ... ####      section (category) header
#     field: value                                shared field (indent 2)
#   ## LOG L37 | x412 | 38 variants               log header
#     field: value                                log field    (indent 2)
#         | second line of a multi-line value     continuation (indent +4, "| ")
#     [v1] x12 | rows 1021-1030,1101,1200         variant header
#       ~@timestamp: 12 distinct values | a -> b  summary of merged rows
#       field: value                              variant field (indent 4)
#
# Field names never start with a marker character and never contain ": ",
# and every continuation line carries its prefix, so no cell content can be
# mistaken for structure.

LEGEND_COMMON = [
    "HOW TO READ THIS FILE:",
    '- "## LOG L<n> | x<count>" is one alert pattern standing for <count> rows of the source CSV.',
    "- Fields listed directly under a LOG are identical in all of its rows.",
    '- "[v<k>] x<count>" is a variant: the fields that differ between the rows of that LOG.',
    "  Full alert = SHARED FIELDS of its category + LOG fields + variant fields.",
    '- "rows" are CSV record numbers (1 = first record after the header), so every row is traceable.',
]
LEGEND_SUMMARY = [
    '- A line starting with "~" SUMMARISES a per-occurrence value across the rows it covers:',
    "  record ids, counters, copies of the event time, and the event time of identical rows.",
    "  Every other value is exact and complete - nothing is sampled or hidden.",
]
LEGEND_LOSSLESS = [
    "- LOSSLESS MODE: nothing is summarised; every field of every row is written out.",
]
LEGEND_TAIL = [
    '- Lines starting with "| " continue a multi-line value. Empty fields are omitted.',
    "- Read ALL chunks for the complete picture.",
]


def render_fields(fields: dict, indent: int, order: dict, cost: Counter = None) -> list:
    """'  key: value' lines in a stable order; multi-line values continue on
    '| ' lines so they can never collide with structural markers."""
    pad = " " * indent
    cont = " " * (indent + 4) + "| "
    lines = []
    for key, val in sorted(fields.items(), key=lambda kv: order.get(kv[0], 1 << 30)):
        if cost is not None:
            cost[key] += len(key) + len(val) + indent + 2
        if "\n" in val:
            head, *rest = val.split("\n")
            lines.append(f"{pad}{key}: {head}")
            lines.extend(cont + line for line in rest)
        else:
            lines.append(f"{pad}{key}: {val}")
    return lines


def render_summaries(summ: dict, nrows: int, indent: int, order: dict,
                     types: dict, list_all=()) -> list:
    """One '~field: ...' line per summarised field. Fields in `list_all`
    (event time, --summarize columns) also list their values when few."""
    pad = " " * indent
    lines = []
    for key in sorted(summ, key=lambda k: order.get(k, 1 << 30)):
        seen = summ[key]
        values = list(seen)
        line = f"{pad}~{key}: {len(values):,} distinct values"
        present = sum(seen.values())
        if present < nrows:
            line += f" (present in {present:,} of {nrows:,} rows)"
        kind = types.get(key)
        if kind == "ts":
            lo, hi = min(values, key=ts_key), max(values, key=ts_key)
            line += f" | {first_line(lo, 60)} -> {first_line(hi, 60)}"
        elif kind == "num":
            try:
                nums = sorted(values, key=float)
                line += f" | range {nums[0]} .. {nums[-1]}"
            except ValueError:
                pass
        if (key in list_all and len(values) <= SUMMARY_LIST_MAX
                and all("\n" not in v for v in values)
                and sum(map(len, values)) <= 240):
            line += " | all: " + "; ".join(values)
        elif kind not in ("ts", "num"):
            line += " | e.g. " + first_line(values[0])
        lines.append(line)
    return lines


def row_spec(rows: list) -> str:
    """Row numbers for a chunk line; very long lists are abbreviated there
    (the complete list always goes to the row index file)."""
    spec = compress_rows(rows)
    if len(spec) <= INLINE_ROWSPEC_MAX:
        return spec
    return f"{rows[0]}..{rows[-1]} ({len(rows):,} rows, full list in {INDEX_NAME})"


def render_variant(number: int, holder: dict, order: dict, types: dict,
                   cost: Counter, list_all=()) -> list:
    count = len(holder["rows"])
    lines = [f"  [v{number}] x{count} | rows {row_spec(holder['rows'])}"]
    lines += render_summaries(holder["summ"], count, 4, order, types, list_all)
    lines += render_fields(holder["fields"], 4, order, cost)
    return lines


def render_flat_log(fam: dict, order: dict, types: dict, cost: Counter,
                    list_all=()) -> list:
    """A LOG with a single variant: header, summaries, then all its fields."""
    holder = fam["holders"][0]
    count = len(holder["rows"])
    lines = [f"## LOG L{fam['id']} | x{count} | rows {row_spec(holder['rows'])}"]
    lines += render_summaries(holder["summ"], count, 2, order, types, list_all)
    lines += render_fields(fam["const"], 2, order, cost)
    lines += render_summaries(fam["summ"], count, 2, order, types, list_all)
    if len(lines) == 1:
        lines.append("# (no fields of its own: see SHARED FIELDS, or the row is empty)")
    return lines


def render_log_header(fam: dict, first_v: int, last_v: int) -> str:
    total_v = len(fam["holders"])
    line = f"## LOG L{fam['id']} | x{fam['rows']} | {total_v} variants"
    if first_v > 1 or last_v < total_v:
        line += f" | this chunk: v{first_v}-v{last_v}"
        if first_v > 1:
            line += " (continued from previous chunk)"
        if last_v < total_v:
            line += " (continues in next chunk)"
    return line


def render_section_header(cat: dict, continued: bool, order: dict) -> list:
    first_id, last_id = cat["families"][0]["id"], cat["families"][-1]["id"]
    head = (f"#### CATEGORY C{cat['id']}: {cat['label']} | {cat['rows']:,} rows"
            f" | logs L{first_id}-L{last_id}")
    if continued:
        head += " | CONTINUED from previous chunk"
    lines = [head + " ####", f"# Category derived from: {cat['how']}"]
    if cat["shared"]:
        lines.append("# SHARED FIELDS - true for EVERY log of this category "
                     "(not repeated below):")
        lines += render_fields(cat["shared"], 2, order)
    lines.append("")
    return lines


def render_chunk_header(num: int, total: int, filename: str, source_name: str,
                        chunk: dict, total_rows: int, cats_by_id: dict,
                        lossless: bool) -> list:
    names = ", ".join(f"{cats_by_id[c]['label']} (C{c})" for c in chunk["cats"])
    legend = (LEGEND_COMMON + (LEGEND_LOSSLESS if lossless else LEGEND_SUMMARY)
              + LEGEND_TAIL)
    return [
        f"=== CHUNK {num} of {total} | {filename} ===",
        f"Source: {source_name} | rows covered here: {chunk['rows']:,} of "
        f"{total_rows:,} | logs here: {chunk['logs']:,}",
        f"Time range: {chunk['t0'] or 'N/A'} -> {chunk['t1'] or 'N/A'}",
        f"Categories here: {names}",
    ] + legend + [""]


def render_chunk_footer(num: int, total: int, next_file: str) -> list:
    if next_file:
        return [f"=== END OF CHUNK {num} of {total} | NEXT: {next_file} ==="]
    return [f"=== END OF CHUNK {num} of {total} | THIS IS THE FINAL CHUNK ==="]


# ──────────────────────────── PACKING INTO CHUNKS ──────────────────────

class ChunkPacker:
    """Fills chunk after chunk up to the token budget.

    * Chunks are filled sequentially, so many small categories share a chunk
      instead of producing hundreds of tiny files.
    * A LOG is kept in one piece when it fits into an empty chunk; a LOG that
      is bigger than a whole chunk is split between variants, each part
      repeating the LOG's own fields so every chunk stays self-contained.
    * One single row bigger than the budget is written as an oversized chunk
      (flagged in the manifest) - it is NEVER truncated.
    """

    def __init__(self, max_tokens: int, source_name: str, order: dict,
                 types: dict, lossless: bool, list_all=()):
        self.order, self.types, self.list_all = order, types, set(list_all)
        self.cost = Counter()           # field -> characters written (for hints)
        dummy = {"rows": 10 ** 7, "logs": 10 ** 5, "cats": [],
                 "t0": "Jan 01, 2026 @ 00:00:00.000",
                 "t1": "Dec 31, 2026 @ 23:59:59.999"}
        name = "chunk_0000_some-category-name_and_12_more.txt"
        frame = render_chunk_header(9999, 9999, name, source_name, dummy,
                                    10 ** 8, {}, lossless)
        frame += render_chunk_footer(9999, 9999, name)
        self.budget = max(300, max_tokens - estimate_tokens("\n".join(frame)) - 40)
        self.chunks = []
        self._new()

    def _new(self):
        self.cur = {"lines": [], "tokens": 0, "cats": [], "index": [],
                    "oversized": False, "t0": None, "t1": None,
                    "log_ids": set(), "rows": 0}

    def flush(self):
        if self.cur["lines"]:
            self.cur["logs"] = len(self.cur.pop("log_ids"))
            self.chunks.append(self.cur)
        self._new()

    def _section_cost(self, cat: dict) -> int:
        """Tokens for (re)printing the category header in a chunk, plus its
        mention in the chunk header's 'Categories here' line."""
        if "sec_tokens" not in cat:
            text = "\n".join(render_section_header(cat, True, self.order))
            cat["sec_tokens"] = (estimate_tokens(text) + 2
                                 + estimate_tokens(f"{cat['label']} (C{cat['id']}), "))
        return cat["sec_tokens"]

    def _room(self, cat: dict) -> int:
        need = 0 if cat["id"] in self.cur["cats"] else self._section_cost(cat)
        return self.budget - self.cur["tokens"] - need

    def _emit(self, cat: dict, lines: list, tokens: int, fam: dict, picked: list):
        cur = self.cur
        if cat["id"] not in cur["cats"]:
            cur["lines"] += render_section_header(cat, cat.get("started", False),
                                                  self.order)
            cur["tokens"] += self._section_cost(cat)
            cur["cats"].append(cat["id"])
            cat["started"] = True
        cur["lines"] += lines
        cur["lines"].append("")
        cur["tokens"] += tokens + 1
        cur["log_ids"].add(fam["id"])
        for variant_no, holder in picked:
            cur["index"].append((fam["id"], variant_no, cat["id"], holder["rows"]))
            cur["rows"] += len(holder["rows"])
            t0, t1 = holder["t0"], holder["t1"]
            if t0 and (cur["t0"] is None or ts_key(t0) < ts_key(cur["t0"])):
                cur["t0"] = t0
            if t1 and (cur["t1"] is None or ts_key(t1) > ts_key(cur["t1"])):
                cur["t1"] = t1

    def add_family(self, cat: dict, fam: dict):
        if fam["flat"]:
            lines = render_flat_log(fam, self.order, self.types, self.cost,
                                    self.list_all)
            tokens = estimate_tokens("\n".join(lines)) + 1
            if tokens > self._room(cat) and self.cur["lines"]:
                self.flush()
            if tokens > self._room(cat):
                self.cur["oversized"] = True    # one row larger than a chunk
            self._emit(cat, lines, tokens, fam, [(0, fam["holders"][0])])
            return

        const_lines = render_fields(fam["const"], 2, self.order, self.cost)
        const_lines += render_summaries(fam["summ"], fam["rows"], 2, self.order,
                                        self.types, self.list_all)
        const_tokens = estimate_tokens("\n".join(const_lines)) + 45  # + header line
        blocks = []
        for number, holder in enumerate(fam["holders"], 1):
            lines = render_variant(number, holder, self.order, self.types,
                                   self.cost, self.list_all)
            blocks.append((lines, estimate_tokens("\n".join(lines)) + 1))
        total = const_tokens + sum(tokens for _, tokens in blocks)

        # Keep the LOG in one piece whenever it fits into an empty chunk.
        if (total > self._room(cat) and self.cur["lines"]
                and total <= self.budget - self._section_cost(cat)):
            self.flush()

        i, n = 0, len(blocks)
        while i < n:
            room = self._room(cat) - const_tokens
            j, used = i, 0
            while j < n and used + blocks[j][1] <= room:
                used += blocks[j][1]
                j += 1
            if j == i:
                if self.cur["lines"]:       # no room left here: start a new chunk
                    self.flush()
                    continue
                j, used = i + 1, blocks[i][1]   # one variant larger than a chunk
                self.cur["oversized"] = True
            lines = [render_log_header(fam, i + 1, j)] + const_lines
            for block_lines, _ in blocks[i:j]:
                lines += block_lines
            picked = [(k + 1, fam["holders"][k]) for k in range(i, j)]
            self._emit(cat, lines, const_tokens + used, fam, picked)
            i = j
            if i < n:
                self.flush()                # the LOG continues in the next chunk


# ──────────────────────────── WRITING OUTPUT FILES ─────────────────────

def write_lines(path: str, lines: list) -> str:
    """Write LF-terminated UTF-8 text (no newline translation, so the file
    reads back byte-for-byte the same on every platform)."""
    text = "\n".join(lines) + "\n"
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    return text


def write_chunk_files(output_dir: str, chunks: list, cats_by_id: dict,
                      source_name: str, total_rows: int, lossless: bool):
    """Name the chunks, add header/footer (totals are known now) and write."""
    total = len(chunks)
    width = max(3, len(str(total)))
    for number, chunk in enumerate(chunks, 1):
        first = slugify(cats_by_id[chunk["cats"][0]]["label"])
        extra = len(chunk["cats"]) - 1
        more = f"_and_{extra}_more" if extra else ""
        chunk["number"] = number
        chunk["file"] = f"chunk_{number:0{width}d}_{first}{more}.txt"
    for i, chunk in enumerate(chunks):
        next_file = chunks[i + 1]["file"] if i + 1 < total else ""
        lines = render_chunk_header(chunk["number"], total, chunk["file"],
                                    source_name, chunk, total_rows,
                                    cats_by_id, lossless)
        lines += chunk["lines"]
        lines += render_chunk_footer(chunk["number"], total, next_file)
        text = write_lines(os.path.join(output_dir, chunk["file"]), lines)
        chunk["tokens_est"] = estimate_tokens(text)
        chunk["lines"] = None                   # free memory


def write_row_index(output_dir: str, chunks: list):
    """02_ROW_INDEX.csv: which CSV rows every LOG / variant stands for.
    This is the complete, machine-readable proof of coverage."""
    path = os.path.join(output_dir, INDEX_NAME)
    with open(path, "w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["log_id", "variant", "chunk_file", "category_id",
                         "occurrences", "rows"])
        for chunk in chunks:
            for log_id, variant, cat_id, rows in chunk["index"]:
                writer.writerow([f"L{log_id}", variant, chunk["file"],
                                 f"C{cat_id}", len(rows), compress_rows(rows)])


def write_meta(output_dir: str, info: dict, source: CsvSource, cats: list,
               chunks: list, types: dict):
    """manifest.json: everything a program (or --verify) needs to know."""
    meta = {
        "tool_version": TOOL_VERSION,
        "generated_at": info["generated_at"],
        "source_file": os.path.abspath(source.path),
        "source_name": info["source_name"],
        "delimiter": source.delimiter,
        "total_rows": info["total_rows"],
        "blank_lines_skipped": source.blank_records,
        "options": info["options"],
        "primary_timestamp": info["primary_ts"],
        "noise_fields": info["noise"],
        "column_types": {k: t for k, t in types.items() if t != "text"},
        "columns": [{"csv_header": h, "field": k}
                    for h, k in zip(source.raw_headers, source.keys)],
        "category_plan": info["plan_describe"],
        "categories": [{
            "id": cat["id"], "label": cat["label"], "rows": cat["rows"],
            "logs": len(cat["families"]), "derived_from": cat["how"],
            "grouped_by": cat["key"], "chunks": cat["chunks"],
            "fields": cat["field_names"],
        } for cat in cats],
        "chunks": [{
            "number": c["number"], "file": c["file"],
            "tokens_est": c["tokens_est"], "logs": c["logs"], "rows": c["rows"],
            "categories": c["cats"], "time_start": c["t0"], "time_end": c["t1"],
            "oversized": c["oversized"],
        } for c in chunks],
        "totals": {"chunks": len(chunks), "logs": info["total_logs"],
                   "variants": info["total_holders"]},
    }
    with open(os.path.join(output_dir, META_NAME), "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=1, ensure_ascii=False)
    return meta


def write_manifest(output_dir: str, info: dict, cats: list, chunks: list):
    """00_MANIFEST.txt: the human/AI-readable index of the whole run."""
    out = [
        "=== CHUNK LOG MANIFEST (INDEX) ===",
        "Feed this file to the AI FIRST so it knows the full scope of the dataset.",
        "",
        f"Source file      : {info['source_name']}",
        f"Total CSV rows   : {info['total_rows']:,}  (each row is represented exactly once)",
        f"CSV columns      : {info['columns_total']} ({info['columns_used']} contain data"
        f" - every one of them is used)",
        f"Generated at     : {info['generated_at']}",
        f"Total chunks     : {len(chunks)}",
        f"LOG patterns     : {info['total_logs']:,} ({info['total_holders']:,} variants)",
        f"Categories       : {len(cats)} (discovered from the data, nothing predefined)",
        f"Event time field : {info['primary_ts'] or 'none detected'}",
        f"Time range       : {info['t0'] or 'N/A'} -> {info['t1'] or 'N/A'}",
    ]
    if info["options"]["lossless"]:
        out.append("Mode             : LOSSLESS (nothing summarised)")
    else:
        out.append('Mode             : compact (in merged rows only per-occurrence '
                   'fields are summarised, marked "~")')
    if not info["options"]["lossless"]:
        out += ["", "--- WHAT IS SUMMARISED (everything else is exact) ---", ""]
        if info["primary_ts"] and info["merge_time"]:
            out.append(f"  {info['primary_ts']}: for rows that are otherwise identical, "
                       f"the event times are given as a range")
        for field, reason in info["noise"].items():
            out.append(f"  {field}: {reason}")
        out += ["  numeric counters that only count up with time inside one LOG "
                "(detected per LOG)",
                "  Use --keep <field> to protect a field, or --lossless to summarise nothing."]
    out += ["", "--- HOW CATEGORIES WERE DERIVED ---", "",
            f"  {info['plan_describe']}"]
    if info["folded"]:
        out.append(f"  {info['folded']} small categories were folded into "
                   f"'{MISC_CATEGORY}'.")
    out += ["", "--- CATEGORY CATALOG ---", "",
            f"  {'ID':<6}{'Rows':>10}{'Logs':>8}  {'Chunks':<12} Category  <-  derived from"]
    for cat in cats:
        out.append(f"  C{cat['id']:<5}{cat['rows']:>10,}{len(cat['families']):>8,}  "
                   f"{compress_rows(cat['chunks']):<12} {cat['label']}  <-  {cat['how']}")
    out += ["", "--- CATEGORY-SPECIFIC FIELDS ---",
            "  (fields that set a category apart; fields common to most rows are not listed)", ""]
    for cat in cats:
        spec = cat["specific"]
        shown = ", ".join(spec[:10]) or "(only common fields)"
        if len(spec) > 10:
            shown += f", ... (+{len(spec) - 10} more)"
        out.append(f"  C{cat['id']} {cat['label']} [{len(cat['field_names'])} fields]: {shown}")
    out += ["", "--- CHUNK INDEX ---", "",
            f"  {'#':<5}{'Logs':>7}{'Rows':>9}{'~Tokens':>9}  Filename | categories | time range"]
    for c in chunks:
        flag = "  ** OVERSIZED: one log larger than the budget **" if c["oversized"] else ""
        cat_ids = ",".join(f"C{i}" for i in c["cats"])
        out.append(f"  {c['number']:<5}{c['logs']:>7,}{c['rows']:>9,}{c['tokens_est']:>9,}  "
                   f"{c['file']} | {cat_ids} | {c['t0'] or 'N/A'} -> {c['t1'] or 'N/A'}{flag}")
    out += ["", "--- HOW TO USE THESE CHUNKS WITH AI ---", "",
            "  1. Feed this MANIFEST first, then 01_QUICK_STATS.txt for the big picture.",
            "  2. Feed the chunk files in order, one by one or in small batches.",
            "  3. Every chunk is self-contained: it repeats the reading guide and the",
            "     shared fields of each category it contains.",
            '  4. "LOG L<n>" ids are unique across all chunks; "rows" point back to the',
            "     records of the source CSV (1 = first record after the header).",
            f"  5. {INDEX_NAME} lists the exact CSV rows behind every LOG/variant;",
            f"     {META_NAME} is the machine-readable version of this manifest.",
            "     (Those two files are for tools and audits - no need to feed them to the AI.)"]
    write_lines(os.path.join(output_dir, MANIFEST_NAME), out)


def write_quick_stats(output_dir: str, info: dict, cats: list, source: CsvSource,
                      profile: Profile, types: dict, cost: Counter):
    """01_QUICK_STATS.txt: aggregate numbers, built for whatever columns exist."""
    total = info["total_rows"]
    out = ["=== QUICK STATISTICS FOR AI ANALYSIS ===", "",
           f"Total rows: {total:,} | time range: {info['t0'] or 'N/A'} -> {info['t1'] or 'N/A'}",
           "", "-- Rows per category --"]
    biggest = max((cat["rows"] for cat in cats), default=1)
    for cat in sorted(cats, key=lambda c: -c["rows"]):
        bar = "#" * max(1, round(40 * cat["rows"] / biggest))
        out.append(f"  {cat['rows']:>9,}  {bar} {cat['label']}")

    # Fields worth a frequency table: populated, repeating, not event times.
    constants, tables = [], []
    for key in source.keys:
        counter = profile.values.get(key)
        if not counter or key == info["primary_ts"] or types.get(key) == "ts":
            continue
        if len(counter) == 1:
            constants.append(key)
        elif len(counter) <= 0.5 * profile.count[key]:
            tables.append(key)
    tables.sort(key=lambda k: -profile.count[k])

    out += ["", "-- Value distributions (fields selected automatically: populated and repeating) --"]
    for key in tables[:40]:
        counter = profile.values[key]
        out.append(f"  {key}  [{profile.count[key]:,} rows, {len(counter):,} distinct]")
        for val, n in counter.most_common(10):
            out.append(f"    {n:>8,}x | {first_line(val, 90)}")
    if len(tables) > 40:
        out.append(f"  ... {len(tables) - 40} more repeating fields not shown: "
                   + ", ".join(tables[40:80]))
    if constants:
        out += ["", "-- Fields with one single value in the whole file --"]
        for key in constants[:40]:
            val = next(iter(profile.values[key]))
            out.append(f"  {key} = {first_line(val, 80)}  [{profile.count[key]:,} rows]")

    spent = sum(cost.values()) or 1
    out += ["", "-- Where the output size goes (top fields) --"]
    for key, chars in cost.most_common(12):
        out.append(f"  {100 * chars / spent:>5.1f}%  {key}")
    if not info["options"]["lossless"]:
        out += ["  Tip: if a large free-text field above only repeats what the structured",
                "  fields already say, re-run with  --summarize <field>  to merge rows that",
                "  differ only in that field (it is then summarised and marked with '~')."]
    write_lines(os.path.join(output_dir, STATS_NAME), out)


# ──────────────────────────── READING CHUNKS BACK ──────────────────────

_CAT_RE = re.compile(r"^#### CATEGORY C(\d+): ")
_LOG_RE = re.compile(r"^## LOG L(\d+) \| x(\d+) \| (?:rows (.+)|\d+ variants.*)$")
_VAR_RE = re.compile(r"^  \[v(\d+)\] x(\d+) \| rows (.+)$")
_FULL_ROWS_RE = re.compile(r"^[\d,\-]+$")


def parse_chunk_text(text: str):
    """Parse one chunk file back into its row holders.

    Returns (records, problems). records[(log_id, variant)] = {
        'count': rows it stands for, 'rows_spec': inline row list (None if
        abbreviated), 'shared' / 'const' / 'fields': the three field layers,
        'summ': summarised field names, 'cat': category id }
    variant 0 = a LOG without variants. 'log_summ' holds the fields summarised
    for the whole LOG, 'summ' those summarised for one merged variant.
    """
    records, problems = {}, []
    shared = const = target = summ = last = log_summ = None
    target_indent = 2
    cat_id = log_id = None
    in_body = False

    def new_record(variant, count, spec, fields):
        key = (log_id, variant)
        if key in records:
            problems.append(f"LOG L{log_id} variant {variant} appears twice")
        rec = {"count": count, "shared": shared, "const": const, "fields": fields,
               "rows_spec": spec if _FULL_ROWS_RE.match(spec) else None,
               "summ": set(), "log_summ": log_summ, "cat": cat_id}
        records[key] = rec
        return rec["summ"]

    for lineno, line in enumerate(text.split("\n"), 1):
        if line.startswith("=== END OF CHUNK"):
            break
        match = _CAT_RE.match(line)
        if match:
            cat_id, shared, const = int(match.group(1)), {}, None
            target, target_indent, summ, last, in_body = shared, 2, None, None, True
            continue
        if not in_body:
            continue                        # chunk header / reading guide
        if last is not None and line.startswith(last[2]):
            last[0][last[1]] += "\n" + line[len(last[2]):]
            continue
        if last is not None and line == last[2].rstrip():
            last[0][last[1]] += "\n"        # empty continuation line
            continue
        if line == "":
            target = summ = last = None     # blank line closes the block
            continue
        if line.startswith("# "):
            continue                        # comment
        if line.startswith("## LOG L"):
            match = _LOG_RE.match(line)
            if not match:
                problems.append(f"line {lineno}: malformed LOG header")
                target = summ = last = None
                continue
            log_id, const, log_summ = int(match.group(1)), {}, set()
            target, target_indent, last, summ = const, 2, None, None
            if match.group(3) is not None:  # LOG without variants = its own holder
                new_record(0, int(match.group(2)), match.group(3), {})
            continue
        match = _VAR_RE.match(line)
        if match and const is not None and target is not None:
            fields = {}
            summ = new_record(int(match.group(1)), int(match.group(2)),
                              match.group(3), fields)
            target, target_indent, last = fields, 4, None
            continue
        if line.startswith("    ") and line[4:5] not in ("", " "):
            indent = 4
        elif line.startswith("  ") and line[2:3] not in ("", " "):
            indent = 2
        else:
            problems.append(f"line {lineno}: unexpected text")
            continue
        if target is None or indent != target_indent:
            problems.append(f"line {lineno}: field outside of a block")
            continue
        body = line[indent:]
        if body.startswith("~"):
            where = summ if indent == 4 else (None if target is shared else log_summ)
            if where is None:
                problems.append(f"line {lineno}: summary line outside of a LOG")
            else:
                where.add(body[1:].partition(": ")[0])
            last = None
            continue
        key, sep, val = body.partition(": ")
        if not sep or key in target:
            problems.append(f"line {lineno}: malformed or duplicate field")
            continue
        target[key] = val
        last = (target, key, " " * (indent + 4) + "| ")
    return records, problems


# ──────────────────────────── INTEGRITY VERIFICATION ───────────────────

def verify_output(output_dir: str, input_file: str = None) -> bool:
    """Prove, from the files ON DISK, that no log was lost.

    Nothing computed while writing is trusted: the chunk files, the row index
    and the source CSV are all read again and compared.

      CHECK 1  every chunk file exists, is complete, in sequence and parses
      CHECK 2  every CSV row number is owned by exactly one LOG/variant
      CHECK 3  row index and chunk files agree (counts, row lists, no orphans)
      CHECK 4  every row is rebuilt from its chunk and compared FIELD BY FIELD
               with the source CSV (only declared '~' summaries may differ)
      CHECK 5  token budget (warning only)
    """
    print(f"\n{'=' * 66}\n  INTEGRITY VERIFICATION (re-reading everything from disk)\n{'=' * 66}")
    errors, warnings = [], []

    def report(name, ok, detail):
        print(f"\n  [{name}] {detail}\n           >> {'PASSED' if ok else 'FAILED'}")

    try:
        with open(os.path.join(output_dir, META_NAME), "r", encoding="utf-8") as f:
            meta = json.load(f)
    except (OSError, ValueError) as e:
        print(f"  !! Cannot read {META_NAME}: {e}")
        return False
    total = meta["total_rows"]
    keys = [c["field"] for c in meta["columns"]]
    lossless = meta["options"]["lossless"]
    max_tokens = meta["options"]["max_tokens"]
    primary = meta["primary_timestamp"]
    summarizable = set(meta["noise_fields"]) | {primary} | {
        k for k, t in meta["column_types"].items() if t == "num"}   # counters
    src_path = input_file or meta["source_file"]

    # ── CHECK 1: chunk files ───────────────────────────────────────────
    before = len(errors)
    n_chunks = len(meta["chunks"])
    listed = [c["file"] for c in meta["chunks"]]
    on_disk = sorted(os.path.basename(p)
                     for p in glob.glob(os.path.join(output_dir, "chunk_*.txt")))
    if sorted(listed) != on_disk:
        odd = sorted(set(listed) ^ set(on_disk))
        errors.append(f"chunk files on disk differ from the manifest: {odd[:5]}")
    parsed = {}                     # (file, log_id, variant) -> record
    for pos, chunk in enumerate(meta["chunks"], 1):
        name = chunk["file"]
        try:
            with open(os.path.join(output_dir, name), "r", encoding="utf-8",
                      newline="") as f:
                text = f.read()
        except (OSError, UnicodeError) as e:
            errors.append(f"cannot read {name}: {e}")
            continue
        if not text.startswith(f"=== CHUNK {pos} of {n_chunks} |"):
            errors.append(f"{name}: wrong or missing chunk header")
        last_line = text.rstrip("\n").rsplit("\n", 1)[-1]
        if not last_line.startswith(f"=== END OF CHUNK {pos} of {n_chunks} |"):
            errors.append(f"{name}: end marker missing (file truncated?)")
        records, problems = parse_chunk_text(text)
        errors.extend(f"{name}: {p}" for p in problems[:5])
        for key, rec in records.items():
            parsed[(name,) + key] = rec
            used = rec["summ"] | rec["log_summ"]
            if used and (lossless or used - summarizable
                         or rec["summ"] - {primary}
                         or (rec["count"] == 1 and (rec["summ"] or key[1] == 0))):
                errors.append(f"{name}: LOG L{key[0]} has an illegal summary line "
                              f"{sorted(used)}")
            rec["skip"] = used if rec["count"] > 1 else rec["log_summ"]
        tokens = estimate_tokens(text)
        if tokens > max_tokens:
            why = ("a single log is larger than the budget (kept whole, never "
                   "truncated)" if chunk.get("oversized") else "over budget")
            warnings.append(f"{name}: ~{tokens:,} tokens (limit {max_tokens:,}) - {why}")
    report("CHECK 1", len(errors) == before,
           f"Chunk files: {len(on_disk)} on disk, {n_chunks} in manifest, "
           f"{len(parsed):,} row holders parsed")

    # ── CHECK 2 + 3: row coverage and index/chunk agreement ────────────
    before = len(errors)
    owner = array("l", [-1]) * (total + 1)      # row number -> index entry
    holders, duplicates, out_of_range, mismatches = [], 0, 0, []
    try:
        with open(os.path.join(output_dir, INDEX_NAME), "r", encoding="utf-8",
                  newline="") as f:
            reader = csv.reader(f)
            next(reader, None)
            for i, (log_id, variant, name, _cat, occ, spec) in enumerate(reader):
                rec = parsed.get((name, int(log_id[1:]), int(variant)))
                n = 0
                for r in expand_rows(spec):
                    n += 1
                    if not 1 <= r <= total:
                        out_of_range += 1
                    elif owner[r] != -1:
                        duplicates += 1
                    else:
                        owner[r] = i
                holders.append(rec)
                if rec is None:
                    mismatches.append(f"{log_id} v{variant}: in the index but not in {name}")
                    continue
                rec["indexed"] = True
                if rec["count"] != n or int(occ) != n:
                    mismatches.append(f"{log_id} v{variant}: chunk says x{rec['count']}, "
                                      f"index lists {n} rows")
                if rec["rows_spec"] is not None and rec["rows_spec"] != spec:
                    mismatches.append(f"{log_id} v{variant}: row list in chunk differs from index")
    except (OSError, ValueError) as e:
        errors.append(f"cannot read {INDEX_NAME}: {e}")
    missing = owner.count(-1) - 1               # slot 0 is unused
    if missing:
        first = [r for r in range(1, total + 1) if owner[r] == -1][:10]
        errors.append(f"{missing:,} CSV rows are in NO chunk (e.g. rows {first})")
    if duplicates:
        errors.append(f"{duplicates:,} CSV rows are listed more than once")
    if out_of_range:
        errors.append(f"{out_of_range:,} row numbers do not exist in the CSV")
    report("CHECK 2", len(errors) == before,
           f"Row coverage: {total - missing:,} of {total:,} CSV rows are owned by "
           f"exactly one LOG ({duplicates} duplicates, {missing} missing)")

    before = len(errors)
    orphans = [k for k, rec in parsed.items() if not rec.get("indexed")]
    if orphans:
        errors.append(f"{len(orphans):,} LOG/variant blocks on disk are not in the row index")
    if mismatches:
        errors.append(f"{len(mismatches):,} index/chunk mismatches, e.g. {mismatches[:3]}")
    disk_rows = sum(rec["count"] for rec in parsed.values())
    if disk_rows != total:
        errors.append(f"occurrence counts in the chunk files sum to {disk_rows:,}, "
                      f"but the CSV has {total:,} rows")
    report("CHECK 3", len(errors) == before,
           f"Index vs chunks: occurrence counts on disk sum to {disk_rows:,} "
           f"(CSV rows: {total:,}), {len(orphans)} orphan blocks")

    # ── CHECK 4: rebuild every row and compare it with the source CSV ──
    before = len(errors)
    row_no = values_ok = rows_ok = 0
    bad_rows = []
    try:
        with open_csv(src_path) as f:
            reader = csv.reader(f, delimiter=meta["delimiter"])
            header = next(reader, [])
            recorded = [c["csv_header"] for c in meta["columns"]]
            if list(header) != recorded[:len(header)]:
                errors.append("the CSV header differs from the one that was chunked")
            for cells in reader:
                if not cells:
                    continue
                row_no += 1
                if row_no > total or owner[row_no] < 0:
                    continue
                rec = holders[owner[row_no]]
                if rec is None:
                    continue
                problem = None
                if len(cells) > len(keys):
                    problem = "more cells than recorded columns"
                else:
                    skip = rec["skip"]
                    shared, const, fields = rec["shared"], rec["const"], rec["fields"]
                    matched = 0
                    for key, cell in zip(keys, cells):
                        val = clean_value(cell)
                        if not val or key in skip:
                            continue
                        if (fields.get(key) == val or const.get(key) == val
                                or shared.get(key) == val):
                            matched += 1
                        else:
                            problem = f"field '{key}' is missing or different"
                            break
                    if problem is None and matched != len(shared) + len(const) + len(fields):
                        problem = "the chunk shows a field this row does not have"
                if problem:
                    bad_rows.append(f"row {row_no}: {problem}")
                else:
                    rows_ok += 1
                    values_ok += matched
    except OSError as e:
        errors.append(f"cannot re-read the source CSV '{src_path}': {e}")
    if row_no != total:
        errors.append(f"the CSV has {row_no:,} rows now, but {total:,} were chunked")
    if bad_rows:
        errors.append(f"{len(bad_rows):,} rows do not match their chunk, e.g. {bad_rows[:5]}")
    report("CHECK 4", len(errors) == before,
           f"Field-by-field round trip: {rows_ok:,} of {total:,} rows rebuilt from the "
           f"chunks and matched ({values_ok:,} field values compared)")

    # ── CHECK 5: token budget (never a data-loss issue) ────────────────
    report("CHECK 5", True,
           f"Token budget {max_tokens:,}: {n_chunks - len(warnings)} of {n_chunks} "
           f"chunks within budget" + ("" if not warnings else " (see warnings)"))

    print(f"\n  {'=' * 60}")
    if errors:
        print(f"  !! VERIFICATION FAILED - {len(errors)} ERROR(S) FOUND !!")
        for i, err in enumerate(errors[:25], 1):
            print(f"  ERROR {i}: {err}")
        print("\n  !! OUTPUT IS NOT TRUSTWORTHY - DO NOT USE !!")
        return False
    print("  ALL CHECKS PASSED - ZERO DATA LOSS VERIFIED")
    print(f"  {'=' * 60}")
    print(f"    - {total:,} CSV rows, each found exactly once in the chunk files")
    print(f"    - {values_ok:,} field values compared against the source CSV")
    print(f"    - {len(parsed):,} LOG/variant blocks in {n_chunks} chunk files read back from disk")
    for w in warnings:
        print(f"    - WARNING: {w}")
    return True


# ──────────────────────────── PROCESS A SINGLE FILE ────────────────────

def prepare_output_dir(output_dir: str) -> bool:
    """Create a clean output directory WITHOUT destroying unrelated data.

    Only deletes an existing non-empty directory if it is recognizably a
    previous run of this tool (contains 00_MANIFEST.txt). Anything else is
    refused so a wrong --output can never wipe user files.
    """
    if os.path.exists(output_dir):
        entries = os.listdir(output_dir)
        if entries and not os.path.exists(os.path.join(output_dir, MANIFEST_NAME)):
            print(f"!! Error: output directory '{output_dir}' already exists and does")
            print(f"   not look like a previous chunk output (no {MANIFEST_NAME}).")
            print("   Refusing to delete it. Choose an empty/new --output directory.")
            return False
        shutil.rmtree(output_dir)
    os.makedirs(output_dir, exist_ok=True)
    return True


def process_file(input_file: str, output_dir: str, opts) -> bool:
    """Convert one CSV into verified AI-friendly chunks. True on success."""
    if not prepare_output_dir(output_dir):
        return False
    set_csv_field_limit()
    started = time.time()
    source_name = os.path.basename(input_file)

    print("=" * 66)
    print("  LARGE CSV --> AI-FRIENDLY CHUNK LOGS CONVERTER  (dynamic)")
    print(f"  Token limit: {opts.max_tokens:,} per chunk  |  mode: "
          f"{'LOSSLESS' if opts.lossless else 'compact'}")
    print("=" * 66)

    # ── Step 1: load the CSV and learn its shape ───────────────────────
    print(f"\n  Loading: {input_file}")
    print(f"   File size : {os.path.getsize(input_file) / (1024 * 1024):.1f} MB")
    source, rows, profile = load_csv(input_file)
    total = len(rows)
    if total == 0:
        print("!! Error: the CSV contains no data rows - nothing to convert.")
        return False
    types = classify_columns(profile)
    primary_ts = pick_primary_timestamp(source.keys, types, profile, total)
    used_columns = sum(1 for k in source.keys if profile.count[k])
    print(f"   Rows      : {total:,}")
    print(f"   Columns   : {len(source.keys)} in the CSV, {used_columns} contain data "
          f"(ALL of them are kept)")
    print(f"   Event time: {primary_ts or 'no timestamp column detected'}")
    if source.blank_records:
        print(f"   Note      : {source.blank_records} completely blank lines skipped")

    # Fields that may be summarised when rows are merged (none in lossless mode)
    noise, merge_time = {}, not opts.lossless
    if not opts.lossless:
        noise = detect_noise_fields(source, rows, profile, types, primary_ts)
        for option, names in (("--summarize", opts.summarize), ("--keep", opts.keep)):
            fields, unknown = resolve_columns(names, source)
            if fields is None:
                print(f"!! Error: {option} column not found: '{unknown}'")
                return False
            for field in fields:
                if option == "--keep":
                    noise.pop(field, None)
                    merge_time = merge_time and field != primary_ts
                elif field != primary_ts:
                    noise[field] = "chosen with --summarize"
        for field, reason in noise.items():
            print(f"   Summarised when rows merge: {field}  <- {reason}")

    # ── Step 2: discover the categories ────────────────────────────────
    plan = build_category_plan(source, profile, types, total, opts.category_by)
    if "error" in plan:
        print(f"!! Error: {plan['error']}")
        print("   Available columns: " + ", ".join(source.keys[:60]))
        return False
    labels, how, folded = categorize_rows(rows, plan, opts.category_depth,
                                          opts.max_categories)
    by_label = defaultdict(list)
    for i, label in enumerate(labels):
        by_label[label].append(i)
    if sum(len(v) for v in by_label.values()) != total:
        print("!! CRITICAL: rows lost during categorisation!")
        return False
    tail = (UNCATEGORIZED, MISC_CATEGORY)
    ordered = sorted(by_label, key=lambda l: (l in tail, l.lower(), l))
    print(f"\n  Categories: {len(ordered)} discovered from the data")
    print(f"   Source    : {plan['describe']}")

    # ── Step 3: factor every category into LOG patterns ────────────────
    order = {key: pos for pos, key in enumerate(source.keys)}
    if primary_ts:
        order[primary_ts] = -1                  # event time is printed first
    universal = {k for k in source.keys if profile.count[k] >= 0.5 * total}
    cats, next_id, total_holders = [], 1, 0
    for cat_id, label in enumerate(ordered, 1):
        idxs = by_label[label]
        items = [(i + 1, rows[i]) for i in idxs]
        field_count = Counter()
        for _, row in items:
            field_count.update(row.keys())
        key, families, shared = factor_category(items, set(noise), types,
                                                opts.lossless, primary_ts,
                                                merge_time)
        for fam in families:
            fam["id"] = next_id
            next_id += 1
            total_holders += len(fam["holders"])
        if sum(fam["rows"] for fam in families) != len(idxs):
            print(f"!! CRITICAL: row count mismatch while factoring '{label}'")
            return False
        names = [k for k, _ in field_count.most_common()]
        cats.append({"id": cat_id, "label": label, "rows": len(idxs),
                     "how": how[label], "key": key, "families": families,
                     "shared": shared, "field_names": names,
                     "specific": [k for k in names if k not in universal]})
        variants = sum(len(fam["holders"]) for fam in families)
        print(f"   C{cat_id:<4} {label:<34} {len(idxs):>8,} rows -> "
              f"{len(families):>6,} logs / {variants:>7,} variants")
        for i in idxs:
            rows[i] = None                      # free memory as we go
    total_logs = next_id - 1

    # ── Step 4: pack into token-aware chunks ───────────────────────────
    list_all = {k for k, why in noise.items() if why.startswith("chosen")}
    list_all.add(primary_ts)
    packer = ChunkPacker(opts.max_tokens, source_name, order, types,
                         opts.lossless, list_all)
    for cat in cats:
        for fam in cat["families"]:
            packer.add_family(cat, fam)
    packer.flush()
    chunks = packer.chunks
    cats_by_id = {cat["id"]: cat for cat in cats}

    # ── Step 5: write everything ───────────────────────────────────────
    write_chunk_files(output_dir, chunks, cats_by_id, source_name, total,
                      opts.lossless)
    for cat in cats:
        cat["chunks"] = [c["number"] for c in chunks if cat["id"] in c["cats"]]
    starts = [c["t0"] for c in chunks if c["t0"]]
    ends = [c["t1"] for c in chunks if c["t1"]]
    info = {
        "source_name": source_name, "total_rows": total,
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "columns_total": len(source.keys), "columns_used": used_columns,
        "primary_ts": primary_ts, "noise": noise, "merge_time": merge_time,
        "plan_describe": plan["describe"], "folded": folded,
        "total_logs": total_logs, "total_holders": total_holders,
        "t0": min(starts, key=ts_key) if starts else None,
        "t1": max(ends, key=ts_key) if ends else None,
        "options": {"max_tokens": opts.max_tokens, "lossless": opts.lossless,
                    "category_by": opts.category_by,
                    "category_depth": opts.category_depth,
                    "max_categories": opts.max_categories,
                    "summarize": opts.summarize, "keep": opts.keep},
    }
    write_row_index(output_dir, chunks)
    write_meta(output_dir, info, source, cats, chunks, types)
    write_manifest(output_dir, info, cats, chunks)
    write_quick_stats(output_dir, info, cats, source, profile, types, packer.cost)
    print(f"\n  Written: {len(chunks)} chunk files + {MANIFEST_NAME}, {STATS_NAME}, "
          f"{INDEX_NAME}, {META_NAME}")

    # ── Step 6: verify from disk ───────────────────────────────────────
    if not verify_output(output_dir, input_file):
        print("\n  !! ABORTING: integrity verification FAILED!")
        print(f"  !! The output in '{output_dir}' must not be used.")
        return False

    total_tokens = sum(c["tokens_est"] for c in chunks)
    print(f"\n{'=' * 66}\n  CONVERSION COMPLETE - ALL CHECKS PASSED\n{'=' * 66}")
    print(f"  Output directory : {os.path.abspath(output_dir)}")
    print(f"  Raw alerts (rows): {total:,}")
    print(f"  Categories       : {len(cats)}")
    print(f"  LOG patterns     : {total_logs:,} ({total_holders:,} variants)")
    print(f"  Chunks           : {len(chunks)} (~{total_tokens:,} tokens in total)")
    print(f"  Time taken       : {time.time() - started:.1f}s")
    print(f"\n  Feed {MANIFEST_NAME} to the AI first, then {STATS_NAME}, then the chunks:")
    for c in chunks[:40]:
        print(f"    - {c['file']:<52} {c['rows']:>7,} rows  ~{c['tokens_est']:,} tokens")
    if len(chunks) > 40:
        print(f"    ... and {len(chunks) - 40} more (see {MANIFEST_NAME})")
    print(f"\nProcess completed for file: {input_file}\n")
    return True


# ──────────────────────────── FOLDER WATCHER ────────────────────────────

def get_csv_files_in_folder(folder: str) -> list:
    """Sorted CSV paths in a folder (deduplicated: *.csv and *.CSV can match
    the same file on Windows)."""
    files = []
    for pattern in ("*.csv", "*.CSV"):
        files.extend(glob.glob(os.path.join(folder, pattern)))
    return sorted(set(files))


def watch_folder(opts, run_once: bool = False):
    """Watch the input folder; convert every CSV dropped into it and move the
    original to the processed folder."""
    for folder in (INPUT_FOLDER, OUTPUT_FOLDER, PROCESSED_FOLDER):
        os.makedirs(folder, exist_ok=True)

    print("\n" + "=" * 66)
    print("  DROP-AND-GO MODE ACTIVE")
    print("=" * 66)
    print("\n  How it works:")
    print(f"  1. Put your CSV file(s) into : {os.path.abspath(INPUT_FOLDER)}")
    print(f"  2. Chunks will appear in     : {os.path.abspath(OUTPUT_FOLDER)}")
    print(f"  3. Originals are moved to    : {os.path.abspath(PROCESSED_FOLDER)}")
    print(f"\n  Token limit per chunk: {opts.max_tokens:,}")
    print(f"  Watching every {WATCH_INTERVAL} seconds... (Press Ctrl+C to stop)")
    print("=" * 66 + "\n")

    files_processed = 0
    pending = {}        # path -> (size, mtime) from the previous scan
    skip_paths = set()  # files that failed to move; don't reprocess endlessly

    try:
        while True:
            csv_files = [p for p in get_csv_files_in_folder(INPUT_FOLDER)
                         if p not in skip_paths]

            # Only process a file once its size/mtime is unchanged between two
            # scans - otherwise a large CSV still being copied in would be
            # read half-written. (--once is a single scan: process at once.)
            ready_files, new_pending = [], {}
            for path in csv_files:
                try:
                    st = os.stat(path)
                except OSError:
                    continue                    # vanished or locked; retry later
                sig = (st.st_size, st.st_mtime)
                if run_once or pending.get(path) == sig:
                    ready_files.append(path)
                else:
                    new_pending[path] = sig
                    if path not in pending:
                        print(f"\n  Detected '{os.path.basename(path)}' - waiting "
                              f"for the copy to finish before processing...")
            pending = new_pending

            for csv_path in ready_files:
                filename = os.path.basename(csv_path)
                size_mb = os.path.getsize(csv_path) / (1024 * 1024)
                print(f"\n  NEW FILE DETECTED: {filename} ({size_mb:.1f} MB)\n")

                # One output subfolder per file, so runs never mix
                base_name, ext = os.path.splitext(filename)
                tag = datetime.now().strftime("%Y%m%d_%H%M%S")
                file_output_dir = os.path.join(OUTPUT_FOLDER, f"{base_name}_{tag}")

                try:                            # one broken file must not kill the watcher
                    success = process_file(csv_path, file_output_dir, opts)
                except Exception:
                    print(f"\n!! UNEXPECTED ERROR while processing '{filename}':")
                    traceback.print_exc()
                    success = False

                prefix = "" if success else "FAILED_"
                dest = os.path.join(PROCESSED_FOLDER, f"{prefix}{base_name}_{tag}{ext}")
                try:
                    shutil.move(csv_path, dest)
                    moved = True
                except OSError as e:
                    print(f"\n  Could not move '{filename}' to the processed folder: {e}")
                    print("   Leaving it in place; it will NOT be reprocessed this session.")
                    skip_paths.add(csv_path)
                    moved = False

                if success:
                    files_processed += 1
                    print(f"\n  DONE! '{filename}' processed successfully.")
                    print(f"   Chunks saved to  : {os.path.abspath(file_output_dir)}")
                    if moved:
                        print(f"   Original moved to: {dest}")
                    print(f"   Files processed this session: {files_processed}")
                else:
                    print(f"\n  FAILED to process '{filename}'."
                          + (f" Moved to: {dest}" if moved else ""))
                    print("   Check the output above for error details.")
                print("\n   Waiting for more files...\n")

            if run_once:
                if files_processed == 0 and not csv_files:
                    print("\n  No CSV files found in the input folder.")
                    print(f"   Put your CSV file(s) in: {os.path.abspath(INPUT_FOLDER)}")
                break
            time.sleep(WATCH_INTERVAL)

    except KeyboardInterrupt:
        print(f"\n\n  Stopped. Processed {files_processed} file(s) this session.")
        print(f"   Input folder  : {os.path.abspath(INPUT_FOLDER)}")
        print(f"   Output folder : {os.path.abspath(OUTPUT_FOLDER)}")
        print(f"   Processed     : {os.path.abspath(PROCESSED_FOLDER)}")
        sys.exit(0)


# ──────────────────────────── CLI ENTRY POINT ──────────────────────────

def split_list(text) -> list:
    return [p.strip() for p in (text or "").split(",") if p.strip()]


def main():
    parser = argparse.ArgumentParser(
        description="Convert large CSV alert datasets into AI-friendly chunk logs.\n"
                    "Categories, columns and grouping are discovered from the data.\n"
                    "DEFAULT: watch the 'input_files' folder - just drop a CSV in!",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--input", "-i", default=None,
                        help="Process a single CSV file directly (no folder watching)")
    parser.add_argument("--output", "-o", default=None,
                        help=f"Output directory (default: auto-named inside '{DEFAULT_OUTPUT_DIR}')")
    parser.add_argument("--max-tokens", "-t", type=int, default=DEFAULT_MAX_TOKENS,
                        help=f"Max tokens per chunk (default: {DEFAULT_MAX_TOKENS})")
    parser.add_argument("--once", action="store_true",
                        help="Folder mode: process the files currently present, then exit")
    parser.add_argument("--category-by", default=None, metavar="COLUMNS",
                        help="Column(s) to categorise by, comma-separated "
                             "(default: discovered automatically)")
    parser.add_argument("--category-depth", type=int, default=DEFAULT_CATEGORY_DEPTH,
                        help="How many values of a multi-value category column to use "
                             f"(default: {DEFAULT_CATEGORY_DEPTH}; 1 = broader, 3 = finer)")
    parser.add_argument("--max-categories", type=int, default=DEFAULT_MAX_CATEGORIES,
                        help="Fold the smallest categories together beyond this many "
                             f"(default: {DEFAULT_MAX_CATEGORIES})")
    parser.add_argument("--lossless", action="store_true",
                        help="Summarise nothing: every field of every row is written out")
    parser.add_argument("--summarize", default=None, metavar="COLUMNS",
                        help="Extra column(s) to treat as per-occurrence noise when "
                             "merging rows (e.g. full_log)")
    parser.add_argument("--keep", default=None, metavar="COLUMNS",
                        help="Column(s) that must never be summarised")
    parser.add_argument("--verify", default=None, metavar="OUTPUT_DIR",
                        help="Re-verify an existing output folder against its CSV "
                             "(use --input if the CSV has moved) and exit")
    args = parser.parse_args()

    if args.verify:
        set_csv_field_limit()
        sys.exit(0 if verify_output(args.verify, args.input) else 1)

    if args.max_tokens < 1000:
        parser.error("--max-tokens must be at least 1000")
    args.category_depth = max(1, args.category_depth)
    args.max_categories = max(2, args.max_categories)
    args.category_by = split_list(args.category_by)
    args.summarize = split_list(args.summarize)
    args.keep = split_list(args.keep)

    # ── MODE 1: direct single-file processing ──
    if args.input:
        if not os.path.exists(args.input):
            print(f"!! Error: File not found: {args.input}")
            sys.exit(1)
        if args.output:
            output_dir = args.output
        else:
            # Timestamped subfolder per run - never collides with (or deletes)
            # the results of previous runs
            base_name = os.path.splitext(os.path.basename(args.input))[0]
            tag = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_dir = os.path.join(DEFAULT_OUTPUT_DIR, f"{base_name}_{tag}")
        sys.exit(0 if process_file(args.input, output_dir, args) else 1)

    # ── MODE 2: folder watch mode (default) ──
    watch_folder(args, run_once=args.once)


if __name__ == "__main__":
    main()
