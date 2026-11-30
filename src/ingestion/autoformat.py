"""Turn an arbitrary uploaded log file into RefineMatch's event format, automatically.

What it recognises
------------------
* delimited text with or without a header (comma, tab, semicolon, pipe), optionally gzip-compressed;
* Zeek logs (``#fields`` header, tab-separated, ``-`` for empty);
* JSON (an array of objects) and JSON Lines;
* raw LANL ``auth.txt`` rows (no header, ``time,user@dom,user@dom,src,dst,...``).

How it converts
---------------
1. **Columns** are matched by name (``src``, ``id.orig_h``, ``SourceIP`` ...), and if a required one is not
   found, by content (a column of timestamps; the two host-like columns with the most distinct values).
2. **Timestamps** may be epoch seconds / milliseconds / microseconds / nanoseconds or date strings; all
   become UTC epoch seconds.
3. **Event types** are mapped onto the RefineMatch vocabulary (``auth_remote``, ``kerberos_tgs`` ...) from
   names (``logon``, ``RDP``, ``ssh``, ``TGS``), Windows event ids (4624, 4648, 4768, 4769), Zeek
   services, or, if there is no type column, the destination port.
4. Rows with no source or destination, self-loops, failed logons (when a status column says so) and
   unparseable times are dropped and counted.

Every decision is written to ``Conversion.notes`` so the analyst can see what was assumed, and any column
choice can be overridden. The detector never reads labels; a label column is only used for reporting.
"""

from __future__ import annotations

import csv
import gzip
import io
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional

import numpy as np
import pandas as pd

from src.core.config import EVENT_TYPES
from src.core.models import EventRecord
from src.ingestion.loaders import PORT_TYPES, UPLOAD_BYTES, _parse_auth_row

FIELDS = ("timestamp", "source", "destination", "event_type", "destination_port", "bytes", "protocol", "status",
          "label")
REQUIRED = ("timestamp", "source", "destination")
NAMES = {
    "timestamp": ("timestamp", "time", "ts", "datetime", "date", "start_time", "starttime", "@timestamp",
                  "eventtime", "event_time", "timecreated", "time_generated", "timegenerated", "stime", "start",
                  "flow_start", "first_seen"),
    "source": ("source", "src", "src_host", "source_host", "src_computer", "source_computer", "id.orig_h", "src_ip",
               "source_ip", "sourceip", "srcip", "src_addr", "sourceaddress", "client", "client_ip", "ipaddress",
               "workstationname", "orig_h", "saddr", "from", "computer_from"),
    "destination": ("destination", "dst", "dst_host", "destination_host", "dst_computer", "destination_computer",
                    "id.resp_h", "dst_ip", "destination_ip", "destinationip", "dstip", "dst_addr",
                    "destinationaddress", "dest", "dest_ip", "server", "server_ip", "computer", "computername",
                    "hostname", "resp_h", "daddr", "to", "target", "computer_to"),
    "event_type": ("event_type", "type", "etype", "event", "action", "service", "eventid", "event_id", "eventcode",
                   "event_code", "logontype", "logon_type", "auth_type", "category", "activity"),
    "destination_port": ("destination_port", "dst_port", "dport", "id.resp_p", "dstport", "destinationport",
                         "dest_port", "port", "resp_p"),
    "bytes": ("bytes", "orig_bytes", "total_bytes", "size", "bytes_out", "out_bytes", "sbytes", "tot_bytes",
              "totbytes", "orig_ip_bytes"),
    "protocol": ("protocol", "proto", "transport"),
    "status": ("status", "result", "outcome", "success", "success/failure", "auth_result", "logon_result"),
    "label": ("label", "labels", "class", "is_attack", "attack", "ground_truth", "malicious", "tag"),
}

# keyword -> event type, checked in order (first match wins)
TYPE_RULES = [
    (r"\b4768\b|\btgt\b|as[-_ ]?req|krbtgt", "kerberos_tgt"),
    (r"\b4769\b|\btgs\b|kerberos|krb", "kerberos_tgs"),
    (r"\b46(24|48)\b|\b4778\b|logon|log[-_ ]?in|rdp|remoteinteractive|remote[-_ ]?desktop|\bssh\b|winrm|psexec|"
     r"\bntlm\b|\bnetwork\b|newcredentials|\bauth|wmi", "auth_remote"),
    (r"ldap", "ldap"),
    (r"\bdns\b", "dns"),
    (r"smb|cifs|\bfile|share|5140|5145", "smb_file"),
    (r"upload|\bput\b|\bpost\b|exfil", "http_upload"),
    (r"http|https|\bweb|\bssl\b|\btls\b|\burl", "http"),
]
FAIL = re.compile(r"fail|deny|denied|reject|error|4625|false|^0$", re.I)


@dataclass
class Conversion:
    events: List[EventRecord]
    table: pd.DataFrame                       # the converted file, in RefineMatch's standard columns
    detected_format: str
    columns: List[str]                        # columns found in the uploaded file
    mapping: Dict[str, Optional[str]]         # field -> source column (None if absent)
    notes: List[str] = field(default_factory=list)
    dropped: Dict[str, int] = field(default_factory=dict)
    rows_read: int = 0

    def standard_csv(self) -> bytes:
        return self.table.to_csv(index=False).encode("utf-8")


# ----------------------------------------------------------------------------- reading

def _decode(data: bytes) -> str:
    if data[:2] == b"\x1f\x8b":
        data = gzip.decompress(data)
    for enc in ("utf-8-sig", "utf-16", "latin-1"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="replace")


def _is_lanl_auth(lines: List[str]) -> bool:
    rows = [l.split(",") for l in lines[:20] if l.strip()]
    return bool(rows) and all(len(r) >= 9 and r[0].strip().isdigit() and "@" in r[1] and "@" in r[2]
                              and r[8].strip() in ("Success", "Fail") for r in rows)


def _read_table(text: str, max_rows: Optional[int]) -> (pd.DataFrame, str):
    head = text[:200_000]
    stripped = head.lstrip()
    if stripped.startswith("["):
        df = pd.DataFrame(json.loads(text))
        return (df.head(max_rows) if max_rows else df), "JSON"
    if stripped.startswith("{"):
        df = pd.read_json(io.StringIO(text), lines=True, nrows=max_rows)
        return df, "JSON Lines"
    lines = head.splitlines()
    fields_line = next((l for l in lines if l.startswith("#fields")), None)
    if fields_line is not None:
        cols = fields_line.split("\t")[1:]
        sep = "\t"
        for l in lines:
            if l.startswith("#separator"):
                sep = l.split(" ", 1)[1].encode().decode("unicode_escape") if " " in l else "\t"
        df = pd.read_csv(io.StringIO(text), sep=sep, comment="#", header=None, names=cols, nrows=max_rows,
                         na_values=["-", "(empty)"], dtype=str, keep_default_na=True)
        return df, "Zeek log"
    sample = "\n".join(lines[:50])
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",\t;|")
        sep = dialect.delimiter
    except csv.Error:
        sep = ","
    try:
        has_header = csv.Sniffer().has_header(sample)
    except csv.Error:
        has_header = True
    first = next(csv.reader([lines[0]], delimiter=sep)) if lines else []
    if first and all(re.fullmatch(r"[A-Za-z_@.][\w .@/()-]*", c.strip() or "x") for c in first) \
            and not any(re.fullmatch(r"[\d.:]+", c.strip()) for c in first):
        has_header = True                                    # all-text first row: treat as a header
    df = pd.read_csv(io.StringIO(text), sep=sep, header=0 if has_header else None, nrows=max_rows, dtype=str,
                     skipinitialspace=True, na_values=["-", ""], keep_default_na=True)
    if not has_header:
        df.columns = [f"column_{i + 1}" for i in range(df.shape[1])]
    name = {",": "CSV", "\t": "tab-separated", ";": "semicolon-separated", "|": "pipe-separated"}[sep]
    return df, name + ("" if has_header else " (no header)")


# ----------------------------------------------------------------------------- column mapping

def _norm(c: str) -> str:
    return re.sub(r"[\s]+", "_", str(c).strip().lower())


def guess_by_name(columns: List[str]) -> Dict[str, Optional[str]]:
    low = {_norm(c): c for c in columns}
    out, used = {}, set()
    for f in FIELDS:
        hit = next((low[n] for n in NAMES[f] if n in low and low[n] not in used), None)
        out[f] = hit
        if hit is not None:
            used.add(hit)
    return out


def _to_epoch(s: pd.Series) -> pd.Series:
    """Parse a column of times into UTC epoch seconds (NaN where unparseable)."""
    num = pd.to_numeric(s, errors="coerce")
    if num.notna().mean() > 0.9:
        med = float(num.dropna().abs().median()) if num.notna().any() else 0.0
        div = 1e9 if med > 1e17 else 1e6 if med > 1e14 else 1e3 if med > 1e11 else 1.0
        return num / div
    dt = pd.to_datetime(s, errors="coerce", utc=True, format="mixed")
    out = pd.Series(np.nan, index=s.index, dtype=float)
    ok = dt.notna()
    out[ok] = (dt[ok] - pd.Timestamp(0, tz="UTC")).dt.total_seconds()
    return out


def _time_score(s: pd.Series) -> float:
    s = s.dropna().astype(str).head(200)
    if s.empty:
        return 0.0
    num = pd.to_numeric(s, errors="coerce")
    if num.notna().mean() > 0.9:
        if num.nunique() < 2:
            return 0.0                                      # a constant is not a clock
        mono = float((num.diff().dropna() >= 0).mean())
        epoch = float(((num.abs() > 1e8) & (num.abs() < 1e19)).mean())
        return (0.3 + 0.4 * mono) + 0.3 * epoch             # time columns are non-decreasing epoch values
    dt = pd.to_datetime(s, errors="coerce", utc=True, format="mixed")
    has_date = s.str.contains(r"\d{1,4}[-/:]\d{1,2}", regex=True).mean()
    return float(dt.notna().mean()) if has_date > 0.8 else 0.0


HOSTLIKE = re.compile(r"^(\d{1,3}(\.\d{1,3}){3}|[0-9a-f:]{6,}|[A-Za-z][\w.-]*\d[\w.-]*|[A-Za-z][\w-]*\.[\w.-]+|"
                      r"C\d+|[A-Z][A-Z0-9_-]{2,})$")


def _host_score(s: pd.Series) -> float:
    s = s.dropna().astype(str).head(500)
    if s.empty:
        return 0.0
    like = float(s.str.match(HOSTLIKE).mean())
    if pd.to_numeric(s, errors="coerce").notna().mean() > 0.9:
        return 0.0                                          # pure numbers are ports/bytes/ids, not hosts
    return like if s.nunique() >= 2 else 0.0


def complete_mapping(df: pd.DataFrame, mapping: Dict[str, Optional[str]], notes: List[str]) -> Dict[str, Optional[str]]:
    """Fill required fields that the name match did not find, by looking at column contents."""
    used = {c for c in mapping.values() if c}
    free = [c for c in df.columns if c not in used]
    if not mapping.get("timestamp"):
        scored = sorted(((_time_score(df[c]), c) for c in free), reverse=True)
        if scored and scored[0][0] >= 0.6:
            mapping["timestamp"] = scored[0][1]
            notes.append(f"time column guessed from its contents: '{scored[0][1]}'")
            free.remove(scored[0][1])
    for f in ("source", "destination"):
        if not mapping.get(f):
            scored = sorted(((_host_score(df[c]), -i, c) for i, c in enumerate(free)), reverse=True)
            if scored and scored[0][0] >= 0.5:
                mapping[f] = scored[0][2]
                notes.append(f"{f} column guessed from its contents: '{scored[0][2]}'")
                free.remove(scored[0][2])
    if not mapping.get("event_type"):
        def known(c):
            v = df[c].dropna().astype(str).head(500)
            return float(v.map(lambda x: normalize_type(x) is not None).mean()) if len(v) else 0.0
        scored = sorted(((known(c), c) for c in free if pd.to_numeric(df[c], errors="coerce").notna().mean() < 0.9
                         or df[c].dropna().astype(str).str.fullmatch(r"4[67]\d\d").mean() > 0.9), reverse=True)
        if scored and scored[0][0] >= 0.8:
            mapping["event_type"] = scored[0][1]
            notes.append(f"event-type column guessed from its contents: '{scored[0][1]}'")
    return mapping


# ----------------------------------------------------------------------------- value normalisation

def normalize_type(value, port=None, nbytes=None) -> Optional[str]:
    if value is not None and not (isinstance(value, float) and np.isnan(value)):
        v = str(value).strip().lower()
        if v in EVENT_TYPES:
            t = v
        else:
            t = next((et for rx, et in TYPE_RULES if re.search(rx, v)), None)
            if t is None and v.isdigit() and int(v) in PORT_TYPES:
                t = PORT_TYPES[int(v)]
        if t is not None:
            if t == "http" and nbytes is not None and nbytes >= UPLOAD_BYTES:
                return "http_upload"
            return t
    if port is not None:
        t = PORT_TYPES.get(int(port), "conn")
        return "http_upload" if t == "http" and nbytes is not None and nbytes >= UPLOAD_BYTES else t
    return None


def _num(s: pd.Series) -> pd.Series:
    return pd.to_numeric(s, errors="coerce")


def _label(v) -> Optional[str]:
    if v is None or (isinstance(v, float) and np.isnan(v)):
        return None
    s = str(v).strip()
    low = s.lower()
    if low in ("", "benign", "normal", "0", "false", "no", "none", "background", "-", "0.0"):
        return "benign"
    if low in ("1", "true", "yes", "malicious", "attack", "1.0", "red", "redteam"):
        return "attack"
    return s if low.startswith("attack") else f"attack:{s}"


# ----------------------------------------------------------------------------- entry point

def convert(data: bytes, overrides: Optional[Dict[str, Optional[str]]] = None,
            max_rows: Optional[int] = None) -> Conversion:
    """Detect the format of ``data`` and convert it to RefineMatch events (see module docstring)."""
    text = _decode(data)
    lines = text[:200_000].splitlines()
    notes: List[str] = []

    if _is_lanl_auth(lines):
        rows = text.splitlines()[:max_rows] if max_rows else text.splitlines()
        events, dropped = [], 0
        for r in rows:
            if not r.strip():
                continue
            e = _parse_auth_row(r.rstrip("\r").split(","))
            if e is None:
                dropped += 1
            else:
                events.append(e)
        events.sort(key=lambda e: e.ts)
        notes.append("recognised LANL auth.txt rows: kept successful computer-to-computer remote logons and "
                     "Kerberos tickets")
        table = pd.DataFrame({"timestamp": [e.ts for e in events], "source": [e.source for e in events],
                              "destination": [e.destination for e in events],
                              "event_type": [e.event_type for e in events]})
        return Conversion(events, table, "LANL auth", ["time", "src_user", "dst_user", "src_computer",
                                                        "dst_computer", "auth_type", "logon_type", "orientation",
                                                        "outcome"],
                          {"timestamp": "time", "source": "src_computer", "destination": "dst_computer",
                           "event_type": "auth_type/logon_type/orientation", "status": "outcome"},
                          notes, {"not a supported logon, self-logon or failure": dropped}, len(rows))

    df, fmt = _read_table(text, max_rows)
    df.columns = [str(c) for c in df.columns]
    mapping = guess_by_name(list(df.columns))
    for k, v in (overrides or {}).items():
        if k in FIELDS:
            mapping[k] = v or None
    mapping = complete_mapping(df, mapping, notes)
    missing = [f for f in REQUIRED if not mapping.get(f)]
    if missing:
        raise ValueError(f"could not find a column for: {', '.join(missing)}. Columns in the file: "
                         f"{', '.join(map(str, df.columns))}. Pick them under 'Adjust column mapping'.")

    n = len(df)
    dropped: Dict[str, int] = {}
    t = _to_epoch(df[mapping["timestamp"]])
    src = df[mapping["source"]].astype("string").str.strip()
    dst = df[mapping["destination"]].astype("string").str.strip()
    port = _num(df[mapping["destination_port"]]) if mapping.get("destination_port") else pd.Series(np.nan, index=df.index)
    nb = _num(df[mapping["bytes"]]) if mapping.get("bytes") else pd.Series(np.nan, index=df.index)

    keep = t.notna()
    dropped["unparseable time"] = int((~keep).sum())
    bad = keep & (src.isna() | dst.isna() | (src == "") | (dst == ""))
    dropped["missing source or destination"] = int(bad.sum())
    keep &= ~bad
    self_loop = keep & (src == dst)
    dropped["self-loop (source = destination)"] = int(self_loop.sum())
    keep &= ~self_loop
    if mapping.get("status"):
        failed = keep & df[mapping["status"]].astype(str).str.strip().str.match(FAIL)
        dropped["failed (status column)"] = int(failed.sum())
        keep &= ~failed

    tcol = mapping.get("event_type")
    raw_types = df[tcol] if tcol else pd.Series([None] * n, index=df.index)
    types = [normalize_type(v, None if np.isnan(p) else p, None if np.isnan(b) else b)
             for v, p, b in zip(raw_types, port, nb)]
    types = pd.Series(types, index=df.index)
    if tcol is None and not mapping.get("destination_port"):
        notes.append("no event-type or port column: every row is treated as a generic connection ('conn'); "
                     "most attack templates need typed events (e.g. logons), so expect few matches")
        types = types.fillna("conn")
    else:
        unknown = keep & types.isna()
        if int(unknown.sum()):
            vals = raw_types[unknown].astype(str).value_counts().head(5).index.tolist()
            notes.append(f"{int(unknown.sum()):,} rows with unrecognised event types (e.g. {', '.join(vals)}) "
                         f"treated as generic connections")
        types = types.fillna("conn")

    out = pd.DataFrame({"timestamp": t, "source": src, "destination": dst, "event_type": types})
    if mapping.get("destination_port"):
        out["destination_port"] = port
    if mapping.get("bytes"):
        out["bytes"] = nb
    if mapping.get("protocol"):
        out["protocol"] = df[mapping["protocol"]].astype("string")
    if mapping.get("label"):
        out["label"] = [_label(v) for v in df[mapping["label"]]]
    out = out[keep].sort_values("timestamp", kind="stable").reset_index(drop=True)

    events = []
    has = {c: c in out.columns for c in ("destination_port", "bytes", "protocol", "label")}
    for r in out.itertuples(index=False):
        dp = getattr(r, "destination_port") if has["destination_port"] else None
        b = getattr(r, "bytes") if has["bytes"] else None
        events.append(EventRecord(
            timestamp=datetime.fromtimestamp(float(r.timestamp), tz=timezone.utc), source=str(r.source),
            destination=str(r.destination), event_type=r.event_type,
            protocol=(str(r.protocol) if has["protocol"] and pd.notna(r.protocol) else None),
            destination_port=(int(dp) if dp is not None and not np.isnan(dp) else None),
            bytes=(int(b) if b is not None and not np.isnan(b) else None),
            label=(r.label if has["label"] else None)))
    dist = out["event_type"].value_counts().to_dict()
    notes.insert(0, f"read {n:,} rows as {fmt}; kept {len(out):,}")
    if dist:
        notes.append("event types after conversion: " + ", ".join(f"{k} {v:,}" for k, v in dist.items()))
    return Conversion(events, out, fmt, list(df.columns), mapping, notes,
                      {k: v for k, v in dropped.items() if v}, n)
