"""'Analyse your data' tab: upload any log file, convert it automatically, run RefineMatch on it.

Flow: upload -> automatic format detection and conversion (shown, downloadable, adjustable) -> the first
windows are learned as normal behaviour -> every later window is analysed -> alerts with the same
detection, certificate and robustness views as the synthetic tab.
"""

from __future__ import annotations

import hashlib
import os
from datetime import datetime, timezone

import pandas as pd
import streamlit as st

from ui import C, badge, card, esc, html, kpi, kpi_row, row, section

from src.evaluation.custom import parse_inventory, run_analysis
from src.ingestion.autoformat import FIELDS, REQUIRED, convert

EXAMPLE = os.path.join(os.path.dirname(__file__), "..", "examples", "sample_enterprise_logs.csv")
WINDOWS = {"5 minutes": 300, "15 minutes": 900, "30 minutes": 1800, "1 hour": 3600, "2 hours": 7200,
           "6 hours": 21600, "1 day": 86400}
PROFILES = {"Automatic": "auto", "Authentication logs (logon history)": "auth", "General (network + auth)": "general"}
FIELD_LABELS = {"timestamp": "Time *", "source": "Source host *", "destination": "Destination host *",
                "event_type": "Event type", "destination_port": "Destination port", "bytes": "Bytes",
                "protocol": "Protocol", "status": "Success / failure", "label": "Label (reporting only)"}
pretty = lambda name: name.replace("_", " ").replace("-", " ").capitalize()
fmt_dt = lambda ts: datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M")


@st.cache_data(show_spinner="Detecting the format and converting the file…", max_entries=4)
def _convert(data: bytes, overrides: tuple, max_rows: int):
    return convert(data, dict(overrides), max_rows or None)


def _source():
    """Return (name, bytes) of the file to analyse, from an upload or the bundled example."""
    c1, c2 = st.columns([2.2, 1], gap="medium")
    with c1:
        up = st.file_uploader("Upload a log file (CSV, TSV, Zeek, JSON, JSON Lines or LANL auth; .gz accepted)",
                              key="upload-file")
    with c2:
        html('<div class="rm-note" style="margin-top:28px">No file at hand?</div>')
        if st.button("Use the example file", key="upload-example", width="stretch"):
            st.session_state["upload-use-example"] = True
    if up is not None:
        st.session_state["upload-use-example"] = False
        return up.name, up.getvalue()
    if st.session_state.get("upload-use-example") and os.path.exists(EXAMPLE):
        with open(EXAMPLE, "rb") as fh:
            return "sample_enterprise_logs.csv (synthetic example)", fh.read()
    return None, None


def _conversion_view(name, conv):
    kept = len(conv.events)
    mapped = "".join(row(FIELD_LABELS[f].rstrip(" *"), esc(conv.mapping.get(f)) if conv.mapping.get(f)
                         else '<span class="rm-muted">—</span>') for f in FIELDS)
    notes = "".join(f'<div class="rm-note" style="margin-top:6px">{esc(n)}</div>' for n in conv.notes)
    drops = "".join(row(k, f"{v:,}") for k, v in conv.dropped.items()) or row("dropped rows", "0")
    left, right = st.columns([1, 1.2], gap="medium")
    with left:
        html(card("Automatic conversion", f'{row("file", esc(name))}{row("detected format", esc(conv.detected_format))}'
                  f'{row("rows read", f"{conv.rows_read:,}")}{row("events kept", f"{kept:,}")}'
                  f'<div style="margin-top:10px" class="rm-kpi-label">Column mapping</div>{mapped}'
                  f'<div style="margin-top:10px" class="rm-kpi-label">Dropped</div>{drops}{notes}',
                  badge("converted", "teal"), eyebrow="step 1 · format"))
    with right:
        with st.container(border=True):
            html('<div class="rm-eyebrow">Converted data (RefineMatch format)</div>'
                 '<div class="rm-muted" style="font-size:.85rem;margin-bottom:6px">first 200 rows; times in UTC</div>')
            prev = conv.table.head(200).copy()
            prev.insert(0, "time (UTC)", pd.to_datetime(prev.pop("timestamp"), unit="s", utc=True)
                        .dt.strftime("%Y-%m-%d %H:%M:%S"))
            st.dataframe(prev, hide_index=True, width="stretch", height=300)
            st.download_button("Download converted file (CSV)", conv.standard_csv(),
                               file_name=os.path.splitext(os.path.basename(name.split(" ")[0]))[0] + "_refinematch.csv",
                               mime="text/csv", key="upload-download")


def _mapping_editor(columns, mapping):
    with st.expander("Adjust column mapping (only if the automatic guess is wrong)"):
        opts = ["(none)"] + list(columns)
        cols = st.columns(3)
        new = {}
        for i, f in enumerate(FIELDS):
            cur = mapping.get(f)
            with cols[i % 3]:
                v = st.selectbox(FIELD_LABELS[f], opts, index=opts.index(cur) if cur in opts else 0,
                                 key=f"upload-map-{f}")
            new[f] = None if v == "(none)" else v
        if st.button("Apply mapping", key="upload-apply"):
            st.session_state["upload-overrides"] = tuple(sorted(new.items()))
            st.rerun()


def _settings(n_events):
    with st.expander("Analysis settings", expanded=False):
        c1, c2, c3, c4 = st.columns(4)
        with c1:
            wlabel = st.selectbox("Window length", list(WINDOWS), index=3, key="upload-window")
        with c2:
            train = st.number_input("Windows learned as normal (0 = automatic)", 0, 10_000, 0, key="upload-train")
        with c3:
            plabel = st.selectbox("Template profile", list(PROFILES), key="upload-profile")
        with c4:
            role = st.selectbox("Hosts with no role evidence", ["unknown", "workstation"], key="upload-role",
                                help="'unknown' is the safe choice for real data without an asset inventory.")
        inv = st.file_uploader("Optional asset inventory: CSV with host and role columns (e.g. dc, server, "
                               "jumphost, monitoring, admin_ws, workstation)", key="upload-inventory")
    inventory = parse_inventory(inv.getvalue()) if inv is not None else None
    return WINDOWS[wlabel], (int(train) or None), PROFILES[plabel], role, inventory


def _results(res, show_report, timeline_chart, thr):
    s = res.summary()
    section("Results", "step 3 · detections")
    cards = [kpi("Windows analysed", f"{s['test_windows']}", f"after {s['train_windows']} learned as normal"),
             kpi("Windows with alerts", f"{s['alert_windows']}", f"threshold {thr:.2f}",
                 C["error"] if s["alert_windows"] else C["success"]),
             kpi("Hosts in alerts", f"{s['alert_hosts']}", "distinct"),
             kpi("Template profile", "auth logs" if s["profile"] == "auth" else "general",
                 f"{len(res.roles):,} hosts seen while learning")]
    if res.has_labels:
        cards.append(kpi("Labelled attack windows caught", f"{s['attack_windows_alerted']}/{s['attack_windows']}",
                         f"false alarms in {s['clean_windows_alerted']}/{s['clean_windows']} clean windows",
                         C["blue"]))
    kpi_row(cards)
    if res.has_labels:
        html('<div class="rm-note" style="margin-bottom:12px">The label column was <b>not</b> used for detection, '
             'only to compare alerts with the labels afterwards.</div>')
    if not res.reports:
        return
    with st.container(border=True):
        html('<div class="rm-eyebrow">Window timeline</div><div class="rm-muted" style="font-size:.85rem">'
             'Dashed line: alert threshold</div>')
        st.altair_chart(timeline_chart(res.reports), width="stretch")
    rows = []
    for i, r in enumerate(res.reports):
        for d in r.alerts:
            hosts = d.related_nodes or d.nodes
            hit = bool(set(hosts) & res.labelled_hosts[i]) if res.has_labels else None
            rows.append({"window": f"W{i}", "start (UTC)": fmt_dt(r.start), "pattern": pretty(d.pattern.name),
                         "technique": ", ".join(d.pattern.techniques), "score": round(d.score.contrastive_score, 3),
                         "benign explanation": round(d.score.benign_similarity, 3), "hosts": ", ".join(hosts),
                         **({"touches labelled attack": "yes" if hit else "no"} if res.has_labels else {})})
    if rows:
        with st.container(border=True):
            html(f'<div class="rm-eyebrow">All alerts ({len(rows)})</div>')
            st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch", height=min(420, 38 + 35 * len(rows)))
    else:
        html('<div class="rm-note">No window crossed the alert threshold.</div>')
    default = res.alerting[0] if res.alerting else len(res.reports) - 1
    w = st.select_slider("Inspect window", options=list(range(len(res.reports))), value=default,
                         format_func=lambda i: f"W{i} · {fmt_dt(res.reports[i].start)}"
                         + (" · ALERT" if res.reports[i].alerts else ""), key="upload-window-pick")
    show_report(res.reports[w], f"upload-{w}", res.model)


def render(show_report, timeline_chart, thr):
    section("Analyse your own data", "upload · convert · detect")
    html('<div class="rm-note" style="margin-bottom:14px">Upload a log file in almost any layout. RefineMatch '
         'detects the format, converts it to its own event format, learns normal behaviour from the first '
         'windows (no labels needed) and then analyses every later window. Data stays on this machine.</div>')
    name, data = _source()
    if data is None:
        html(card("What can I upload?",
                  "<ul style='margin:0;padding-left:18px'>"
                  "<li>Any table of events with a time, a source host and a destination host: CSV, TSV, "
                  "semicolon- or pipe-separated, with or without a header.</li>"
                  "<li>Zeek logs (conn.log, kerberos.log ...), JSON and JSON Lines exports (e.g. from a SIEM).</li>"
                  "<li>Raw LANL <code>auth.txt</code> rows.</li>"
                  "<li>Optional columns improve results: event type (logon, Kerberos, DNS, SMB, HTTP, Windows event "
                  "ids), destination port, bytes, success/failure, and a label column used only for reporting.</li>"
                  "</ul>", eyebrow="formats"))
        return
    digest = hashlib.sha1(data).hexdigest()
    if st.session_state.get("upload-digest") != digest:                    # new file: forget old overrides
        st.session_state["upload-digest"] = digest
        st.session_state["upload-overrides"] = ()
    overrides = st.session_state.get("upload-overrides", ())
    max_rows = 2_000_000
    try:
        conv = _convert(data, overrides, max_rows)
    except Exception as exc:                                                # show, don't crash the dashboard
        html(f'<div class="rm-note" style="color:{C["error"]}">Could not convert this file: {esc(exc)}</div>')
        try:
            import io
            cols = list(pd.read_csv(io.BytesIO(data), nrows=5, sep=None, engine="python").columns)
        except Exception:
            cols = []
        if cols:
            _mapping_editor(cols, dict(overrides))
        return
    if conv.rows_read >= max_rows:
        html(f'<div class="rm-note" style="color:{C["warning"]}">Only the first {max_rows:,} rows are analysed in the '
             f'dashboard. Use <code>python -m src.evaluation.custom --file …</code> for larger files.</div>')
    _conversion_view(name, conv)
    _mapping_editor(conv.columns, conv.mapping)
    if not conv.events:
        html(f'<div class="rm-note" style="color:{C["error"]}">No usable events after conversion.</div>')
        return

    section("Analysis", "step 2 · learn normal, then detect")
    window, train, profile, role, inventory = _settings(len(conv.events))
    key = (digest, overrides, window, train, profile, role, thr, tuple(sorted((inventory or {}).items())))
    if st.session_state.get("upload-key") != key:
        bar = st.progress(0.0, text="Learning normal behaviour…")
        try:
            res = run_analysis(conv.events, window, train, profile, thr, role, inventory,
                               progress=lambda i, n: bar.progress(i / n, text=f"Analysing window {i} of {n}…"))
        except ValueError as exc:
            bar.empty()
            html(f'<div class="rm-note" style="color:{C["error"]}">{esc(exc)}</div>')
            return
        bar.empty()
        st.session_state["upload-key"], st.session_state["upload-result"] = key, res
    res = st.session_state["upload-result"]
    span = f"{fmt_dt(conv.table['timestamp'].iloc[0])} → {fmt_dt(conv.table['timestamp'].iloc[-1])} UTC"
    html(f'<div class="rm-note">Learned normal behaviour from the first {res.n_train_windows} window(s) '
         f'({res.n_train_events:,} events), then analysed {len(res.reports)} window(s). Data spans {esc(span)}.'
         + (f' Asset inventory: {len(inventory)} host roles.' if inventory else "") + '</div>')
    _results(res, show_report, timeline_chart, thr)
