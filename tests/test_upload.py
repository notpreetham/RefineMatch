"""Upload flow: automatic format detection / conversion, and analysis of a converted file."""

import gzip
import json
import os

import pytest

from src.evaluation.custom import make_sample_csv, parse_inventory, run_analysis
from src.ingestion.autoformat import convert, normalize_type

T = 1_700_000_000


def _rows(n=6):
    return [(T + i * 60, f"WS{i % 3}", f"SRV{i % 2}", "logon" if i % 2 else "4769") for i in range(n)]


def test_csv_with_unusual_names_and_iso_times():
    lines = ["EventTime,SourceIP,DestinationIP,EventID,Result"]
    lines += [f"2023-11-14T22:{i:02d}:00Z,10.0.0.{i % 3},10.0.1.{i % 2},4624,Success" for i in range(5)]
    lines += ["2023-11-14T22:59:00Z,10.0.0.1,10.0.1.1,4624,Failure"]
    c = convert("\n".join(lines).encode())
    assert c.mapping["timestamp"] == "EventTime" and c.mapping["source"] == "SourceIP"
    assert c.mapping["event_type"] == "EventID" and c.mapping["status"] == "Result"
    assert len(c.events) == 5 and {e.event_type for e in c.events} == {"auth_remote"}
    assert c.dropped == {"failed (status column)": 1}
    assert abs(c.events[0].ts - 1700000000) < 3600 * 24


def test_headerless_semicolon_millis_gz():
    body = "\n".join(f"{(t) * 1000};{s};{d};{ty}" for t, s, d, ty in _rows()).encode()
    c = convert(gzip.compress(body))
    assert "semicolon" in c.detected_format and len(c.events) == 6
    assert abs(c.events[0].ts - T) < 1 and {e.event_type for e in c.events} == {"auth_remote", "kerberos_tgs"}


def test_zeek_conn_log_uses_ports():
    text = "#separator \\x09\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\torig_bytes\n"
    text += "".join(f"{T + i}.5\tC{i}\t10.0.0.{i}\t5000{i}\t10.0.9.9\t{p}\ttcp\t-\n"
                    for i, p in enumerate([3389, 88, 53, 443]))
    c = convert(text.encode())
    assert c.detected_format == "Zeek log" and c.mapping["destination_port"] == "id.resp_p"
    assert [e.event_type for e in c.events] == ["auth_remote", "kerberos_tgs", "dns", "http"]


def test_json_lines_and_array():
    recs = [{"time": T + i, "src": "A", "dst": f"B{i}", "action": "ssh login"} for i in range(3)]
    for data in ("\n".join(json.dumps(r) for r in recs), json.dumps(recs)):
        c = convert(data.encode())
        assert len(c.events) == 3 and c.events[0].event_type == "auth_remote"


def test_lanl_auth_rows_are_recognised():
    text = "\n".join([f"{i},U1@DOM1,U1@DOM1,C{i},C{i + 1},NTLM,Network,LogOn,Success" for i in range(1, 6)]
                     + ["9,U1@DOM1,U1@DOM1,C1,C1,NTLM,Network,LogOn,Success"])
    c = convert(text.encode())
    assert c.detected_format == "LANL auth" and len(c.events) == 5


def test_columns_found_by_content_when_names_are_meaningless():
    lines = ["a,b,c,d"] + [f"{T + i},host-{i % 4}x,srv{i % 3},88" for i in range(20)]
    c = convert("\n".join(lines).encode())
    assert c.mapping["timestamp"] == "a" and {c.mapping["source"], c.mapping["destination"]} == {"b", "c"}


def test_override_and_missing_columns():
    lines = ["when,x,y"] + [f"{T + i},h{i},k{i}" for i in range(3)]
    c = convert("\n".join(lines).encode(), {"source": "y", "destination": "x"})
    assert c.events[0].source == "k0"
    with pytest.raises(ValueError):
        convert(b"foo,bar\n1,2\n3,4\n")


def test_normalize_type():
    assert normalize_type("RemoteInteractive") == "auth_remote"
    assert normalize_type("4768") == "kerberos_tgt"
    assert normalize_type(None, port=445) == "smb_file"
    assert normalize_type("https", nbytes=10_000_000) == "http_upload"
    assert normalize_type("weird") is None


def test_inventory_parsing():
    inv = parse_inventory(b"hostname,role\nDC01,Domain Controller\nJ1,jumphost\nX,toaster\n")
    assert inv == {"DC01": "dc", "J1": "jumphost"}


def test_end_to_end_on_the_example_file(tmp_path):
    p = make_sample_csv(str(tmp_path / "s.csv"))
    with open(p, "rb") as fh:
        conv = convert(fh.read())
    assert conv.mapping["label"] == "label"
    res = run_analysis(conv.events)
    s = res.summary()
    assert s["attack_windows"] == 3 and s["attack_windows_alerted"] >= 2
    assert all(r.start >= res.reports[0].start for r in res.reports)


def test_example_file_is_shipped():
    assert os.path.exists(os.path.join(os.path.dirname(__file__), "..", "examples", "sample_enterprise_logs.csv"))


def test_dashboard_upload_tab_runs_the_example():
    st_testing = pytest.importorskip("streamlit.testing.v1")
    app = os.path.join(os.path.dirname(__file__), "..", "app", "dashboard.py")
    at = st_testing.AppTest.from_file(app, default_timeout=180).run()
    assert not at.exception
    at.button(key="upload-example").click().run()
    assert not at.exception
    text = " ".join(m.value for m in at.markdown)
    assert "Automatic conversion" in text and "Labelled attack windows caught" in text
    assert "Independently verified" in text                                # certificate view works on uploads
