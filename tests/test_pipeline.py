import json

import numpy as np
import pytest

from src.explanation.certificate import build_certificate, verify_certificate
from src.graph.streaming import StreamingDetector
from src.ingestion.loaders import load_csv, load_lanl_auth, load_lanl_flows, load_lanl_redteam
from src.ingestion.synthetic import ATTACK_KINDS, HARD_NEGATIVE_KINDS, SyntheticEnterprise, generate_benchmark, generate_campaign
from src.matching.matcher import PatternMatcher
from src.matching.templates import template_library
from src.pipeline import RefineMatch
from src.robustness.certify import INF, certify
from src.sharing.fingerprint import canonical_hash, export_package, import_package
from src.templates_llm.generator import generate_template, pattern_from_llm_json

THR = 0.65


@pytest.fixture(scope="module")
def setup():
    ent = SyntheticEnterprise(seed=0)
    rm = RefineMatch(ent.roles, threshold=THR).fit_baseline(
        [w.events for w in generate_benchmark(10, 0, 0, seed=100, enterprise=ent)])
    test = generate_benchmark(0, 1, 1, seed=300, enterprise=ent)
    return ent, rm, test


def test_attacks_alert_lookalikes_do_not(setup):
    ent, rm, test = setup
    for w in test:
        s = rm.analyze_window(w.events, w.start, w.end).score
        if w.is_attack:
            assert s >= THR, w.kind
        else:
            assert s < THR, w.kind


def test_benign_contrast_is_what_suppresses_lookalikes(setup):
    ent, _, test = setup
    rm0 = RefineMatch(ent.roles, threshold=THR, use_benign=False, use_novelty=False)
    fp = [w.kind for w in test if not w.is_attack and rm0.analyze_window(w.events).score >= THR]
    assert len(fp) >= 3  # without contrast most look-alikes alert


def test_certificates_verify_and_detect_tampering(setup):
    ent, rm, test = setup
    for w in [w for w in test if w.is_attack]:
        rep = rm.analyze_window(w.events, w.start, w.end)
        d = rep.detections[0]
        m = PatternMatcher(rep.index)
        cert = build_certificate(d, m, rm.scorer, certify(d, m, rm.scorer, THR))
        assert verify_certificate(cert, rep.index, d.pattern)[0]
        cert.evidence[-1]["destination"] = "NOPE"
        assert not verify_certificate(cert, rep.index, d.pattern)[0]


def test_insertion_never_lowers_attack_similarity(setup):
    ent, rm, test = setup
    rng = np.random.default_rng(0)
    from src.robustness.attacks import insert_noise
    for w in [w for w in test if w.is_attack]:
        base = rm.analyze_window(w.events)
        d = base.detections[0]
        noisy = insert_noise(w.events, sorted(w.attack_nodes)[:1], ent.internal, 100, rng)
        d2 = next(x for x in rm.analyze_window(noisy).detections if x.pattern.name == d.pattern.name)
        assert d2.score.attack_similarity >= d.score.attack_similarity - 1e-9


def test_lateral_movement_is_deletion_immune(setup):
    ent, rm, test = setup
    w = next(w for w in test if w.kind == "lateral_movement")
    rep = rm.analyze_window(w.events)
    d = rep.detections[0]
    c = certify(d, PatternMatcher(rep.index), rm.scorer, THR)
    assert c.deletion_lower_bound == INF and c.insertion_lower_bound == INF


def test_campaign_links_stages():
    events, stages, ent = generate_campaign(seed=11)
    rm = RefineMatch(ent.roles, threshold=THR).fit_baseline(
        [w.events for w in generate_benchmark(6, 0, 0, seed=12, enterprise=ent)])
    camps = rm.campaigns(rm.analyze_stream(events))
    assert camps and len(camps[0].tactics) >= 3


def test_streaming_detector_alerts():
    events, stages, ent = generate_campaign(seed=11)
    rm = RefineMatch(ent.roles, threshold=THR)
    alerts = StreamingDetector(rm, check_every=50).run(events)
    assert {a.pattern for a in alerts} >= {"network_scan", "kerberoasting", "lateral_movement"}


def test_sharing_roundtrip_signature_and_anonymity(setup):
    ent, rm, test = setup
    w = next(w for w in test if w.kind == "lateral_movement")
    rep = rm.analyze_window(w.events)
    pkg = export_package(rep.detections[0], PatternMatcher(rep.index), b"k")
    text = json.dumps(pkg)
    assert not any(h in text for h in w.attack_nodes)  # no identifiers leak
    t = import_package(json.loads(text), b"k")
    assert t is not None and canonical_hash(t) == pkg["canonical_hash"]
    assert import_package(json.loads(text), b"wrong-key") is None


class _FakeBlock:
    def __init__(self, text):
        self.type, self.text = "text", text


class _FakeResp:
    def __init__(self, text):
        self.content, self.stop_reason = [_FakeBlock(text)], "end_turn"


class _FakeClient:
    """Stands in for anthropic.Anthropic(): first draft is broken, second is valid."""

    def __init__(self, drafts):
        self.drafts, self.calls = list(drafts), []
        self.beta = self
        self.messages = self

    def create(self, **kw):
        self.calls.append(kw)
        return _FakeResp(json.dumps(self.drafts.pop(0)))


def _draft(role="workstation", src_dst=("a", "b")):
    return {"name": "rdp_hop", "tactic": "lateral-movement", "techniques": ["T1021.001"], "description": "x",
            "max_span_seconds": 3600,
            "nodes": [{"id": "a", "roles": [], "not_roles": [], "location": "internal", "min_out_distinct": []},
                      {"id": "b", "roles": [role], "not_roles": [], "location": "internal", "min_out_distinct": []},
                      {"id": "c", "roles": [], "not_roles": [], "location": "internal", "min_out_distinct": []}],
            "edges": [{"src": src_dst[0], "dst": src_dst[1], "event_types": ["auth_remote"], "order": 1, "min_count": 1,
                       "min_bytes": 0, "periodic": False, "weight": 1, "essential": True},
                      {"src": "b", "dst": "c", "event_types": ["auth_remote"], "order": 2, "min_count": 1,
                       "min_bytes": 0, "periodic": False, "weight": 1, "essential": True}],
            "benign_lookalikes": ["admin_jump"]}


def test_llm_generator_validation_loop(setup):
    ent, _, _ = setup
    benign = [w.events for w in generate_benchmark(4, 0, 0, seed=55, enterprise=ent)]
    bad = _draft(src_dst=("a", "a"))          # self-loop -> rejected
    client = _FakeClient([bad, _draft()])
    res = generate_template("RDP lateral movement", ent.roles, benign, client=client)
    assert res.accepted and res.rounds == 2 and res.feedback[0]
    assert client.calls[0]["output_config"]["format"]["type"] == "json_schema"


def _write_lines(path, text, crlf=False):
    raw = text.replace("\r\n", "\n")
    if crlf:
        raw = raw.replace("\n", "\r\n")
    path.write_bytes(raw.encode("utf-8"))


def test_loaders(tmp_path):
    auth = tmp_path / "auth.txt"
    _write_lines(auth,
                 "1,U1@D,U1@D,C1,C2,NTLM,Network,LogOn,Success\n"
                 "2,U1@D,U1@D,C2,C3,Kerberos,Network,LogOn,Success\n"
                 "3,U1@D,U1@D,C2,C9,Kerberos,Network,TGS,Success\n"
                 "4,U1@D,U1@D,C2,C2,Kerberos,Network,LogOn,Success\n")
    rt = tmp_path / "redteam.txt"
    _write_lines(rt, "1,U1@D,C1,C2\n")
    evs = load_lanl_auth(str(auth), redteam=load_lanl_redteam(str(rt)))
    assert [e.event_type for e in evs] == ["auth_remote", "auth_remote", "kerberos_tgs"]
    assert evs[0].label == "attack:lateral_movement"
    flows = tmp_path / "flows.txt"
    _write_lines(flows, "5,1,C1,N1,C7,443,6,10,90000000\n6,1,C1,N2,C8,53,17,1,80\n")
    assert [e.event_type for e in load_lanl_flows(str(flows))] == ["http_upload", "dns"]
    csvp = tmp_path / "conn.csv"
    _write_lines(csvp, "ts,src,dst,dport,bytes\n10,a,b,445,100\n")
    e = load_csv(str(csvp), {"timestamp": "ts", "source": "src", "destination": "dst", "destination_port": "dport",
                             "bytes": "bytes"})[0]
    assert e.event_type == "smb_file"


def test_lanl_hourly_stream(tmp_path):
    from src.ingestion.loaders import stream_lanl_auth_windows
    auth = tmp_path / "auth.txt"
    auth.write_text("10,U@D,U@D,C1,C2,NTLM,Network,LogOn,Success\n"
                    "3700,U@D,U@D,C2,C3,NTLM,Network,LogOn,Success\n"
                    "7300,U@D,U@D,C3,C4,NTLM,Network,LogOn,Success\n"
                    "7400,U@D,U@D,C4,C4,NTLM,Network,LogOn,Success\n")
    out = list(stream_lanl_auth_windows(str(auth), 3600, keep=lambda w: w != 1, redteam={(7300, "C3", "C4")}))
    assert [w for w, _ in out] == [0, 2]
    assert out[1][1][0].label == "attack:lateral_movement" and len(out[1][1]) == 1


def test_loaders_crlf(tmp_path):
    auth = tmp_path / "auth_crlf.txt"
    _write_lines(auth,
                 "1,U1@D,U1@D,C1,C2,NTLM,Network,LogOn,Success\n"
                 "2,U1@D,U1@D,C2,C3,Kerberos,Network,LogOn,Success\n"
                 "3,U1@D,U1@D,C2,C9,Kerberos,Network,TGS,Success\n"
                 "4,U1@D,U1@D,C2,C2,Kerberos,Network,LogOn,Success\n", crlf=True)
    rt = tmp_path / "redteam_crlf.txt"
    _write_lines(rt, "1,U1@D,C1,C2\n", crlf=True)
    evs = load_lanl_auth(str(auth), redteam=load_lanl_redteam(str(rt)))
    assert [e.event_type for e in evs] == ["auth_remote", "auth_remote", "kerberos_tgs"]
    assert evs[0].label == "attack:lateral_movement"
    flows = tmp_path / "flows_crlf.txt"
    _write_lines(flows, "5,1,C1,N1,C7,443,6,10,90000000\n6,1,C1,N2,C8,53,17,1,80\n", crlf=True)
    assert [e.event_type for e in load_lanl_flows(str(flows))] == ["http_upload", "dns"]
    csvp = tmp_path / "conn_crlf.csv"
    _write_lines(csvp, "ts,src,dst,dport,bytes\n10,a,b,445,100\n", crlf=True)
    e = load_csv(str(csvp), {"timestamp": "ts", "source": "src", "destination": "dst", "destination_port": "dport",
                             "bytes": "bytes"})[0]
    assert e.event_type == "smb_file"


def test_report_utf8_roundtrip(tmp_path):
    from src.evaluation.experiments import _report

    cols = [f"recall:{k}" for k in ATTACK_KINDS] + [f"fpr:{k}" for k in HARD_NEGATIVE_KINDS] + ["fpr:plain_benign"]
    R = {
        "meta": {"seed": 0, "test_windows": 1, "attack_windows": 1, "threshold_refinematch": THR, "seconds": 1.0},
        "E1_detection": {"RefineMatch (full)": {"auc": 1.0, "ap": 1.0, "precision": 1.0, "recall": 1.0,
                                                "f1": 1.0, "fpr": 0.0, "ms_per_window": 1.0}},
        "E2_per_scenario": {"RefineMatch (full)": {c: 1.0 for c in cols}},
        "E3_stealth": {"0.0": {"RefineMatch (full)": 1.0}},
        "E4_robustness": {
            "certified_radius": {"lateral_movement": {"median": float("inf"), "min": float("inf"),
                                                      "frac_infinite": 1.0, "median_fixed_novelty": float("inf")}},
            "soundness_violations": 0, "soundness_checks": 1,
            "empirical_detection_rate": {"delete": {"0": 1.0}},
        },
        "E5_streaming": {"refinement_update": {"incremental_tcr_us": 10.0, "recompute_static_wl_us": 100.0,
                                               "speedup": 10.0, "events": 10},
                         "events_per_second": 100.0, "match_checks": 1,
                         "detection_latency_s": {"network_scan": 0.0}},
        "E6_campaign": {"0.0": {"max_single_window_score": 1.0, "campaign_score": 1.0,
                                "windows_alerting": 1, "tactics": ["discovery", "exfiltration"]}},
        "E7_explanations": {"verified": 1, "certificates": 1, "tamper_detected": 1,
                            "mean_evidence_events": 1.0, "examples": {}},
        "E8_sharing": {"lateral_movement": {"recall_at_B": 1.0, "fpr_at_B": 0.0,
                                            "privacy_all_ok": True, "signature_rejects_tampering": True}},
        "E9_individualization": {"1": {"score": 1.0, "lateral_exhaustive": True,
                                       "lateral_confidence": 1.0, "seconds": 0.01}},
    }
    rp = tmp_path / "report.md"
    _report(R, str(rp))
    text = rp.read_text(encoding="utf-8")
    assert "∞" in text and "→" in text and "µs/event" in text and "×10" in text


def test_certificate_distinguishes_parallel_edges():
    from src.core.models import ScoreResult, make_event
    from src.graph.builder import GraphIndex, build_temporal_graph
    from src.matching.pattern import EdgeSpec, NodeSpec, Pattern
    from src.scoring.contrastive import ContrastiveScorer, Detection

    p = Pattern(
        "parallel_test", "attack",
        {"a": NodeSpec(internal=True), "d": NodeSpec(internal=True)},
        [
            EdgeSpec("a", "d", {"http"}, order=1, weight=1.0, essential=True),
            EdgeSpec("a", "d", {"http"}, order=2, weight=1.0, essential=True),
        ],
    )
    roles = {"WS1": "workstation", "SRV1": "server"}
    evs = [make_event(10, "WS1", "SRV1", "http"), make_event(20, "WS1", "SRV1", "http")]
    ix = GraphIndex(build_temporal_graph(evs, roles))
    matcher = PatternMatcher(ix)
    res = matcher.match(p, relax=False)
    assert res.similarity == 1.0
    sr = ScoreResult(1.0, 1.0, 0.5, 1.0, 0.0, 0.9, "critical")
    det = Detection(p, res.embeddings[0], sr)
    scorer = ContrastiveScorer({"parallel_test": p}, use_benign=False)

    cert = build_certificate(det, matcher, scorer)
    ok, problems = verify_certificate(cert, ix, p)
    assert ok, problems

    # Removing one parallel edge's evidence must fail verification
    missing = build_certificate(det, matcher, scorer)
    missing.evidence = missing.evidence[:1]
    assert not verify_certificate(missing, ix, p)[0]

    # Duplicating the first edge's evidence instead of providing the second order's must fail
    dup = build_certificate(det, matcher, scorer)
    dup.evidence[1] = dict(dup.evidence[0])
    assert not verify_certificate(dup, ix, p)[0]
