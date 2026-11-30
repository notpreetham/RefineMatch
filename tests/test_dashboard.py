"""Dashboard smoke test: every view renders from real artifacts without exceptions (headless)."""

import os

import pytest

st_testing = pytest.importorskip("streamlit.testing.v1")
APP = os.path.join(os.path.dirname(__file__), "..", "app", "dashboard.py")


def test_dashboard_renders_and_is_honest():
    at = st_testing.AppTest.from_file(APP, default_timeout=180).run()
    assert not at.exception
    at.sidebar.selectbox[0].select("lateral_movement").run()
    assert not at.exception
    text = " ".join(m.value for m in at.markdown)
    assert "Threat model" in text and "not</b> a guarantee" in text      # certificate scope is shown
    assert "attack search" in text and "benign search" in text            # completeness is shown
    if os.path.exists(os.path.join(os.path.dirname(APP), "..", "results", "lanl_sample", "results.json")):
        sample = "LANL-format synthetic sample"
        picker = next((r for r in at.radio if sample in r.options), None)
        if picker is not None:                                            # several result sets: pick the sample
            picker.set_value(sample).run()
            assert not at.exception
            text = " ".join(m.value for m in at.markdown)
        assert "not</b> real-world results" in text                       # sample is never passed off as real
