"""Tests for the ARTEX pentest engine.

ARTEX itself is never contacted: the HTTP client is faked, so these tests are fast, deterministic
and need no running ARTEX server. They cover the task body, the untrusted-finding mapper, the
dismissed-finding filter, engine selection, the end-to-end run against a mocked API, the
awaiting-approval timeout, and ingestion into the ASM pipeline via ``run_pentest``.
"""

import asyncio

import pytest

from threatwatch.config import get_settings
from threatwatch.models import AsmFinding, AsmScan
from threatwatch.modules.asm import artex, pentest


# --------------------------------------------------------------------------- pure helpers

def test_build_task_pins_scope():
    t = pentest.parse_target("https://example.com")
    body = artex.build_task(t)
    assert "example.com" in body["description"]
    assert "ONLY these" in body["description"]
    assert "non-destructive" in body["description"].lower()
    assert "example.com" in body["goal"]
    assert body["name"].startswith("ThreatWatch pentest example.com")


def test_map_finding_shape():
    raw = {"vulnclass": "Reflected XSS", "name": "XSS in search", "severity": "high",
           "status": "confirmed", "summary": "user input reflected unescaped",
           "evidence": "GET /?q=<script>", "finding_id": "f-123"}
    m = artex.map_finding(raw)
    assert m["title"] == "XSS in search"
    assert m["severity"] == "high"
    assert m["category"] == "Reflected XSS"  # vulnclass drives owasp.map_category (-> A03)
    assert m["evidence"] == "GET /?q=<script>"
    assert m["check_id"] == "f-123"
    assert m["confidence"] == "confirmed"  # ARTEX "confirmed" -> not down-rated by the OWASP boundary
    # it must normalise cleanly through the existing OWASP boundary
    from threatwatch.modules.asm import owasp
    norm = owasp.to_finding(m, default_host="example.com")
    assert norm["category"] == "owasp-a03"
    assert norm["hostname"] == "example.com"


def test_map_finding_notes_nonconfirmed_status():
    m = artex.map_finding({"name": "Thing", "severity": "low", "status": "in_progress", "summary": "s"})
    assert "ARTEX status: in_progress" in m["description"]


def test_ingestable_skips_dismissed():
    assert artex.ingestable({"status": "confirmed"}) is True
    assert artex.ingestable({"status": "resolved"}) is True
    assert artex.ingestable({}) is True
    for bad in ("false_positive", "duplicate", "ignored"):
        assert artex.ingestable({"status": bad}) is False


def test_extract_findings_tolerates_wrappers():
    assert artex._extract_findings([{"a": 1}]) == [{"a": 1}]
    assert artex._extract_findings({"findings": [{"a": 1}]}) == [{"a": 1}]
    assert artex._extract_findings({"data": [{"a": 1}]}) == [{"a": 1}]
    assert artex._extract_findings({"nope": 1}) == []


# --------------------------------------------------------------------------- engine selection

def test_select_engine(monkeypatch):
    s = get_settings()
    monkeypatch.setattr(s, "pentest_engine", "claude")
    monkeypatch.setattr(s, "artex_url", "http://x:8787")
    assert pentest.select_engine(s) == "claude"

    monkeypatch.setattr(s, "pentest_engine", "artex")
    monkeypatch.setattr(s, "artex_url", None)
    assert pentest.select_engine(s) == "artex"  # explicit wins even if unconfigured

    monkeypatch.setattr(s, "pentest_engine", "auto")
    monkeypatch.setattr(s, "artex_url", None)
    assert pentest.select_engine(s) == "claude"
    monkeypatch.setattr(s, "artex_url", "http://x:8787")
    assert pentest.select_engine(s) == "artex"


# --------------------------------------------------------------------------- fake ARTEX API

class _Resp:
    def __init__(self, status_code=200, payload=None, text="", content_type="application/json"):
        self.status_code = status_code
        self._payload = payload
        self.text = text or ("" if payload is None else "json")
        self.content = b"x" if (payload is not None or text) else b""
        self.headers = {"content-type": content_type}

    def json(self):
        if self._payload is None:
            raise ValueError("no json")
        return self._payload


class _FakeClient:
    """Stands in for the httpx.AsyncClient returned by ``artex._client``."""

    def __init__(self, task_states, findings, report_text="# report"):
        self._task_states = list(task_states)  # statuses returned on each GET /api/tasks/{id}
        self._findings = findings
        self._report_text = report_text
        self.posted = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def post(self, url, json=None):
        self.posted.append((url, json))
        return _Resp(200, {"id": "42", "status": "created"})

    async def get(self, url):
        if url.endswith("/api/tasks/42"):
            status = self._task_states.pop(0) if len(self._task_states) > 1 else self._task_states[0]
            return _Resp(200, {"id": "42", "status": status})
        if "/api/exploration/findings" in url:
            return _Resp(200, self._findings)
        if "/api/report" in url:
            return _Resp(200, None, text=self._report_text, content_type="text/markdown")
        if url.endswith("/api/health"):
            return _Resp(200, {"status": "ok"})
        return _Resp(404, None, text="not found")


@pytest.fixture()
def artex_settings(monkeypatch):
    s = get_settings()
    monkeypatch.setattr(s, "artex_url", "http://artex.test:8787")
    monkeypatch.setattr(s, "artex_token", "tok")
    monkeypatch.setattr(s, "artex_poll_interval", 1)
    monkeypatch.setattr(s, "artex_timeout", 60)
    monkeypatch.setattr(s, "pentest_engine", "artex")
    # never actually sleep in _wait
    async def _no_sleep(_):
        return None
    monkeypatch.setattr(artex.asyncio, "sleep", _no_sleep)
    return s


def test_artex_run_end_to_end(tmp_path, artex_settings, monkeypatch):
    client = _FakeClient(
        task_states=["created", "running", "done"],
        findings=[
            {"vulnclass": "SQL Injection", "name": "SQLi in id", "severity": "critical",
             "status": "confirmed", "summary": "boolean-based", "evidence": "id=1 OR 1=1"},
            {"vulnclass": "noise", "name": "dup", "severity": "low", "status": "duplicate", "summary": "x"},
        ],
    )
    monkeypatch.setattr(artex, "_client", lambda settings: client)

    target = pentest.parse_target("https://example.com")
    res = asyncio.run(artex.run(target, tmp_path, artex_settings))

    assert client.posted[0][0].endswith("/api/tasks")
    assert len(res.findings) == 1  # the duplicate was filtered out
    assert res.findings[0]["severity"] == "critical"
    assert res.error is None
    assert (tmp_path / artex.RAW_FILE).exists()


def test_artex_run_awaiting_approval_times_out(tmp_path, artex_settings, monkeypatch):
    client = _FakeClient(task_states=["created"], findings=[])
    monkeypatch.setattr(artex, "_client", lambda settings: client)

    # make the deadline elapse immediately without real waiting, and without touching the real
    # ``time`` module that asyncio itself relies on: replace only artex's own ``time`` reference.
    import types

    state = {"t": 0.0}

    def _mono():
        state["t"] += 10_000.0
        return state["t"]

    monkeypatch.setattr(artex, "time", types.SimpleNamespace(monotonic=_mono))

    target = pentest.parse_target("https://example.com")
    with pytest.raises(artex.ArtexError) as e:
        asyncio.run(artex.run(target, tmp_path, artex_settings))
    assert "approval" in str(e.value).lower()


def test_artex_run_requires_url(tmp_path, monkeypatch):
    s = get_settings()
    monkeypatch.setattr(s, "artex_url", None)
    target = pentest.parse_target("https://example.com")
    with pytest.raises(artex.ArtexError):
        asyncio.run(artex.run(target, tmp_path, s))


# --------------------------------------------------------------------------- ingestion via run_pentest

def test_run_pentest_with_artex_engine_ingests(db, monkeypatch):
    s = get_settings()
    monkeypatch.setattr(s, "pentest_engine", "artex")
    monkeypatch.setattr(s, "artex_url", "http://artex.test:8787")

    async def _fake_run(target, out_dir, settings):
        return artex.ArtexResult(
            findings=[
                {"category": "SQL Injection", "title": "SQLi", "severity": "critical",
                 "description": "boolean", "evidence": "1 OR 1=1"},
                {"category": "misconfiguration", "title": "Directory listing", "severity": "low",
                 "description": "listing", "evidence": None},
            ],
            coverage={}, summary_text="artex done", transcript_path=str(out_dir / artex.RAW_FILE), error=None)

    monkeypatch.setattr(artex, "run", _fake_run)

    sid = pentest.create_pentest("https://example.com", authorized_by="cli", scope_ack=True)
    res = asyncio.run(pentest.run_pentest(sid))

    assert res["findings"] == 2
    scan = db.get(AsmScan, sid)
    assert scan.status == "done"
    assert scan.summary["engine"] == "artex"
    rows = db.query(AsmFinding).filter_by(scan_id=sid).all()
    assert {r.hostname for r in rows} == {"example.com"}
    assert {r.category for r in rows} == {"owasp-a03", "owasp-a05"}


def test_run_pentest_suppresses_false_positives(db, monkeypatch):
    """The ingest boundary drops dismissed/tentative/empty findings and records the count."""
    s = get_settings()
    monkeypatch.setattr(s, "pentest_engine", "claude")
    monkeypatch.setattr(s, "artex_url", None)

    async def _fake_agent(prompt, out_dir, settings):
        return pentest.AgentRun(
            findings=[
                {"owasp": "A03", "title": "SQLi", "severity": "critical", "confidence": "confirmed",
                 "evidence": "id=1 AND SLEEP(3)"},
                {"owasp": "A05", "title": "Missing HSTS header", "severity": "high", "evidence": "no hsts"},
                {"title": "possible issue", "confidence": "tentative"},   # dropped: tentative
                {"title": "known dupe", "status": "duplicate"},            # dropped: dismissed
                {"severity": "high"},                                       # dropped: empty
            ],
            coverage={"A03": {"status": "finding"}, "A05": {"status": "finding"}},
            summary_text="done", transcript_path=str(out_dir / "transcript.jsonl"), error=None)

    monkeypatch.setattr(pentest, "_run_agent", _fake_agent)

    sid = pentest.create_pentest("https://example.com", authorized_by="cli", scope_ack=True)
    res = asyncio.run(pentest.run_pentest(sid))

    assert res["findings"] == 2  # SQLi + HSTS kept; three noise entries dropped
    scan = db.get(AsmScan, sid)
    assert scan.summary["suppressed_findings"] == 3
    rows = db.query(AsmFinding).filter_by(scan_id=sid).all()
    by_title = {r.title: r for r in rows}
    sqli = next(r for r in rows if "SQL" in r.title)
    hsts = next(r for r in rows if "HSTS" in r.title)
    assert sqli.severity == "critical"          # evidenced + confirmed -> trusted
    assert hsts.severity == "medium"            # over-rated class capped down from the agent's "high"
    assert by_title  # sanity
