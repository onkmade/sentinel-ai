import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.main import app, parse_nmap_xml, parse_nuclei_jsonl, validate_target

client = TestClient(app)


def test_health_endpoint():
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_fastapi_serves_built_frontend():
    response = client.get("/")
    assert response.status_code == 200
    assert "Sentinel AI" in response.text


def test_nmap_parser_returns_open_ports_only():
    xml = """<?xml version="1.0"?>
    <nmaprun><host><address addr="203.0.113.8" addrtype="ipv4"/><ports>
      <port protocol="tcp" portid="80"><state state="open"/><service name="http" product="nginx"/></port>
      <port protocol="tcp" portid="22"><state state="closed"/></port>
    </ports></host></nmaprun>"""
    results = parse_nmap_xml(xml)
    assert len(results) == 1
    assert results[0]["port"] == "80"
    assert results[0]["service"] == "http"


def test_nuclei_parser_extracts_severity_and_remediation():
    results = parse_nuclei_jsonl(
        '{"template-id":"sample","info":{"name":"Sample issue","severity":"medium","remediation":"Upgrade."},"matched-at":"https://example.com"}'
    )
    assert results[0]["title"] == "Sample issue"
    assert results[0]["severity"] == "medium"
    assert results[0]["remediation"] == "Upgrade."


@pytest.mark.parametrize("target", ["localhost", "127.0.0.1", "10.0.0.1", "example.com/path"])
def test_rejects_non_public_or_invalid_targets(target):
    with pytest.raises(HTTPException):
        validate_target(target)


def test_accepts_domain_label():
    assert validate_target("Example.com.") == "example.com"


def test_analysis_requires_authorization():
    response = client.post("/api/analyze", json={
        "target": "example.com",
        "report_type": "nmap",
        "report": "<nmaprun/>",
        "authorized": False,
    })
    assert response.status_code == 403


def test_preview_parses_findings_without_calling_ai(monkeypatch):
    import app.main as main

    async def fail_if_called(*_args, **_kwargs):
        raise AssertionError("Preview must not call the AI provider.")

    monkeypatch.setattr(main, "explain_findings", fail_if_called)
    response = client.post("/api/parse", json={
        "target": "example.com",
        "report_type": "nuclei",
        "report": '{"template-id":"sample-exposure","info":{"name":"Sample exposure","severity":"low"},"matched-at":"https://example.com"}',
        "authorized": True,
    })
    assert response.status_code == 200
    assert response.json()["findings"][0]["title"] == "Sample exposure"
    assert "explanation" not in response.json()


def test_analysis_reports_missing_ai_configuration(monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    response = client.post("/api/analyze", json={
        "target": "example.com",
        "report_type": "nmap",
        "report": '<nmaprun><host><ports><port protocol="tcp" portid="443"><state state="open"/></port></ports></host></nmaprun>',
        "authorized": True,
    })
    assert response.status_code == 503
    assert "OPENAI_API_KEY" in response.json()["detail"]


def test_analysis_explains_provider_rate_limit(monkeypatch):
    import asyncio
    import httpx
    import app.main as main

    class RateLimitedClient:
        def __init__(self, **_kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            return None

        async def post(self, *_args, **_kwargs):
            return httpx.Response(
                429,
                request=httpx.Request("POST", "https://api.openai.com/v1/chat/completions"),
            )

    monkeypatch.setenv("OPENAI_API_KEY", "test-key")
    monkeypatch.setattr(main.httpx, "AsyncClient", RateLimitedClient)

    with pytest.raises(HTTPException) as error:
        asyncio.run(main.analyze(main.AnalysisRequest(
            target="example.com",
            report_type="nmap",
            report='<nmaprun><host><ports><port protocol="tcp" portid="443"><state state="open"/></port></ports></host></nmaprun>',
            authorized=True,
        )))
    assert error.value.status_code == 502
    assert "rate limit or account quota" in error.value.detail
