"""Unit tests for ``DicomWebClient``: the safe-mode gate, auth wiring and the
per-method request shape.

The request-shape tests drive the real ``httpx.Client`` through an
``httpx.MockTransport`` (the same hermetic pattern as ``test_discover``): no
socket is opened, but the real auth flow, header assembly and base-URL join
still run, so the asserted request is the one that would actually go on the
wire. This locks the DICOMweb media types, the CORS-preflight header shape, and
the rule that reads never carry an ``Origin`` header unless one is requested.
"""
from __future__ import annotations

import base64

import httpx
import pytest

from wadoscope.target import parse_web_target
from wadoscope.web import client as client_mod
from wadoscope.web.client import (
    DICOM_MULTIPART_ACCEPT,
    JSON_ACCEPT,
    DicomWebClient,
    SafeModeError,
)


def _target():
    return parse_web_target("https://pacs.example.org/dicom-web")


def _capture_requests(monkeypatch) -> list[httpx.Request]:
    """Route the client module's ``httpx.Client`` through a ``MockTransport``.

    Returns a list that each dispatched request is appended to. Only the
    transport is swapped — the real ``DicomWebClient.__init__`` (headers, auth,
    base_url) and httpx's send/auth flow still run.
    """
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={})

    real_client = client_mod.httpx.Client

    def fake_client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)

    monkeypatch.setattr(client_mod.httpx, "Client", fake_client)
    return seen


# ── safe-mode gate ─────────────────────────────────────────────────────────
def test_safe_mode_blocks_stow():
    with DicomWebClient(_target(), safe_mode=True) as c:
        with pytest.raises(SafeModeError):
            c.post_multipart("/studies", b"x", "multipart/related")


def test_unsafe_allows_attempt(monkeypatch):
    # with safe_mode off, _guard_write must NOT raise (we stop before real I/O)
    c = DicomWebClient(_target(), safe_mode=False)
    try:
        c._guard_write("STOW-RS store")   # should not raise
    finally:
        c.close()


# ── auth wiring ────────────────────────────────────────────────────────────
def test_bearer_header_set():
    t = parse_web_target("https://h/dicom-web", token="tok123")
    with DicomWebClient(t) as c:
        assert c._c.headers.get("Authorization") == "Bearer tok123"


def test_basic_auth_sends_preemptive_authorization(monkeypatch):
    # username/password → auth="basic"; httpx must attach the Basic header to
    # the very first request (no 401 challenge round-trip).
    seen = _capture_requests(monkeypatch)
    t = parse_web_target("https://h/dicom-web", username="user", password="pass")
    assert t.auth == "basic"
    with DicomWebClient(t) as c:
        c.get_json("/studies")
    assert len(seen) == 1
    expected = "Basic " + base64.b64encode(b"user:pass").decode()
    assert seen[0].headers.get("Authorization") == expected


def test_no_auth_sends_no_authorization_header(monkeypatch):
    seen = _capture_requests(monkeypatch)
    with DicomWebClient(_target()) as c:  # auth="none"
        c.get_json("/studies")
    assert "Authorization" not in seen[0].headers


# ── reads ──────────────────────────────────────────────────────────────────
def test_get_json_sets_accept_origin_and_params(monkeypatch):
    seen = _capture_requests(monkeypatch)
    with DicomWebClient(_target()) as c:
        c.get_json("/studies", params={"limit": "1"},
                   origin="https://evil.example")
    req = seen[0]
    assert req.method == "GET"
    assert req.headers["Accept"] == JSON_ACCEPT
    assert req.headers["Origin"] == "https://evil.example"
    assert req.url.params.get("limit") == "1"
    assert req.url.path == "/dicom-web/studies"


def test_get_json_without_origin_omits_origin_header(monkeypatch):
    seen = _capture_requests(monkeypatch)
    with DicomWebClient(_target()) as c:
        c.get_json("/studies")
    req = seen[0]
    assert req.headers["Accept"] == JSON_ACCEPT
    assert "Origin" not in req.headers


def test_get_raw_sets_accept_and_origin(monkeypatch):
    seen = _capture_requests(monkeypatch)
    with DicomWebClient(_target()) as c:
        c.get_raw("/studies/1.2.3", accept=DICOM_MULTIPART_ACCEPT,
                  origin="https://evil.example")
    req = seen[0]
    assert req.method == "GET"
    assert req.headers["Accept"] == DICOM_MULTIPART_ACCEPT
    assert req.headers["Origin"] == "https://evil.example"


def test_get_raw_omits_headers_when_unset(monkeypatch):
    # No explicit accept/origin → neither header is forced onto the request.
    seen = _capture_requests(monkeypatch)
    with DicomWebClient(_target()) as c:
        c.get_raw("/studies/1.2.3")
    req = seen[0]
    assert "Origin" not in req.headers
    # httpx supplies a default "*/*" Accept; the client must not override it
    # with a DICOM media type the caller did not ask for.
    assert req.headers.get("Accept", "*/*") == "*/*"


# ── CORS preflight ─────────────────────────────────────────────────────────
def test_options_preflight_sets_cors_headers(monkeypatch):
    seen = _capture_requests(monkeypatch)
    with DicomWebClient(_target()) as c:
        c.options("/studies", origin="https://evil.example",
                  request_method="POST")
    req = seen[0]
    assert req.method == "OPTIONS"
    assert req.headers["Origin"] == "https://evil.example"
    assert req.headers["Access-Control-Request-Method"] == "POST"


def test_options_without_origin_omits_cors_headers(monkeypatch):
    seen = _capture_requests(monkeypatch)
    with DicomWebClient(_target()) as c:
        c.options("/studies")
    req = seen[0]
    assert req.method == "OPTIONS"
    assert "Origin" not in req.headers
    assert "Access-Control-Request-Method" not in req.headers


# ── writes (guarded) ────────────────────────────────────────────────────────
def test_post_multipart_sends_after_guard_disabled(monkeypatch):
    # safe_mode off → the guard passes and the STOW POST actually dispatches,
    # carrying the caller's Content-Type and a DICOM-JSON Accept for the result.
    seen = _capture_requests(monkeypatch)
    body = b"--boundary--\r\n"
    ctype = 'multipart/related; type="application/dicom"; boundary=boundary'
    with DicomWebClient(_target(), safe_mode=False) as c:
        c.post_multipart("/studies", body, ctype)
    req = seen[0]
    assert req.method == "POST"
    assert req.headers["Content-Type"] == ctype
    assert req.headers["Accept"] == JSON_ACCEPT
    assert req.content == body
