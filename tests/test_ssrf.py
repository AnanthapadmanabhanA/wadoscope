"""Unit tests for the SSRF prober's pure builders and the callback listener."""
from __future__ import annotations

from urllib.request import urlopen

import pytest

from wadoscope.checks.ssrf import (
    CallbackServer,
    SsrfResult,
    build_probes,
    check_ssrf,
    match_hits,
)


def test_build_probes_cardinality_and_shape():
    probes = build_probes("http://cb.example", "tok",
                          paths=["/studies"], params=["url", "uri"])
    assert len(probes) == 2
    by_sink = {p.sink: p for p in probes}
    assert set(by_sink) == {"url", "uri"}
    # each probe carries its own param with a unique marker URL
    assert by_sink["url"].params == {"url": "http://cb.example/tok-url"}
    assert by_sink["uri"].token == "tok-uri"


def test_build_probes_multiplies_paths_by_params():
    probes = build_probes("http://cb", "t",
                          paths=["/studies", "/series"], params=["url", "src", "dest"])
    assert len(probes) == 6


def test_match_hits_identifies_the_firing_sink():
    probes = build_probes("http://cb", "tok", paths=["/studies"],
                          params=["url", "uri", "dest"])
    # the target only called back on the 'uri' marker
    hits = ["/tok-uri", "/favicon.ico"]
    assert match_hits(hits, probes) == ["uri"]


def test_match_hits_empty_when_no_callback():
    probes = build_probes("http://cb", "tok", paths=["/studies"], params=["url"])
    assert match_hits([], probes) == []
    assert match_hits(["/unrelated"], probes) == []


def test_match_hits_no_cross_attribution_between_overlapping_sinks():
    # `url`, `imageurl` and `retrieveurl` are all default sink params and share
    # the substring "url". The per-parameter `<token>-<param>` marker must keep
    # a callback attributed to exactly the sink that fired — a callback on the
    # `imageurl` marker must NOT also credit `url`, and vice versa. This is the
    # guarantee behind "the per-parameter token tells us which sink fired".
    probes = build_probes("http://cb", "tok", paths=["/studies"],
                          params=["url", "imageurl", "retrieveurl"])
    assert match_hits(["/tok-imageurl"], probes) == ["imageurl"]
    assert match_hits(["/tok-retrieveurl"], probes) == ["retrieveurl"]
    # The shortest sink must not be matched by a longer sink's marker.
    assert match_hits(["/tok-url"], probes) == ["url"]


def test_match_hits_attributes_each_overlapping_sink_that_fired():
    # When several overlapping sinks fire, each is reported once — no misses,
    # no spurious extras for sinks that stayed silent.
    probes = build_probes("http://cb", "tok", paths=["/studies"],
                          params=["url", "imageurl", "retrieveurl"])
    hits = ["/tok-imageurl?x=1", "/tok-retrieveurl"]
    assert match_hits(hits, probes) == ["imageurl", "retrieveurl"]


def test_match_hits_finds_marker_inside_querystring_callback():
    # Real callbacks often arrive with the attacker URL in a query parameter
    # (e.g. a rendering backend GETs `/fetch?u=<callback>`), so the marker is a
    # substring of the recorded path, not the whole path.
    probes = build_probes("http://cb", "tok", paths=["/studies"],
                          params=["url", "imageurl"])
    assert match_hits(["/fetch?u=http://cb/tok-url"], probes) == ["url"]


def test_callback_server_records_hits():
    srv = CallbackServer("127.0.0.1", 0).start()
    try:
        urlopen(f"{srv.base_url}/tok-url", timeout=3).read()
        assert any("/tok-url" in h for h in srv.hits())
    finally:
        srv.stop()


# ── check_ssrf orchestration (fake client; no DICOMweb server needed) ──────────

class _RecordingClient:
    """Fake DicomWebClient for the orchestration tests.

    Records every (path, params) it is asked to GET, and — for the parameter
    named in *vulnerable_sink* — actually dereferences the callback URL the way
    an SSRF-vulnerable target would, so the real out-of-band confirmation path
    is exercised end to end rather than mocked.
    """

    def __init__(self, vulnerable_sink: str | None = None):
        self.vulnerable_sink = vulnerable_sink
        self.sent: list[tuple[str, dict]] = []

    def get_json(self, path, params=None, origin=None):
        params = params or {}
        self.sent.append((path, params))
        if self.vulnerable_sink and self.vulnerable_sink in params:
            # the target fetches the attacker-supplied URL out of band
            urlopen(params[self.vulnerable_sink], timeout=3).read()
        return object()  # response body is irrelevant; the callback is the proof


def test_check_ssrf_requires_listener_or_callback_base():
    # Without an out-of-band channel there is no way to prove a hit, so the
    # orchestration refuses rather than silently running a blind, useless scan.
    with pytest.raises(ValueError):
        check_ssrf(_RecordingClient())


def test_check_ssrf_callback_base_only_sends_probes_without_confirming():
    client = _RecordingClient()
    result = check_ssrf(client, callback_base="http://cb.example",
                        paths=["/studies"], params=["url", "uri"], token="tok")
    assert isinstance(result, SsrfResult)
    assert result.token == "tok"
    assert result.callback_base == "http://cb.example"
    assert result.probes_sent == 2            # one GET per sink parameter
    assert result.listener_used is False
    # no listener => no out-of-band proof is collected => nothing confirmed
    assert result.confirmed is False
    assert result.findings == []
    # each probe actually carried its own marker URL to its own sink parameter
    assert {sink: params for _, params in client.sent for sink in params} == {
        "url": {"url": "http://cb.example/tok-url"},
        "uri": {"uri": "http://cb.example/tok-uri"},
    }


def test_check_ssrf_confirms_only_the_firing_sink_via_listener():
    srv = CallbackServer("127.0.0.1", 0).start()
    try:
        client = _RecordingClient(vulnerable_sink="imageurl")
        result = check_ssrf(client, listener=srv,
                            paths=["/studies"],
                            params=["url", "imageurl", "retrieveurl"],
                            wait=0.3)
        # callback_base is derived from the listener when not given explicitly
        assert result.callback_base == srv.base_url
        assert result.listener_used is True
        assert result.probes_sent == 3
        assert result.confirmed is True
        # only the sink that actually called back is reported — no cross-credit
        # to the overlapping `url` / `retrieveurl` sinks that stayed silent
        assert [f.sink for f in result.findings] == ["imageurl"]
        assert "imageurl" in result.findings[0].detail
    finally:
        srv.stop()


def test_check_ssrf_counts_only_successful_probe_sends():
    class _DeadClient(_RecordingClient):
        def get_json(self, path, params=None, origin=None):
            raise RuntimeError("connection refused")

    result = check_ssrf(_DeadClient(), callback_base="http://cb",
                        paths=["/studies"], params=["url", "uri"])
    # a dead sink / timeout is swallowed as a non-hit, so it isn't counted sent
    assert result.probes_sent == 0
    assert result.confirmed is False
