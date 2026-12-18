"""Unit tests for the SSRF prober's pure builders and the callback listener."""
from __future__ import annotations

from urllib.request import urlopen

import pytest

from wadoscope.checks.ssrf import (
    CallbackServer,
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


# --- check_ssrf orchestration -------------------------------------------------
#
# The pure builders above are covered; these drive the orchestrator itself with
# a stub client and a stub listener (no real sockets, no real network), the same
# minimal-stand-in pattern used across the suite. They pin the contract that
# glues probing to confirmation: the caller must supply a callback, every probe
# is a read-only GET, dead sinks are tolerated, and a confirmed finding names
# exactly the sink whose out-of-band marker came back.


class _SinkClient:
    """Stand-in for DicomWebClient that records probe GETs.

    Any sink parameter whose name is listed in *dead* raises, standing in for a
    timed-out or unreachable sink; the orchestrator must swallow it and carry on.
    """

    def __init__(self, dead: set[str] | None = None):
        self.dead = dead or set()
        self.calls: list[tuple[str, dict]] = []

    def get_json(self, path, params=None, origin=None):
        params = params or {}
        if self.dead & set(params):
            raise ConnectionError("sink unreachable")
        self.calls.append((path, params))
        return {}


class _StubListener:
    """Stand-in for CallbackServer exposing only what check_ssrf touches."""

    def __init__(self, hits: list[str], base_url: str = "http://cb.example"):
        self._hits = hits
        self.base_url = base_url

    def hits(self) -> list[str]:
        return self._hits


def test_check_ssrf_requires_a_callback():
    # Neither a listener nor an external collaborator URL — nothing to confirm
    # against, so the check refuses rather than spraying blind.
    with pytest.raises(ValueError):
        check_ssrf(_SinkClient())


def test_check_ssrf_callback_base_only_sends_probes_without_confirming():
    # Pointed at an external collaborator the operator watches themselves: every
    # sink is probed, but with no local listener there is nothing to auto-match,
    # so the result is unconfirmed by design.
    client = _SinkClient()
    res = check_ssrf(client, callback_base="http://cb.example",
                     token="tok", paths=["/studies"], params=["url", "dest"])

    assert res.listener_used is False
    assert res.confirmed is False
    assert res.findings == []
    assert res.token == "tok"
    assert res.callback_base == "http://cb.example"
    # one GET per sink, each carrying its own unique marker URL
    assert res.probes_sent == 2
    assert len(client.calls) == 2
    assert all(p == "/studies" for p, _ in client.calls)


def test_check_ssrf_counts_only_sinks_that_were_reached():
    # A dead/timed-out sink must not abort the sweep or inflate probes_sent; it
    # is simply a non-hit.
    client = _SinkClient(dead={"url"})
    res = check_ssrf(client, callback_base="http://cb.example",
                     token="tok", paths=["/studies"], params=["url", "dest"])

    assert res.probes_sent == 1
    assert [sorted(params) for _, params in client.calls] == [["dest"]]


def test_check_ssrf_confirms_the_sink_that_called_back():
    # A local listener recorded a callback on the 'dest' marker only; the result
    # must confirm exactly that sink and nothing else.
    listener = _StubListener(hits=["/tok-dest"], base_url="http://cb.local:9")
    client = _SinkClient()
    res = check_ssrf(client, listener=listener,
                     token="tok", paths=["/studies"], params=["url", "dest"],
                     wait=0.0)

    assert res.listener_used is True
    assert res.confirmed is True
    # listener supplies the callback base when none is passed explicitly
    assert res.callback_base == "http://cb.local:9"
    assert [f.sink for f in res.findings] == ["dest"]
    assert "dest" in res.findings[0].detail
    assert res.probes_sent == 2


def test_check_ssrf_reports_no_finding_when_no_callback_arrives():
    # Probes were sent but the target never dereferenced them: a clean, honest
    # negative, not a confirmed finding.
    listener = _StubListener(hits=[])
    res = check_ssrf(_SinkClient(), listener=listener,
                     token="tok", paths=["/studies"], params=["url", "dest"],
                     wait=0.0)

    assert res.listener_used is True
    assert res.confirmed is False
    assert res.findings == []
