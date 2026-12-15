"""Unit tests for the SSRF prober's pure builders and the callback listener."""
from __future__ import annotations

from urllib.request import urlopen

from wadoscope.checks.ssrf import (
    CallbackServer,
    build_probes,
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
