"""Unit tests for WADO-RS multipart splitting and retrieval (no real network).

The splitting/naming tests are pure. The ``retrieve_*`` tests drive the two
functions over a faked client (no sockets), locking the defensive branches that
keep the read primitives from blowing up on a misbehaving or hostile PACS.
"""
from __future__ import annotations

import json
import os
import warnings
from io import BytesIO

import pytest

from wadoscope.web.stow import _build_multipart
from wadoscope.web.wado import (
    _boundary,
    _instance_filename,
    retrieve_metadata,
    retrieve_study,
    split_multipart,
)


def _dicom_blob(sop_instance_uid: str) -> bytes:
    """A minimal DICOM instance carrying *sop_instance_uid*, for naming tests.

    Writes an implicit-VR little-endian dataset behind the 128-byte preamble +
    ``DICM`` magic, which ``wado._sop_uid`` reads back with ``force=True``. The
    VR-validation warning for a deliberately malformed UID is silenced so the
    attacker-controlled cases stay quiet.
    """
    pydicom = pytest.importorskip("pydicom")
    from pydicom.dataset import Dataset

    buf = BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")  # UID validation warns on the hostile cases
        ds = Dataset()
        ds.SOPInstanceUID = sop_instance_uid
        pydicom.dcmwrite(buf, ds, implicit_vr=True, little_endian=True)
    return b"\x00" * 128 + b"DICM" + buf.getvalue()


def test_boundary_plain_and_quoted():
    assert _boundary('multipart/related; type="application/dicom"; boundary=abc123') == "abc123"
    assert _boundary('multipart/related; boundary="xy-z_1"') == "xy-z_1"
    assert _boundary("application/dicom") is None


def test_split_roundtrips_the_builder():
    blobs = [b"\x00" * 128 + b"DICMfirst-instance", b"second-\xff\x00-blob"]
    body, ctype = _build_multipart(blobs)
    assert split_multipart(body, ctype) == blobs


def test_split_preserves_trailing_newline_bytes():
    # instances whose bytes legitimately end in 0x0A / 0x0D must survive intact
    blobs = [b"ends-with-lf\n", b"ends-with-crlf\r\n", b"normal"]
    body, ctype = _build_multipart(blobs)
    assert split_multipart(body, ctype) == blobs


def test_split_single_instance():
    blob = b"\x00" * 128 + b"DICMonly"
    body, ctype = _build_multipart([blob])
    out = split_multipart(body, ctype)
    assert out == [blob]


def test_split_without_boundary_is_empty():
    assert split_multipart(b"not multipart at all", "application/dicom") == []


def test_split_handles_lf_only_line_endings():
    # RFC 2387 mandates CRLF, but real DICOMweb servers sometimes emit bare LF
    # framing. split_multipart must still recover each instance byte-for-byte:
    # only the single LF the encoding inserts before the next boundary is
    # dropped, so an instance whose own bytes contain a 0x0A survive intact.
    body = (
        b"--BND\n"
        b"Content-Type: application/dicom\n"
        b"\n"
        b"first-instance\n"
        b"--BND\n"
        b"Content-Type: application/dicom\n"
        b"\n"
        b"second\x0a-instance\n"
        b"--BND--\n"
    )
    ctype = 'multipart/related; type="application/dicom"; boundary=BND'
    assert split_multipart(body, ctype) == [b"first-instance", b"second\x0a-instance"]


def test_split_preserves_last_byte_without_trailing_eol():
    # A non-conformant server may abut the final instance directly against the
    # closing boundary with no CRLF in between. The last instance's final byte
    # must not be mistaken for an inserted EOL and stripped.
    body = (
        b"--BND\r\n"
        b"Content-Type: application/dicom\r\n"
        b"\r\n"
        b"raw-bytes-no-trailing-eol"
        b"--BND--\r\n"
    )
    ctype = 'multipart/related; boundary=BND'
    assert split_multipart(body, ctype) == [b"raw-bytes-no-trailing-eol"]


def test_split_does_not_drop_a_part_lacking_a_header_block():
    # A malformed/hostile part with no header/body separator must not be
    # silently discarded — the read primitive returns its bytes rather than
    # losing data (the leading CRLF is the raw-chunk fallback, not a parse).
    body = b"--BND\r\nbare-payload-without-headers\r\n--BND--\r\n"
    ctype = 'multipart/related; boundary=BND'
    out = split_multipart(body, ctype)
    assert len(out) == 1
    assert b"bare-payload-without-headers" in out[0]


def test_instance_filename_falls_back_to_index_without_uid():
    # a non-DICOM blob has no SOPInstanceUID -> indexed name
    assert _instance_filename(b"not a dicom file", 3) == "instance_003.dcm"


def test_instance_filename_uses_numeric_sop_uid():
    # a well-formed UID (digits and dots only) names the file directly
    blob = _dicom_blob("1.2.840.10008.5.1.4.1.1.2.100")
    assert _instance_filename(blob, 1) == "1.2.840.10008.5.1.4.1.1.2.100.dcm"


def test_instance_filename_rejects_path_traversal_sop_uid():
    # The server controls SOPInstanceUID, so it is attacker-controlled when we
    # pentest a hostile/compromised PACS. A UID with path separators or ``..``
    # must never be used as the output filename — fall back to the indexed name.
    # (pydicom warns while reading these malformed UIDs back; that is expected.)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        assert _instance_filename(_dicom_blob("../../../etc/passwd"), 7) == \
            "instance_007.dcm"
        assert _instance_filename(_dicom_blob("..\\..\\windows\\system32"), 2) == \
            "instance_002.dcm"
        # letters alone also fail the digits-and-dots guard
        assert _instance_filename(_dicom_blob("evil"), 5) == "instance_005.dcm"


def test_retrieve_study_keeps_instance_files_inside_out_dir(tmp_path):
    # End-to-end over a faked client: a hostile PACS returns a study whose first
    # instance has a path-traversal SOPInstanceUID. retrieve_study must write
    # every instance *inside* out_dir and neutralise the malicious name, while a
    # well-formed UID still names its file.
    pytest.importorskip("pydicom")
    import httpx

    blobs = [_dicom_blob("../../../etc/passwd"), _dicom_blob("1.2.3.4.5")]
    body, ctype = _build_multipart(blobs)

    class FakeClient:
        def __init__(self):
            self.calls: list[tuple[str, str | None]] = []

        def get_raw(self, path, accept=None, origin=None):
            self.calls.append((path, accept))
            req = httpx.Request("GET", "http://pacs.invalid" + path)
            return httpx.Response(
                200, headers={"content-type": ctype}, content=body, request=req)

    client = FakeClient()
    out_dir = tmp_path / "loot"
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")  # pydicom warns reading the hostile UID back
        written = retrieve_study(client, "9.9.9", str(out_dir), split=True)

    assert client.calls == [("/studies/9.9.9", 'multipart/related; type="application/dicom"')]
    out_abs = os.path.abspath(out_dir)
    for p in written:
        # no instance escapes out_dir, regardless of the server-supplied UID
        assert os.path.abspath(p).startswith(out_abs + os.sep)
        assert os.path.isfile(p)
    assert sorted(os.path.basename(p) for p in written) == \
        ["1.2.3.4.5.dcm", "instance_001.dcm"]
    # the traversal target was never created outside out_dir
    assert not (tmp_path / "etc" / "passwd").exists()


# ── retrieve_metadata: content-type / status guards (faked client) ───────────

class _FakeJsonClient:
    """Stand-in exposing just the ``get_json`` that ``retrieve_metadata`` uses."""

    def __init__(self, response):
        self._response = response
        self.paths: list[str] = []

    def get_json(self, path, params=None, origin=None):
        self.paths.append(path)
        return self._response


def _json_get(status, *, content_type, body=b""):
    import httpx
    req = httpx.Request("GET", "http://pacs.invalid/")
    return httpx.Response(status, headers={"content-type": content_type},
                          content=body, request=req)


def test_retrieve_metadata_returns_json_list_and_uses_study_path():
    payload = [{"00080018": {"vr": "UI", "Value": ["1.2.3"]}}]
    client = _FakeJsonClient(
        _json_get(200, content_type="application/dicom+json",
                  body=json.dumps(payload).encode()))
    assert retrieve_metadata(client, "1.2.840.113.42") == payload
    assert client.paths == ["/studies/1.2.840.113.42/metadata"]


def test_retrieve_metadata_uses_series_path_when_series_given():
    client = _FakeJsonClient(
        _json_get(200, content_type="application/dicom+json", body=b"[]"))
    assert retrieve_metadata(client, "9.9", series_uid="8.8") == []
    assert client.paths == ["/studies/9.9/series/8.8/metadata"]


def test_retrieve_metadata_empty_on_204_no_content():
    # A 204 must not trigger a JSON parse (empty body) — return [] cleanly.
    client = _FakeJsonClient(_json_get(204, content_type="application/dicom+json"))
    assert retrieve_metadata(client, "1.2.3") == []


def test_retrieve_metadata_empty_on_non_json_body():
    # A hostile/misconfigured PACS can answer 200 with an HTML error page or
    # some other content type; the exfil primitive must not try to parse it.
    client = _FakeJsonClient(
        _json_get(200, content_type="text/html; charset=utf-8",
                  body=b"<html><body>login required</body></html>"))
    assert retrieve_metadata(client, "1.2.3") == []


def test_retrieve_metadata_raises_on_error_status():
    client = _FakeJsonClient(
        _json_get(500, content_type="application/dicom+json", body=b"boom"))
    import httpx
    with pytest.raises(httpx.HTTPStatusError):
        retrieve_metadata(client, "1.2.3")


# ── retrieve_study: raw multipart fallback (faked client) ────────────────────

class _FakeRawClient:
    def __init__(self, response):
        self._response = response
        self.calls: list[tuple[str, str | None]] = []

    def get_raw(self, path, accept=None, origin=None):
        self.calls.append((path, accept))
        return self._response


def test_retrieve_study_raw_fallback_when_split_disabled(tmp_path):
    # With split=False the whole multipart body is written verbatim to a single
    # <study_uid>.multipart file for later offline parsing.
    blobs = [b"\x00" * 128 + b"DICMone", b"two"]
    body, ctype = _build_multipart(blobs)
    import httpx
    req = httpx.Request("GET", "http://pacs.invalid/studies/5.5")
    resp = httpx.Response(200, headers={"content-type": ctype},
                          content=body, request=req)
    client = _FakeRawClient(resp)

    written = retrieve_study(client, "5.5", str(tmp_path), split=False)

    assert written == [str(tmp_path / "5.5.multipart")]
    assert (tmp_path / "5.5.multipart").read_bytes() == body


def test_retrieve_study_raw_fallback_when_body_has_no_boundary(tmp_path):
    # split=True but the response is not parseable multipart (no boundary):
    # split_multipart yields nothing, so retrieve_study saves the raw body
    # rather than silently writing zero files.
    raw = b"not-multipart-at-all"
    import httpx
    req = httpx.Request("GET", "http://pacs.invalid/studies/7.7")
    resp = httpx.Response(200, headers={"content-type": "application/dicom"},
                          content=raw, request=req)
    client = _FakeRawClient(resp)

    written = retrieve_study(client, "7.7", str(tmp_path), split=True)

    assert written == [str(tmp_path / "7.7.multipart")]
    assert (tmp_path / "7.7.multipart").read_bytes() == raw
