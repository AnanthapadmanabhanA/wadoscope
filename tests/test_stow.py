"""Unit tests for the STOW-RS store path (no real network).

``_build_multipart`` is already exercised indirectly by ``test_wado`` (it builds
the bodies the WADO-RS split tests consume), so these tests lock the two pieces
that were otherwise untested: ``_read_files`` (how attacker payload instances are
loaded off disk — flat files *and* recursive directory walks) and ``stow_store``
(its empty-input guard, and — crucially — that the write primitive stays behind
the client's safe-mode gate). The unsafe path is driven over a faked client so no
socket is ever opened.
"""
from __future__ import annotations

import pytest

from wadoscope.target import parse_web_target
from wadoscope.web.client import DicomWebClient, SafeModeError
from wadoscope.web.stow import _build_multipart, _read_files, stow_store


# ── _read_files: loading payloads off disk ───────────────────────────────────

def test_read_files_reads_flat_file_bytes_exactly(tmp_path):
    # Byte-exactness matters: a DICOM blob that happens to contain CR/LF must
    # survive the read untouched (it is binary, opened "rb").
    blob = b"\x00" * 128 + b"DICM" + b"payload\r\nwith\x00binary"
    p = tmp_path / "one.dcm"
    p.write_bytes(blob)
    assert _read_files([str(p)]) == [blob]


def test_read_files_recurses_a_directory_tree(tmp_path):
    # os.walk ordering is filesystem-dependent, so compare as a set.
    (tmp_path / "a.dcm").write_bytes(b"AAA")
    nested = tmp_path / "sub" / "deeper"
    nested.mkdir(parents=True)
    (tmp_path / "sub" / "b.dcm").write_bytes(b"BBB")
    (nested / "c.dcm").write_bytes(b"CCC")

    blobs = _read_files([str(tmp_path)])
    assert sorted(blobs) == [b"AAA", b"BBB", b"CCC"]


def test_read_files_mixes_flat_files_and_directories(tmp_path):
    flat = tmp_path / "flat.dcm"
    flat.write_bytes(b"FLAT")
    d = tmp_path / "dir"
    d.mkdir()
    (d / "inside.dcm").write_bytes(b"INSIDE")

    blobs = _read_files([str(flat), str(d)])
    assert sorted(blobs) == [b"FLAT", b"INSIDE"]


def test_read_files_empty_directory_yields_nothing(tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
    assert _read_files([str(empty)]) == []


# ── stow_store: empty-input guard ────────────────────────────────────────────

def test_stow_store_raises_when_no_files_found(tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
    # No files anywhere -> refuse to send an empty multipart body.
    with pytest.raises(ValueError, match="No DICOM files"):
        stow_store(DicomWebClient(_target(), safe_mode=False), [str(empty)])


# ── stow_store: safe-mode gate (the security invariant) ──────────────────────

def _target():
    return parse_web_target("https://pacs.example.org/dicom-web")


def test_stow_store_is_blocked_by_safe_mode(tmp_path):
    # The whole point of safe mode: the injection primitive must not write to a
    # live target by default. A real file exists, so the body is assembled, but
    # the client's guard trips before any network I/O.
    p = tmp_path / "payload.dcm"
    p.write_bytes(b"\x00" * 128 + b"DICMx")
    with DicomWebClient(_target(), safe_mode=True) as c:
        with pytest.raises(SafeModeError):
            stow_store(c, [str(p)])


# ── stow_store: unsafe path assembles a correct STOW body (faked client) ─────

class _FakePostClient:
    """Records the single ``post_multipart`` call ``stow_store`` makes."""

    def __init__(self):
        self.calls: list[tuple[str, bytes, str]] = []

    def post_multipart(self, path, body, content_type):
        self.calls.append((path, body, content_type))
        return "sent"


def test_stow_store_posts_multipart_of_all_blobs_to_studies(tmp_path):
    (tmp_path / "x.dcm").write_bytes(b"\x00" * 128 + b"DICMfirst")
    (tmp_path / "y.dcm").write_bytes(b"secondblob")

    client = _FakePostClient()
    result = stow_store(client, [str(tmp_path)])

    assert result == "sent"
    assert len(client.calls) == 1
    path, body, content_type = client.calls[0]
    assert path == "/studies"
    # The STOW target media type, with a boundary that actually frames the body.
    assert content_type.startswith('multipart/related; type="application/dicom"')
    boundary = content_type.split("boundary=")[1]
    assert ("--" + boundary).encode() in body
    assert body.rstrip().endswith(("--" + boundary + "--").encode())
    # Every file's bytes are present, each under its own application/dicom part.
    assert body.count(b"Content-Type: application/dicom") == 2
    assert b"\x00" * 128 + b"DICMfirst" in body
    assert b"secondblob" in body


def test_stow_store_builds_same_body_shape_as_build_multipart(tmp_path):
    # stow_store is _read_files + _build_multipart + post_multipart; the content
    # type it emits must match what _build_multipart produces for the same blob.
    blob = b"\x00" * 128 + b"DICMsolo"
    (tmp_path / "solo.dcm").write_bytes(blob)
    _, expected_ct = _build_multipart([blob])
    expected_prefix = expected_ct.split("boundary=")[0]

    client = _FakePostClient()
    stow_store(client, [str(tmp_path)])
    _, _, content_type = client.calls[0]
    assert content_type.split("boundary=")[0] == expected_prefix
