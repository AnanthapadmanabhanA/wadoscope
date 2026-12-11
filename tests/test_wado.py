"""Unit tests for WADO-RS multipart splitting (pure, no network)."""
from __future__ import annotations

import os
import warnings
from io import BytesIO

import pytest

from wadoscope.web.stow import _build_multipart
from wadoscope.web.wado import (
    _boundary,
    _instance_filename,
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
