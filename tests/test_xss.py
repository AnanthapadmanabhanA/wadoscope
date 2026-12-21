"""Unit tests for stored-XSS detection.

The metadata scanner (`scan_metadata_for_payload`) is a pure function and is
tested directly. The `check_xss` orchestration — poison an instance, STOW it
through the safe-mode gate, read the metadata back, and scan it — is driven
over a faked client (no sockets), locking the status-gating and the safe-mode
contract it relies on.
"""
from __future__ import annotations

import json

import httpx
import pytest

from wadoscope.checks.xss import (
    DEFAULT_PAYLOAD,
    TAG_HEX,
    XssFinding,
    XssResult,
    _html_escape,
    check_xss,
    scan_metadata_for_payload,
)


def _meta(patient_name_value):
    """One DICOM+JSON object with PatientName set to the given raw string."""
    return [{"00100010": {"vr": "PN", "Value": [{"Alphabetic": patient_name_value}]}}]


def test_verbatim_payload_is_high_and_unescaped():
    meta = _meta(DEFAULT_PAYLOAD)
    findings = scan_metadata_for_payload(meta, DEFAULT_PAYLOAD, ["PatientName"])
    assert len(findings) == 1
    f = findings[0]
    assert f.tag == "PatientName"
    assert f.stored and f.unescaped
    assert f.severity == "high"


def test_html_encoded_payload_is_stored_but_safe():
    meta = _meta(_html_escape(DEFAULT_PAYLOAD))
    findings = scan_metadata_for_payload(meta, DEFAULT_PAYLOAD, ["PatientName"])
    assert len(findings) == 1
    f = findings[0]
    assert f.stored and not f.unescaped
    assert f.severity == "info"


def test_stripped_payload_is_not_stored():
    meta = _meta("WADOSCOPE^TEST")          # server dropped the payload
    findings = scan_metadata_for_payload(meta, DEFAULT_PAYLOAD, ["PatientName"])
    assert len(findings) == 1
    assert not findings[0].stored


def test_absent_tag_yields_no_finding():
    meta = [{"00080060": {"vr": "CS", "Value": ["OT"]}}]  # no PatientName
    findings = scan_metadata_for_payload(meta, DEFAULT_PAYLOAD, ["PatientName"])
    assert findings == []


def test_string_vr_payload_detected():
    payload = "<svg onload=alert(1)>"
    meta = [{"00081030": {"vr": "LO", "Value": [payload]}}]  # StudyDescription
    findings = scan_metadata_for_payload(meta, payload, ["StudyDescription"])
    assert findings and findings[0].unescaped


def test_tag_present_but_empty_value_yields_no_finding():
    # WADO/QIDO can echo a tag node with no "Value" (e.g. {"vr": "PN"}).
    # That must read as "tag absent" — never a crash or a spurious finding.
    meta = [{"00100010": {"vr": "PN"}}]
    findings = scan_metadata_for_payload(meta, DEFAULT_PAYLOAD, ["PatientName"])
    assert findings == []


def test_unknown_tag_keyword_is_skipped():
    # A keyword the scanner doesn't know is silently dropped, not raised.
    findings = scan_metadata_for_payload([{}], DEFAULT_PAYLOAD, ["NotARealTag"])
    assert findings == []


def test_partially_encoded_payload_is_stored_but_not_unescaped():
    # Server escapes '<' to '&lt;' but leaves '>' raw: the fully-encoded string
    # is not a substring, yet the '&lt;' marker means it was sanitised, so the
    # finding is "stored, info" — not a false "unescaped/high".
    partial = DEFAULT_PAYLOAD.replace("<", "&lt;")
    assert _html_escape(DEFAULT_PAYLOAD) not in partial
    meta = [{"00100010": {"vr": "PN", "Value": [{"Alphabetic": partial}]}}]
    f = scan_metadata_for_payload(meta, DEFAULT_PAYLOAD, ["PatientName"])[0]
    assert f.stored and not f.unescaped
    assert f.severity == "info"


def test_payload_found_in_a_later_metadata_object():
    # The first instance lacks the tag; the scanner must keep scanning and
    # report the payload carried by a subsequent object.
    meta = [
        {"00080060": {"vr": "CS", "Value": ["OT"]}},            # no PatientName
        {"00100010": {"vr": "PN", "Value": [{"Alphabetic": DEFAULT_PAYLOAD}]}},
    ]
    findings = scan_metadata_for_payload(meta, DEFAULT_PAYLOAD, ["PatientName"])
    assert len(findings) == 1
    assert findings[0].unescaped


def test_person_name_without_alphabetic_is_not_stored():
    # A PN value dict with no "Alphabetic" component reads as empty, so the
    # payload is reported as not stored rather than matching on a missing key.
    meta = [{"00100010": {"vr": "PN", "Value": [{"Ideographic": "x"}]}}]
    f = scan_metadata_for_payload(meta, DEFAULT_PAYLOAD, ["PatientName"])[0]
    assert not f.stored


def test_vulnerable_tags_lists_only_unescaped_findings():
    result = XssResult(findings=[
        XssFinding(tag="PatientName", unescaped=True),
        XssFinding(tag="StudyDescription", unescaped=False),
        XssFinding(tag="InstitutionName", unescaped=True),
    ])
    assert result.vulnerable_tags == ["PatientName", "InstitutionName"]


def test_build_instance_roundtrips_payload():
    pydicom = pytest.importorskip("pydicom")
    from io import BytesIO
    from wadoscope.web.inject import build_instance

    blob, study_uid = build_instance({"PatientName": DEFAULT_PAYLOAD})
    assert study_uid
    ds = pydicom.dcmread(BytesIO(blob))
    assert DEFAULT_PAYLOAD in str(ds.PatientName)
    assert str(ds.StudyInstanceUID) == study_uid


# ── check_xss orchestration (faked client, no sockets) ───────────────────────

def _meta_objects(**tag_values):
    """Build a one-object DICOM+JSON metadata array from keyword -> value.

    PN tags serialise as ``{"Alphabetic": ...}``; everything else as a string,
    mirroring what WADO-RS returns for the tags check_xss round-trips.
    """
    obj: dict[str, dict] = {}
    for kw, val in tag_values.items():
        hextag = TAG_HEX[kw]
        inner = {"Alphabetic": val} if kw in ("PatientName", "ReferringPhysicianName") else val
        obj[hextag] = {"vr": "PN" if isinstance(inner, dict) else "LO", "Value": [inner]}
    return [obj]


class _FakeXssClient:
    """Exposes just the post_multipart / get_json that check_xss touches.

    Records the STOW and metadata calls so the test can assert the orchestration
    stores first, then (only on success) reads back.
    """

    def __init__(self, *, stow_status: int, metadata=None):
        self._stow_status = stow_status
        self._metadata = metadata if metadata is not None else []
        self.stow_calls: list[tuple[str, str]] = []
        self.json_paths: list[str] = []

    def post_multipart(self, path, body, content_type):
        self.stow_calls.append((path, content_type))
        req = httpx.Request("POST", "http://pacs.invalid" + path)
        return httpx.Response(self._stow_status,
                              headers={"content-type": "application/dicom+json"},
                              content=b"{}", request=req)

    def get_json(self, path, params=None, origin=None):
        self.json_paths.append(path)
        req = httpx.Request("GET", "http://pacs.invalid" + path)
        return httpx.Response(200,
                              headers={"content-type": "application/dicom+json"},
                              content=json.dumps(self._metadata).encode(), request=req)


def test_check_xss_flags_verbatim_stored_payload():
    # STOW accepted (200); the server returns PatientName with the payload
    # intact -> a high-severity, unescaped finding, and the study is read back
    # by its generated UID.
    pytest.importorskip("pydicom")
    client = _FakeXssClient(stow_status=200,
                            metadata=_meta_objects(PatientName=DEFAULT_PAYLOAD))

    result = check_xss(client, tags=["PatientName"])

    assert result.stow_status == 200
    assert result.vulnerable_tags == ["PatientName"]
    assert result.findings[0].severity == "high"
    # stored first, then exactly one metadata read back at the study UID
    assert len(client.stow_calls) == 1
    path, ctype = client.stow_calls[0]
    assert path == "/studies"
    assert ctype.startswith('multipart/related; type="application/dicom"')
    assert client.json_paths == [f"/studies/{result.study_uid}/metadata"]


def test_check_xss_reads_back_on_202_accepted():
    # 202 Accepted is a success too: the metadata must still be read back.
    pytest.importorskip("pydicom")
    client = _FakeXssClient(stow_status=202, metadata=[])

    result = check_xss(client, tags=["PatientName"])

    assert result.stow_status == 202
    assert len(client.json_paths) == 1          # read-back happened
    assert result.findings == []                # empty metadata -> nothing stored


def test_check_xss_skips_readback_when_stow_rejected():
    # A STOW refused by the server (e.g. auth required, 403) must NOT trigger a
    # metadata read: no findings, and the status is surfaced for the report.
    pytest.importorskip("pydicom")
    client = _FakeXssClient(stow_status=403,
                            metadata=_meta_objects(PatientName=DEFAULT_PAYLOAD))

    result = check_xss(client, tags=["PatientName"])

    assert result.stow_status == 403
    assert result.findings == []
    assert result.vulnerable_tags == []
    assert client.stow_calls                    # the STOW was attempted
    assert client.json_paths == []              # but nothing was read back


def test_check_xss_limits_scan_to_requested_known_tags():
    # Only requested keywords that exist in TAG_HEX are poisoned and scanned:
    # an unknown keyword is dropped, and a real tag the caller did not request
    # (here StudyDescription) is not reported even though the server echoes it.
    pytest.importorskip("pydicom")
    client = _FakeXssClient(
        stow_status=200,
        metadata=_meta_objects(PatientName=DEFAULT_PAYLOAD,
                               StudyDescription=DEFAULT_PAYLOAD))

    result = check_xss(client, tags=["PatientName", "NotARealTag"])

    assert [f.tag for f in result.findings] == ["PatientName"]


def test_check_xss_routes_the_stow_through_the_safe_mode_gate():
    # The orchestration must store through DicomWebClient, not around it. With a
    # real client in safe mode the STOW is refused before any socket is opened,
    # so check_xss raises rather than silently skipping the write.
    pytest.importorskip("pydicom")
    from wadoscope.target import WebTarget
    from wadoscope.web.client import DicomWebClient, SafeModeError

    client = DicomWebClient(WebTarget(base_url="https://pacs.invalid"), safe_mode=True)
    try:
        with pytest.raises(SafeModeError):
            check_xss(client)
    finally:
        client.close()
