"""Unit tests for the stored-XSS metadata scanner (pure functions, no server)."""
from __future__ import annotations

import pytest

from wadoscope.checks.xss import (
    DEFAULT_PAYLOAD,
    XssFinding,
    XssResult,
    _html_escape,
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
