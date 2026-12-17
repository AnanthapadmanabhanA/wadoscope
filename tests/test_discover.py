"""Unit tests for discover's fingerprint → advisory mapping and the
``discover()`` probe orchestration.

The fingerprint/advisory tests are pure. The orchestration tests drive the real
``httpx`` client through an ``httpx.MockTransport`` so no socket is opened — they
cover the branches the in-process mock lab in ``test_integration.py`` does not
reach: a server that enforces auth (401/403) and a host that fails to connect.
"""
from __future__ import annotations

import httpx
import pytest

from wadoscope.checks import discover as discover_mod
from wadoscope.checks.discover import COMMON_BASES, _fingerprint, advisory_for, discover


def _mock_transport(monkeypatch, handler):
    """Make ``discover()``'s internal ``httpx.Client`` route through *handler*.

    The real client (redirects, header parsing, the safe timeout) still runs;
    only the transport is swapped, so the test stays hermetic.
    """
    real_client = httpx.Client

    def fake_client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)

    monkeypatch.setattr(discover_mod.httpx, "Client", fake_client)


def test_fingerprint_orthanc_from_server_header():
    assert _fingerprint("http://h/dicom-web", "Orthanc/1.12.4") == "Orthanc"


def test_fingerprint_dcm4chee_from_server_header():
    assert _fingerprint("http://h/dcm4chee-arc", "") == "dcm4chee-arc"


def test_fingerprint_cloud_from_host():
    assert _fingerprint("https://x.healthcare.googleapis.com/v1", "") == \
        "Google Cloud Healthcare DICOM API"


def test_fingerprint_meddream_from_url():
    assert _fingerprint("https://pacs.example.org/meddream", "") == "MedDream PACS"


def test_fingerprint_aws_healthimaging_dicomweb_host():
    # DICOMweb data plane: dicom-medical-imaging.<region>.amazonaws.com
    url = ("https://dicom-medical-imaging.us-east-1.amazonaws.com/datastore/"
           "abc123/studies")
    assert _fingerprint(url, "") == "AWS HealthImaging"


def test_fingerprint_aws_healthimaging_control_host():
    # Control/runtime plane hosts also carry `medical-imaging.` + amazonaws.com.
    assert _fingerprint("https://medical-imaging.eu-west-1.amazonaws.com", "") == \
        "AWS HealthImaging"
    assert _fingerprint(
        "https://runtime-medical-imaging.ap-southeast-2.amazonaws.com", "") == \
        "AWS HealthImaging"


def test_fingerprint_medical_imaging_path_is_not_aws():
    # A self-hosted PACS that merely has `/medical-imaging/` in its path must not
    # be mislabelled AWS HealthImaging — the Server header should win instead.
    assert _fingerprint(
        "https://pacs.example.org/medical-imaging/dicom-web", "Orthanc/1.12.4") == \
        "Orthanc"
    # With no identifying server header it falls through to "unknown", not AWS.
    assert _fingerprint("https://pacs.example.org/medical-imaging/rs", "") == \
        "unknown"


def test_fingerprint_meddream_wins_over_apache_backend():
    # MedDream fronts on Apache; the product hint must take precedence.
    assert _fingerprint("https://host/meddream/", "Apache/2.4.57") == "MedDream PACS"


def test_advisory_orthanc_cites_verified_cve():
    adv = advisory_for("Orthanc")
    assert adv is not None
    assert adv.product == "Orthanc"
    assert "CVE-2025-0896" in adv.summary
    assert adv.url.startswith("https://")


def test_advisory_dcm4chee_cites_verified_cisa_cves():
    adv = advisory_for("dcm4chee-arc")
    assert adv is not None
    assert "dcm4chee" in adv.product.lower()
    # Upgraded from "CVEs pending" to the verified CISA ICSMA-26-288-02 set.
    assert "ICSMA-26-288-02" in adv.summary
    assert "CVE-2026-105279" in adv.summary  # unauth DICOM associations
    assert "CVE-2026-97851" in adv.summary   # unauth study mass-deletion
    assert "CVE-2026-105667" in adv.summary  # unauth HL7 patient-merge
    assert adv.url.startswith("https://www.cisa.gov/")


def test_advisory_meddream_cites_verified_ssrf_cve():
    adv = advisory_for("MedDream PACS")
    assert adv is not None
    assert adv.product == "MedDream PACS"
    assert "CVE-2025-24485" in adv.summary
    assert "SSRF" in adv.summary
    assert adv.url.startswith("https://talosintelligence.com/")


def test_advisory_none_for_unmapped_products():
    assert advisory_for("nginx (reverse proxy)") is None
    assert advisory_for("Google Cloud Healthcare DICOM API") is None
    assert advisory_for("") is None
    assert advisory_for("unknown") is None


@pytest.mark.parametrize("status", [401, 403])
def test_discover_reports_auth_enforced_without_unauth_warning(monkeypatch, status):
    # A server that answers /studies with 401/403 is enforcing auth: discover
    # must record auth_enforced=True and must NOT emit the "UNAUTHENTICATED"
    # note — a false unauth warning would be a serious finding error.
    def handler(request):
        return httpx.Response(status, headers={"server": "nginx"})

    _mock_transport(monkeypatch, handler)
    findings = discover("https://pacs.example.org", timeout=5.0)

    assert findings, "discover returned no findings"
    assert all(f.reachable and f.status == status for f in findings)
    assert all(f.auth_enforced is True for f in findings)
    assert all(
        not any("UNAUTHENTICATED" in n for n in f.notes) for f in findings
    ), "auth-enforced endpoint was wrongly flagged as unauthenticated"


def test_discover_records_error_and_continues_on_connection_failure(monkeypatch):
    # An unreachable host must not abort the whole sweep: each base path is
    # recorded as unreachable with an error note, and discover keeps probing the
    # remaining bases.
    def handler(request):
        raise httpx.ConnectError("connection refused", request=request)

    _mock_transport(monkeypatch, handler)
    findings = discover("https://pacs.example.org", timeout=5.0)

    assert len(findings) == len(COMMON_BASES), "sweep stopped early on error"
    for f in findings:
        assert f.reachable is False
        assert f.status is None
        assert f.auth_enforced is None
        assert any(n.startswith("error:") for n in f.notes)
        assert any("ConnectError" in n for n in f.notes)
