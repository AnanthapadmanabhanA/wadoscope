"""Unit tests for discover's fingerprint → advisory mapping (pure, no network)."""
from __future__ import annotations

from wadoscope.checks.discover import _fingerprint, advisory_for


def test_fingerprint_orthanc_from_server_header():
    assert _fingerprint("http://h/dicom-web", "Orthanc/1.12.4") == "Orthanc"


def test_fingerprint_dcm4chee_from_server_header():
    assert _fingerprint("http://h/dcm4chee-arc", "") == "dcm4chee-arc"


def test_fingerprint_cloud_from_host():
    assert _fingerprint("https://x.healthcare.googleapis.com/v1", "") == \
        "Google Cloud Healthcare DICOM API"


def test_fingerprint_meddream_from_url():
    assert _fingerprint("https://pacs.example.org/meddream", "") == "MedDream PACS"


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
