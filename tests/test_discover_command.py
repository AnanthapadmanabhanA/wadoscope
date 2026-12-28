"""Tests for the ``discover`` CLI command (``wadoscope.commands.discover``).

``checks.discover.discover`` (the probe) and ``advisory_for`` (the lookup) are
covered elsewhere as pure units. This file covers the *command* that wires them
together and renders the result — the layer the coverage report shows as
largely untested. It locks in the behaviour a user actually relies on:

* the process exit code (``1`` when nothing answered, ``0`` otherwise),
* the three-way auth branch (enforced / none / unknown),
* that an unauthenticated ``/studies`` is surfaced with its note, and
* the advisory block: a fingerprinted product's verified advisory is printed,
  deduplicated across endpoints, and absent when no advisory is known.

Tests run fully in-process: the network probe is replaced with crafted
``EndpointFinding``s, but ``advisory_for`` runs for real, so the command's
fingerprint → advisory wiring is exercised end to end. The ``--no-banner`` flag
keeps the captured stderr limited to the command's own output.
"""
from __future__ import annotations

import pytest

from wadoscope.checks.discover import EndpointFinding
from wadoscope.commands import discover as discover_cmd


def _run(monkeypatch, capsys, findings, extra_argv=()):
    """Drive ``discover_cmd.main`` with the probe stubbed to *findings*.

    Returns ``(exit_code, stderr)``. All of the command's output (banner aside)
    goes through the logger to stderr.
    """
    monkeypatch.setattr(discover_cmd, "discover", lambda *a, **k: list(findings))
    with pytest.raises(SystemExit) as exc:
        discover_cmd.main(["https://pacs:8042", "--no-banner", *extra_argv])
    return exc.value.code, capsys.readouterr().err


def test_no_reachable_endpoints_exits_one(monkeypatch, capsys):
    unreachable = EndpointFinding(base_url="https://pacs:8042/dicom-web",
                                  reachable=False, notes=["error: ConnectError"])
    code, err = _run(monkeypatch, capsys, [unreachable])
    assert code == 1
    assert "No DICOMweb endpoints responded" in err


def test_auth_enforced_endpoint_renders_line_and_exits_zero(monkeypatch, capsys):
    f = EndpointFinding(base_url="https://pacs:8042/dicom-web", reachable=True,
                        status=401, auth_enforced=True, product="Orthanc")
    code, err = _run(monkeypatch, capsys, [f])
    assert code == 0
    # the rendered line carries the endpoint, the HTTP status and the product
    assert "https://pacs:8042/dicom-web" in err
    assert "HTTP 401" in err
    assert "Orthanc" in err
    assert "auth: enforced" in err


def test_unauthenticated_studies_is_flagged_with_its_note(monkeypatch, capsys):
    note = "UNAUTHENTICATED /studies responded — review access control"
    f = EndpointFinding(base_url="https://pacs:8042/dicom-web", reachable=True,
                        status=200, auth_enforced=False, product="dcm4chee-arc",
                        notes=[note])
    code, err = _run(monkeypatch, capsys, [f])
    assert code == 0
    assert "auth: NONE" in err
    assert note in err


def test_unknown_auth_state_renders_plain_line(monkeypatch, capsys):
    # A 500 (say) leaves auth_enforced as None: no enforced/NONE verdict.
    f = EndpointFinding(base_url="https://pacs:8042/rs", reachable=True,
                        status=500, auth_enforced=None, product="unknown")
    code, err = _run(monkeypatch, capsys, [f])
    assert code == 0
    assert "HTTP 500" in err
    assert "auth: enforced" not in err
    assert "auth: NONE" not in err


def test_known_product_surfaces_its_verified_advisory(monkeypatch, capsys):
    f = EndpointFinding(base_url="https://pacs:8042/dicom-web", reachable=True,
                        status=401, auth_enforced=True, product="Orthanc")
    code, err = _run(monkeypatch, capsys, [f])
    assert code == 0
    assert "Known advisories for detected software" in err
    # advisory_for runs for real: the Orthanc advisory id and its source URL
    assert "CVE-2025-0896" in err
    assert "https://nvd.nist.gov/vuln/detail/CVE-2025-0896" in err


def test_advisory_is_deduplicated_across_endpoints(monkeypatch, capsys):
    # The same product fingerprinted on two base paths must yield one advisory.
    f1 = EndpointFinding(base_url="https://pacs:8042/dicom-web", reachable=True,
                         status=401, auth_enforced=True, product="Orthanc")
    f2 = EndpointFinding(base_url="https://pacs:8042/wado-rs", reachable=True,
                         status=401, auth_enforced=True, product="Orthanc")
    code, err = _run(monkeypatch, capsys, [f1, f2])
    assert code == 0
    assert err.count("https://nvd.nist.gov/vuln/detail/CVE-2025-0896") == 1


def test_no_advisory_block_when_product_has_none(monkeypatch, capsys):
    # A fingerprinted reverse proxy has no entry in the advisory map.
    f = EndpointFinding(base_url="https://pacs:8042", reachable=True,
                        status=200, auth_enforced=False,
                        product="nginx (reverse proxy)",
                        notes=["UNAUTHENTICATED /studies responded — review access control"])
    code, err = _run(monkeypatch, capsys, [f])
    assert code == 0
    assert "Known advisories for detected software" not in err


def test_unreachable_findings_do_not_count_as_hits(monkeypatch, capsys):
    # A mix where only unreachable probes came back still exits 1, even though
    # the list is non-empty.
    findings = [
        EndpointFinding(base_url="https://pacs:8042/dicom-web", reachable=False,
                        notes=["error: ConnectError"]),
        EndpointFinding(base_url="https://pacs:8042/qido-rs", reachable=False,
                        notes=["error: ConnectTimeout"]),
    ]
    code, err = _run(monkeypatch, capsys, findings)
    assert code == 1
    assert "No DICOMweb endpoints responded" in err
