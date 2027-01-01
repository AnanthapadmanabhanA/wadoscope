"""Tests for the ``xss`` CLI command (``wadoscope.commands.xss``).

``checks.xss.scan_metadata_for_payload`` (the round-trip payload scanner) is
covered as a pure unit in ``test_xss.py``. This file covers the *command* that
wires the check to a client and renders the result — the layer the coverage
report shows as largely untested. Like ``store``, ``xss`` is a WRITE command, so
the behaviour a user relies on is:

* the **safe-mode wiring** — ``xss`` STOWs a poisoned instance, so the client
  must be constructed with ``safe_mode=True`` unless ``--unsafe`` is passed.
  Inverting this would turn a dry run into a real write, so it is the single
  most important thing the command does (and the mirror of the ``store`` gate);
* that a blocked write (``SafeModeError``) is **not** a failure: it is logged as
  a warning and the process exits ``0`` — safe mode is the default, not an error;
* the failure **exit codes** — ``2`` for a bad target (rejected before any
  client is built), ``1`` when ``pydicom`` is missing (``ImportError``), and
  ``1`` for any other error the check raises;
* the three result branches — no injectable tags returned (warning, exit ``0``),
  a tag stored **unescaped** (the ``[HIGH]`` finding, exit ``0``), and every tag
  sanitised on readback (the success line, exit ``0``);
* ``--list-payloads``, which prints the bundled payloads to stdout and exits
  ``0`` *before* any target parsing or network work;
* that ``--payload`` / ``--tags`` (and their defaults) are threaded through to
  ``check_xss`` unchanged.

Tests run fully in-process: ``check_xss`` is replaced with a stub that records
how it was called and returns a fake :class:`XssResult` (or raises), so no
instance is built and no socket is opened — constructing ``DicomWebClient`` opens
no connection until a request is made. The ``--no-banner`` flag keeps captured
stderr limited to the command's own output, all of which goes through the logger
to stderr; the rendered finding table is ``print``-ed to stdout.
"""
from __future__ import annotations

import pytest

from wadoscope.commands import xss as xss_cmd
from wadoscope.checks.xss import DEFAULT_PAYLOAD, PAYLOADS, XssFinding, XssResult
from wadoscope.web.client import SafeModeError


def _result(findings=(), study_uid="1.2.3", stow_status=200) -> XssResult:
    return XssResult(study_uid=study_uid, stow_status=stow_status,
                     findings=list(findings))


def _run(monkeypatch, capsys, *, result=None, raises=None, record=None,
         extra_argv=()):
    """Drive ``xss_cmd.main`` with ``check_xss`` stubbed.

    If *result* is given the stub returns it; if *raises* is given the stub
    raises it. When *record* is a dict, the stub stores the client's
    ``safe_mode`` flag and the ``payload`` / ``tags`` it was handed. Returns
    ``(exit_code, stdout, stderr)``.
    """
    def stub(client, payload=DEFAULT_PAYLOAD, tags=None):
        if record is not None:
            record["safe_mode"] = client.safe_mode
            record["payload"] = payload
            record["tags"] = tags
        if raises is not None:
            raise raises
        return result if result is not None else _result()

    monkeypatch.setattr(xss_cmd, "check_xss", stub)
    argv = ["https://pacs:8042/dicom-web", "--no-banner", *extra_argv]
    with pytest.raises(SystemExit) as exc:
        xss_cmd.main(argv)
    captured = capsys.readouterr()
    return exc.value.code, captured.out, captured.err


# ── safe-mode wiring (the write gate) ─────────────────────────────────────────

def test_write_is_safe_mode_by_default(monkeypatch, capsys):
    # Without --unsafe the client must be built with safe_mode=True, so the real
    # STOW would refuse. This is the command's core safety contract.
    rec: dict = {}
    code, _, _ = _run(monkeypatch, capsys, record=rec)
    assert code == 0
    assert rec["safe_mode"] is True


def test_unsafe_flag_disarms_safe_mode(monkeypatch, capsys):
    # --unsafe is the one way to actually perform the write: safe_mode -> False.
    rec: dict = {}
    code, _, _ = _run(monkeypatch, capsys, record=rec, extra_argv=["--unsafe"])
    assert code == 0
    assert rec["safe_mode"] is False


def test_blocked_write_warns_and_exits_zero(monkeypatch, capsys):
    # A SafeModeError is the *expected* outcome of a default (safe) run, not a
    # failure: the command surfaces it as a warning and still exits 0.
    code, _, err = _run(
        monkeypatch, capsys,
        raises=SafeModeError("STOW-RS store blocked: safe mode is ON."))
    assert code == 0
    assert "safe mode is ON" in err
    assert "[W]" in err                      # routed to warning, not error


# ── failure exit codes ─────────────────────────────────────────────────────────

def test_missing_pydicom_exits_one_with_hint(monkeypatch, capsys):
    # build_instance imports pydicom lazily; if it is absent the check raises
    # ImportError, which the command maps to exit 1 with an install hint rather
    # than an opaque traceback.
    code, _, err = _run(monkeypatch, capsys, raises=ImportError("No module named 'pydicom'"))
    assert code == 1
    assert "pydicom" in err
    assert "[E]" in err


def test_other_check_error_exits_one(monkeypatch, capsys):
    # Any non-SafeModeError / non-ImportError raised by the check is a real
    # failure -> exit 1, reported as "XSS check failed".
    code, _, err = _run(monkeypatch, capsys, raises=RuntimeError("502 Bad Gateway"))
    assert code == 1
    assert "XSS check failed" in err and "502 Bad Gateway" in err


def test_unparseable_basic_auth_exits_two(monkeypatch, capsys):
    # --basic without a colon can't be split into USER:PASS; target_from_args
    # raises ValueError, which the command maps to exit 2 (bad invocation),
    # before any client is constructed or the check is run.
    def fail_if_called(*_a, **_k):  # pragma: no cover - must never run
        raise AssertionError("check_xss must not be reached on a bad target")

    monkeypatch.setattr(xss_cmd, "check_xss", fail_if_called)
    with pytest.raises(SystemExit) as exc:
        xss_cmd.main(["https://pacs:8042/dicom-web", "--no-banner",
                      "--basic", "no-colon-here"])
    assert exc.value.code == 2
    assert "USER:PASS" in capsys.readouterr().err


# ── result branches ─────────────────────────────────────────────────────────────

def test_no_injectable_tags_warns_and_exits_zero(monkeypatch, capsys):
    # A successful STOW that returns no injectable tags (server stripped them or
    # readback failed) is reported as a warning, exit 0 — not a finding.
    code, _, err = _run(monkeypatch, capsys,
                        result=_result(findings=[], stow_status=200))
    assert code == 0
    assert "No injectable tags" in err
    assert "stored study 1.2.3" in err and "STOW HTTP 200" in err


def test_unescaped_tag_is_reported_high(monkeypatch, capsys):
    # A tag whose payload comes back unescaped is the HIGH finding: the command
    # prints the finding row (stdout) and the [HIGH] summary naming the tag, and
    # still exits 0 (a finding is a successful run, not a process error).
    finding = XssFinding(tag="PatientName", stored=True, unescaped=True,
                         returned=DEFAULT_PAYLOAD, severity="high",
                         detail="stored verbatim")
    code, out, err = _run(monkeypatch, capsys, result=_result(findings=[finding]))
    assert code == 0
    assert "PatientName" in out                 # rendered finding table
    assert "[HIGH]" in err and "UNESCAPED" in err
    assert "PatientName" in err                  # summary names the vulnerable tag


def test_all_tags_sanitised_reports_success(monkeypatch, capsys):
    # Findings present but none unescaped -> the server sanitised every tag on
    # readback: success line, exit 0, and no [HIGH] warning.
    finding = XssFinding(tag="StudyDescription", stored=True, unescaped=False,
                         returned="&lt;img src=x&gt;", severity="info",
                         detail="stored but HTML-encoded by the server")
    code, _, err = _run(monkeypatch, capsys, result=_result(findings=[finding]))
    assert code == 0
    assert "sanitised" in err
    assert "[HIGH]" not in err


# ── --list-payloads ──────────────────────────────────────────────────────────────

def test_list_payloads_prints_and_exits_before_any_work(monkeypatch, capsys):
    # --list-payloads is an info action: it prints every bundled payload to
    # stdout and exits 0 without parsing the target or touching the check.
    def fail_if_called(*_a, **_k):  # pragma: no cover - must never run
        raise AssertionError("check_xss must not be reached for --list-payloads")

    monkeypatch.setattr(xss_cmd, "check_xss", fail_if_called)
    with pytest.raises(SystemExit) as exc:
        xss_cmd.main(["https://pacs:8042/dicom-web", "--no-banner", "--list-payloads"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    for payload in PAYLOADS:
        assert payload in out


# ── argument wiring ─────────────────────────────────────────────────────────────

def test_defaults_are_threaded_through(monkeypatch, capsys):
    # With neither flag given, the check receives the default payload and
    # tags=None (which the check expands to the full injectable set).
    rec: dict = {}
    code, _, _ = _run(monkeypatch, capsys, record=rec)
    assert code == 0
    assert rec["payload"] == DEFAULT_PAYLOAD
    assert rec["tags"] is None


def test_custom_payload_and_tags_are_threaded_through(monkeypatch, capsys):
    # --payload and --tags must reach check_xss unchanged and in order.
    rec: dict = {}
    code, _, _ = _run(monkeypatch, capsys, record=rec,
                      extra_argv=["--payload", "<svg onload=alert(1)>",
                                  "--tags", "PatientName", "StudyDescription"])
    assert code == 0
    assert rec["payload"] == "<svg onload=alert(1)>"
    assert rec["tags"] == ["PatientName", "StudyDescription"]


def test_unknown_tag_is_rejected_by_argparse(monkeypatch, capsys):
    # --tags is constrained to the known injectable keywords (choices=), so an
    # unknown tag is an argparse usage error (exit 2), not a silent no-op.
    def fail_if_called(*_a, **_k):  # pragma: no cover - must never run
        raise AssertionError("check_xss must not be reached on a bad --tags value")

    monkeypatch.setattr(xss_cmd, "check_xss", fail_if_called)
    with pytest.raises(SystemExit) as exc:
        xss_cmd.main(["https://pacs:8042/dicom-web", "--no-banner",
                      "--tags", "NotARealTag"])
    assert exc.value.code == 2
