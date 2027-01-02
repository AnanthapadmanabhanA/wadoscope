"""Tests for the ``xss`` CLI command (``wadoscope.commands.xss``).

``checks.xss.scan_metadata_for_payload`` (the round-trip scanner) is covered as a
pure unit in ``test_xss.py``. This file covers the *command* that STOWs a poisoned
instance, reads it back and renders the result — the layer the coverage report
shows as largely untested. It locks in the behaviour a user actually relies on:

* the **safe-mode wiring** — ``xss`` is a WRITE command (it STOWs a synthetic
  instance), so the client must be built with ``safe_mode=True`` unless
  ``--unsafe`` is passed. Getting this inverted would turn a dry run into a real
  injection, so it is the single most important thing this command does;
* that a blocked write (``SafeModeError``) is **not** a failure: it is logged as a
  warning and the process exits ``0`` — safe mode is the default, not an error;
* the **optional-dependency path** — the check needs ``pydicom``; when it is
  absent the ``ImportError`` is turned into a clear install hint and exit ``1``,
  not an opaque traceback;
* the two other failure **exit codes** — ``2`` for a bad target (unparseable
  auth, rejected before any client is built) and ``1`` when the check raises;
* the **severity routing** on readback — an unescaped tag is the real finding and
  is surfaced as a ``[HIGH]`` warning naming the tag, whereas a run where every
  tag came back sanitised logs a plain success, which is how a user eyeballs
  whether anything matters;
* the ``--list-payloads`` early exit (prints the bundled payloads, never touches
  the network), and that ``--payload`` / ``--tags`` are threaded into the check.

Tests run fully in-process: ``check_xss`` is replaced with a stub that records how
it was called and returns a crafted ``XssResult`` (or raises), so no instance is
built and no socket is opened — constructing ``DicomWebClient`` opens no
connection until a request is made. The findings table is written to **stdout**
(``report.emit`` → ``print``) while every log line goes to **stderr**, so the two
are asserted separately. The level is read back from the one-character level tag
the logger emits (``[W]`` warning, ``[S]`` success, ``[I]`` info), present whether
or not colour is active.
"""
from __future__ import annotations

import pytest

from wadoscope.checks.xss import XssFinding, XssResult, DEFAULT_PAYLOAD, PAYLOADS
from wadoscope.commands import xss as xss_cmd
from wadoscope.web.client import SafeModeError

_STUDY = "1.2.826.0.1.3680043.8.498.10000000000000000000000000000001"


def _run(monkeypatch, capsys, *, result=None, raises=None, record=None,
         extra_argv=()):
    """Drive ``xss_cmd.main`` with ``check_xss`` stubbed.

    If *result* is given the stub returns it; if *raises* is given the stub raises
    it. When *record* is a dict, the stub stores the client's ``safe_mode`` flag
    and the ``payload`` / ``tags`` it was handed. Returns ``(exit_code, out, err)``.
    """
    def stub(client, payload=DEFAULT_PAYLOAD, tags=None):
        if record is not None:
            record["safe_mode"] = client.safe_mode
            record["payload"] = payload
            record["tags"] = tags
        if raises is not None:
            raise raises
        return result

    monkeypatch.setattr(xss_cmd, "check_xss", stub)
    argv = ["https://pacs:8042/dicom-web", "--no-banner", *extra_argv]
    with pytest.raises(SystemExit) as exc:
        xss_cmd.main(argv)
    cap = capsys.readouterr()
    return exc.value.code, cap.out, cap.err


def _line_with(err, needle):
    """Return the single stderr line containing *needle* (fails if not unique)."""
    hits = [ln for ln in err.splitlines() if needle in ln]
    assert len(hits) == 1, f"expected exactly one line with {needle!r}, got {hits!r}"
    return hits[0]


# ── --list-payloads early exit ────────────────────────────────────────────────

def test_list_payloads_prints_all_and_exits_zero(monkeypatch, capsys):
    # --list-payloads is a pure "print and quit": it must emit every bundled
    # payload to stdout, exit 0, and never reach the check / network.
    def fail_if_called(*_a, **_k):  # pragma: no cover - must never run
        raise AssertionError("check_xss must not run for --list-payloads")

    monkeypatch.setattr(xss_cmd, "check_xss", fail_if_called)
    with pytest.raises(SystemExit) as exc:
        xss_cmd.main(["https://pacs:8042/dicom-web", "--no-banner", "--list-payloads"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    for payload in PAYLOADS:
        assert payload in out


# ── safe-mode wiring (the write gate) ─────────────────────────────────────────

def test_write_is_safe_mode_by_default(monkeypatch, capsys):
    # Without --unsafe the client must be built with safe_mode=True, so the real
    # STOW would be refused. This is the command's core safety contract.
    rec: dict = {}
    code, _out, _err = _run(monkeypatch, capsys,
                            result=XssResult(study_uid=_STUDY, stow_status=200),
                            record=rec)
    assert code == 0
    assert rec["safe_mode"] is True


def test_unsafe_flag_disarms_safe_mode(monkeypatch, capsys):
    # --unsafe is the one way to actually perform the write: safe_mode -> False.
    rec: dict = {}
    code, _out, _err = _run(monkeypatch, capsys,
                            result=XssResult(study_uid=_STUDY, stow_status=200),
                            record=rec, extra_argv=["--unsafe"])
    assert code == 0
    assert rec["safe_mode"] is False


def test_blocked_write_warns_and_exits_zero(monkeypatch, capsys):
    # A SafeModeError is the *expected* outcome of a default (safe) run, not a
    # failure: the command surfaces it as a warning and still exits 0.
    code, _out, err = _run(monkeypatch, capsys,
                           raises=SafeModeError("STOW blocked: safe mode is ON."))
    assert code == 0
    assert "safe mode is ON" in err
    assert "[W]" in err                      # routed to warning, not error


# ── failure exit codes ─────────────────────────────────────────────────────────

def test_missing_pydicom_exits_one_with_install_hint(monkeypatch, capsys):
    # The check synthesises an instance via pydicom (an optional dep). When it is
    # absent the ImportError becomes a clear install hint and exit 1 — not a
    # bare traceback the operator has to decode.
    code, _out, err = _run(monkeypatch, capsys, raises=ImportError("No module named 'pydicom'"))
    assert code == 1
    assert "pydicom" in err
    assert "[E]" in err


def test_check_failure_exits_one(monkeypatch, capsys):
    # Any other exception from the check is a real failure -> exit 1, with the
    # cause echoed so the operator can see what went wrong.
    code, _out, err = _run(monkeypatch, capsys, raises=RuntimeError("409 Conflict"))
    assert code == 1
    assert "XSS check failed" in err and "409 Conflict" in err


def test_unparseable_basic_auth_exits_two(monkeypatch, capsys):
    # --basic without a colon can't be split into USER:PASS; target_from_args
    # raises ValueError, which the command maps to exit code 2 (bad invocation),
    # before any client is constructed or any instance stored.
    def fail_if_called(*_a, **_k):  # pragma: no cover - must never run
        raise AssertionError("check_xss must not be reached on a bad target")

    monkeypatch.setattr(xss_cmd, "check_xss", fail_if_called)
    with pytest.raises(SystemExit) as exc:
        xss_cmd.main(["https://pacs:8042/dicom-web", "--no-banner",
                      "--basic", "no-colon-here"])
    assert exc.value.code == 2
    assert "USER:PASS" in capsys.readouterr().err


# ── readback severity routing ───────────────────────────────────────────────────

def test_no_injectable_tags_returned_warns_and_exits_zero(monkeypatch, capsys):
    # The STOW succeeded but nothing injectable came back (server stripped the
    # tags, or retrieval failed): not a finding, so a warning and exit 0.
    code, out, err = _run(monkeypatch, capsys,
                          result=XssResult(study_uid=_STUDY, stow_status=200, findings=[]))
    assert code == 0
    assert "No injectable tags" in err
    assert "[W]" in err
    assert out.strip() == ""                 # no findings table


def test_unescaped_payload_is_high_severity_warning(monkeypatch, capsys):
    # A tag returned with the payload unescaped is the real finding: the table
    # lands on stdout and a [HIGH] warning naming the tag lands on stderr.
    f = XssFinding(tag="StudyDescription", stored=True, unescaped=True,
                   returned=DEFAULT_PAYLOAD, severity="high",
                   detail="stored verbatim — executes in an HTML-rendering viewer")
    code, out, err = _run(monkeypatch, capsys,
                          result=XssResult(study_uid=_STUDY, stow_status=200, findings=[f]))
    assert code == 0
    assert "StudyDescription" in out         # finding rendered to stdout
    line = _line_with(err, "[HIGH]")
    assert "[W]" in line
    assert "StudyDescription" in line


def test_sanitised_readback_is_success(monkeypatch, capsys):
    # A run where every injected tag came back encoded/stripped (none unescaped)
    # is a clean result: plain success, no [HIGH], exit 0.
    f = XssFinding(tag="PatientName", stored=True, unescaped=False,
                   returned="&lt;img src=x&gt;", severity="info",
                   detail="stored but HTML-encoded by the server")
    code, _out, err = _run(monkeypatch, capsys,
                           result=XssResult(study_uid=_STUDY, stow_status=200, findings=[f]))
    assert code == 0
    assert "[S]" in err                      # success level
    assert "[HIGH]" not in err


# ── argument wiring ─────────────────────────────────────────────────────────────

def test_default_payload_is_threaded_into_the_check(monkeypatch, capsys):
    rec: dict = {}
    code, _out, _err = _run(monkeypatch, capsys,
                            result=XssResult(study_uid=_STUDY, stow_status=200),
                            record=rec)
    assert code == 0
    assert rec["payload"] == DEFAULT_PAYLOAD
    assert rec["tags"] is None               # all injectable tags by default


def test_custom_payload_and_tags_are_threaded_into_the_check(monkeypatch, capsys):
    rec: dict = {}
    payload = "<script>alert(document.domain)</script>"
    code, _out, _err = _run(monkeypatch, capsys,
                            result=XssResult(study_uid=_STUDY, stow_status=200),
                            record=rec,
                            extra_argv=["--payload", payload,
                                        "--tags", "PatientName", "StudyDescription"])
    assert code == 0
    assert rec["payload"] == payload
    assert rec["tags"] == ["PatientName", "StudyDescription"]
