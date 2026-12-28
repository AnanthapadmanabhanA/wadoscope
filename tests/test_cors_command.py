"""Tests for the ``cors`` CLI command (``wadoscope.commands.cors``).

``checks.cors.check_cors`` is covered elsewhere as a pure unit. This file
covers the *command* that wires it to a client and renders the result — the
layer the coverage report shows as largely untested. It locks in the behaviour
a user actually relies on:

* the two error **exit codes** — ``2`` for a bad target (unparseable auth) and
  ``1`` when the check itself raises;
* the **severity → log-level routing** — ``high``/``medium`` are warnings,
  ``low``/``info`` are not, which is how a user eyeballs whether a finding
  matters;
* the always-printed **ACAO summary** line (reflected origin + credentials);
* that the ``--origin`` flag is actually threaded into the check.

Tests run fully in-process: ``check_cors`` is replaced with a stub returning a
crafted ``CorsFinding`` (or raising), so no network I/O happens — constructing
``DicomWebClient`` opens no connection until a request is made. The
``--no-banner`` flag keeps captured stderr limited to the command's own output,
all of which goes through the logger to stderr. The level is read back from the
one-character level tag the logger emits (``[W]`` for warnings, ``[I]`` for
info), which is present whether or not colour is active.
"""
from __future__ import annotations

import pytest

from wadoscope.checks.cors import CorsFinding
from wadoscope.commands import cors as cors_cmd


def _run(monkeypatch, capsys, finding=None, raises=None, extra_argv=(), record=None):
    """Drive ``cors_cmd.main`` with ``check_cors`` stubbed.

    If *finding* is given the stub returns it; if *raises* is given the stub
    raises it. When *record* is a dict, the stub stores the ``origin`` keyword
    it was called with under ``record["origin"]``. Returns ``(exit_code, err)``.
    """
    def stub(client, origin=None):
        if record is not None:
            record["origin"] = origin
        if raises is not None:
            raise raises
        return finding

    monkeypatch.setattr(cors_cmd, "check_cors", stub)
    with pytest.raises(SystemExit) as exc:
        cors_cmd.main(["https://pacs:8042/dicom-web", "--no-banner", *extra_argv])
    return exc.value.code, capsys.readouterr().err


def _line_with(err, needle):
    """Return the single stderr line containing *needle* (fails if not unique)."""
    hits = [ln for ln in err.splitlines() if needle in ln]
    assert len(hits) == 1, f"expected exactly one line with {needle!r}, got {hits!r}"
    return hits[0]


@pytest.mark.parametrize("severity", ["high", "medium"])
def test_risky_severity_is_logged_as_a_warning(monkeypatch, capsys, severity):
    f = CorsFinding(acao="https://evil.example", allow_credentials=True,
                    origin_reflected=True, severity=severity,
                    detail="reflects arbitrary Origin")
    code, err = _run(monkeypatch, capsys, finding=f)
    assert code == 0
    line = _line_with(err, f"[{severity.upper()}]")
    assert "[W]" in line               # routed to warning
    assert "reflects arbitrary Origin" in line


@pytest.mark.parametrize("severity", ["low", "info"])
def test_benign_severity_is_logged_as_info(monkeypatch, capsys, severity):
    f = CorsFinding(acao="*", severity=severity, detail="no obvious exposure")
    code, err = _run(monkeypatch, capsys, finding=f)
    assert code == 0
    line = _line_with(err, f"[{severity.upper()}]")
    assert "[I]" in line and "[W]" not in line   # not a warning
    assert "no obvious exposure" in line


def test_acao_summary_line_is_always_printed(monkeypatch, capsys):
    # The command echoes the raw ACAO (repr) and the credentials flag before the
    # verdict, regardless of severity — a reviewer reads the actual header back.
    f = CorsFinding(acao="https://evil.example", allow_credentials=True,
                    origin_reflected=True, severity="high", detail="bad")
    code, err = _run(monkeypatch, capsys, finding=f)
    assert code == 0
    summary = _line_with(err, "ACAO=")
    assert "ACAO='https://evil.example'" in summary   # !r quoting preserved
    assert "allow_credentials=True" in summary


def test_origin_flag_is_threaded_into_the_check(monkeypatch, capsys):
    rec: dict = {}
    f = CorsFinding(acao="", severity="info", detail="none")
    code, err = _run(monkeypatch, capsys, finding=f, record=rec,
                     extra_argv=["--origin", "https://attacker.test"])
    assert code == 0
    assert rec["origin"] == "https://attacker.test"


def test_default_origin_is_the_probe_origin(monkeypatch, capsys):
    rec: dict = {}
    f = CorsFinding(acao="", severity="info", detail="none")
    code, err = _run(monkeypatch, capsys, finding=f, record=rec)
    assert code == 0
    assert rec["origin"] == cors_cmd.PROBE_ORIGIN


def test_unparseable_basic_auth_exits_two(monkeypatch, capsys):
    # --basic without a colon can't be split into USER:PASS; target_from_args
    # raises ValueError, which the command maps to exit code 2 (bad invocation).
    with pytest.raises(SystemExit) as exc:
        cors_cmd.main(["https://pacs:8042/dicom-web", "--no-banner",
                       "--basic", "no-colon-here"])
    assert exc.value.code == 2
    assert "USER:PASS" in capsys.readouterr().err


def test_check_failure_exits_one(monkeypatch, capsys):
    code, err = _run(monkeypatch, capsys, raises=RuntimeError("boom"))
    assert code == 1
    assert "CORS check failed" in err and "boom" in err
