"""Tests for the ``bola`` CLI command (``wadoscope.commands.bola``).

``checks.bola.check_bola`` is covered elsewhere as a pure unit. This file covers
the *command* that wires it to a client and renders the result — the layer the
coverage report shows as largely untested. It locks in the behaviour a user
actually relies on:

* the two error **exit codes** — ``2`` for a bad target (unparseable auth) and
  ``1`` when the check itself raises;
* the **accessible → log-level routing** — an accessible study is a BOLA hit and
  is logged as a warning with its ``[HIGH]`` severity tag, while a denied/absent
  study is plain info, which is how a user eyeballs whether a finding matters;
* the rendered **finding line** (target UID + HTTP status + detail);
* that the required ``--study`` UID is threaded into the check.

Tests run fully in-process: ``check_bola`` is replaced with a stub returning a
crafted ``BolaFinding`` (or raising), so no network I/O happens — constructing
``DicomWebClient`` opens no connection until a request is made. The
``--no-banner`` flag keeps captured stderr limited to the command's own output,
all of which goes through the logger to stderr. The level is read back from the
one-character level tag the logger emits (``[W]`` for warnings, ``[I]`` for
info), which is present whether or not colour is active.
"""
from __future__ import annotations

import pytest

from wadoscope.checks.bola import BolaFinding
from wadoscope.commands import bola as bola_cmd

_UID = "1.2.840.113619.2.55.3.604688119.971.1639000000.1"


def _run(monkeypatch, capsys, finding=None, raises=None, extra_argv=(), record=None):
    """Drive ``bola_cmd.main`` with ``check_bola`` stubbed.

    If *finding* is given the stub returns it; if *raises* is given the stub
    raises it. When *record* is a dict, the stub stores the ``study_uid`` it was
    called with under ``record["study"]``. The required ``--study`` flag is
    supplied unless *extra_argv* already carries one. Returns ``(exit_code, err)``.
    """
    def stub(client, study_uid):
        if record is not None:
            record["study"] = study_uid
        if raises is not None:
            raise raises
        return finding

    monkeypatch.setattr(bola_cmd, "check_bola", stub)
    argv = ["https://pacs:8042/dicom-web", "--no-banner"]
    if "--study" not in extra_argv:
        argv += ["--study", _UID]
    argv += list(extra_argv)
    with pytest.raises(SystemExit) as exc:
        bola_cmd.main(argv)
    return exc.value.code, capsys.readouterr().err


def _line_with(err, needle):
    """Return the single stderr line containing *needle* (fails if not unique)."""
    hits = [ln for ln in err.splitlines() if needle in ln]
    assert len(hits) == 1, f"expected exactly one line with {needle!r}, got {hits!r}"
    return hits[0]


def test_accessible_study_is_logged_as_a_warning(monkeypatch, capsys):
    # An accessible study the principal should not see is the BOLA hit: it must
    # be a warning, carry the [HIGH] severity tag, and echo the detail.
    f = BolaFinding(study_uid=_UID, accessible=True, status=200, severity="high",
                    detail="per-object authorization appears missing (BOLA/IDOR).")
    code, err = _run(monkeypatch, capsys, finding=f)
    assert code == 0
    line = _line_with(err, "[HIGH]")
    assert "[W]" in line                       # routed to warning
    assert f"study={_UID}" in line
    assert "HTTP 200" in line
    assert "per-object authorization appears missing (BOLA/IDOR)." in line


def test_denied_study_is_logged_as_info(monkeypatch, capsys):
    # Access denied (authorization enforced): not a hit, so plain info, no
    # severity tag and not a warning.
    f = BolaFinding(study_uid=_UID, accessible=False, status=403,
                    detail="Access denied (authorization enforced for this UID).")
    code, err = _run(monkeypatch, capsys, finding=f)
    assert code == 0
    line = _line_with(err, "HTTP 403")
    assert "[I]" in line and "[W]" not in line
    assert "[HIGH]" not in line
    assert "Access denied (authorization enforced for this UID)." in line


def test_absent_study_is_logged_as_info(monkeypatch, capsys):
    # A 404 (UID absent or hidden) is likewise not a hit — rendered as info.
    f = BolaFinding(study_uid=_UID, accessible=False, status=404,
                    detail="Not found (UID absent, or hidden from this principal).")
    code, err = _run(monkeypatch, capsys, finding=f)
    assert code == 0
    line = _line_with(err, "HTTP 404")
    assert "[I]" in line and "[W]" not in line
    assert "Not found (UID absent, or hidden from this principal)." in line


def test_study_uid_is_threaded_into_the_check(monkeypatch, capsys):
    rec: dict = {}
    f = BolaFinding(study_uid=_UID, accessible=False, status=404, detail="nope")
    code, err = _run(monkeypatch, capsys, finding=f, record=rec)
    assert code == 0
    assert rec["study"] == _UID


def test_missing_study_arg_exits_two(monkeypatch, capsys):
    # --study is required; argparse rejects its absence with exit code 2.
    monkeypatch.setattr(bola_cmd, "check_bola", lambda *a, **k: None)
    with pytest.raises(SystemExit) as exc:
        bola_cmd.main(["https://pacs:8042/dicom-web", "--no-banner"])
    assert exc.value.code == 2
    assert "--study" in capsys.readouterr().err


def test_unparseable_basic_auth_exits_two(monkeypatch, capsys):
    # --basic without a colon can't be split into USER:PASS; target_from_args
    # raises ValueError, which the command maps to exit code 2 (bad invocation).
    with pytest.raises(SystemExit) as exc:
        bola_cmd.main(["https://pacs:8042/dicom-web", "--no-banner",
                       "--study", _UID, "--basic", "no-colon-here"])
    assert exc.value.code == 2
    assert "USER:PASS" in capsys.readouterr().err


def test_check_failure_exits_one(monkeypatch, capsys):
    code, err = _run(monkeypatch, capsys, raises=RuntimeError("boom"))
    assert code == 1
    assert "BOLA check failed" in err and "boom" in err
