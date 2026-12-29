"""Tests for the ``store`` CLI command (``wadoscope.commands.store``).

``web.stow.stow_store`` (payload loading, multipart assembly and the client's
safe-mode gate) is covered as a unit in ``test_stow.py``. This file covers the
*command* that wires it to a client and reports the result — the layer the
coverage report shows as largely untested. It locks in the behaviour a user
actually relies on:

* the **safe-mode wiring** — ``store`` is a WRITE command, so the client must be
  constructed with ``safe_mode=True`` unless ``--unsafe`` is passed. Getting this
  inverted would turn a dry run into a real injection, so it is the single most
  important thing this command does;
* that a blocked write (``SafeModeError``) is **not** treated as a failure: it is
  logged as a warning and the process exits ``0`` — safe mode is the default, not
  an error condition;
* the two failure **exit codes** — ``2`` for a bad target (unparseable auth,
  rejected before any client is built) and ``1`` when the write itself raises;
* the success line (``STOW-RS status <code>``, exit ``0``) and that the response
  body is echoed only under ``--debug``;
* that the positional ``paths`` are threaded through to ``stow_store`` unchanged.

Tests run fully in-process: ``stow_store`` is replaced with a stub that records
how it was called and returns a fake response (or raises), so no file is read and
no socket is opened — constructing ``DicomWebClient`` opens no connection until a
request is made. The ``--no-banner`` flag keeps captured stderr limited to the
command's own output, all of which goes through the logger to stderr.
"""
from __future__ import annotations

import pytest

from wadoscope.commands import store as store_cmd
from wadoscope.web.client import SafeModeError


class _FakeResp:
    """Minimal stand-in for the httpx.Response ``stow_store`` returns."""

    def __init__(self, status_code: int = 200, text: str = ""):
        self.status_code = status_code
        self.text = text


def _run(monkeypatch, capsys, *, resp=None, raises=None, record=None,
         paths=("payload.dcm",), extra_argv=()):
    """Drive ``store_cmd.main`` with ``stow.stow_store`` stubbed.

    If *resp* is given the stub returns it; if *raises* is given the stub raises
    it. When *record* is a dict, the stub stores the client's ``safe_mode`` flag
    and the ``paths`` it was handed. Returns ``(exit_code, stderr)``.
    """
    def stub(client, paths_arg):
        if record is not None:
            record["safe_mode"] = client.safe_mode
            record["paths"] = list(paths_arg)
        if raises is not None:
            raise raises
        return resp

    monkeypatch.setattr(store_cmd.stow, "stow_store", stub)
    argv = ["https://pacs:8042/dicom-web", "--no-banner", *paths, *extra_argv]
    with pytest.raises(SystemExit) as exc:
        store_cmd.main(argv)
    return exc.value.code, capsys.readouterr().err


# ── safe-mode wiring (the write gate) ─────────────────────────────────────────

def test_write_is_safe_mode_by_default(monkeypatch, capsys):
    # Without --unsafe the client must be built with safe_mode=True, so the real
    # write primitive would refuse. This is the command's core safety contract.
    rec: dict = {}
    code, _ = _run(monkeypatch, capsys, resp=_FakeResp(), record=rec)
    assert code == 0
    assert rec["safe_mode"] is True


def test_unsafe_flag_disarms_safe_mode(monkeypatch, capsys):
    # --unsafe is the one way to actually perform the write: safe_mode -> False.
    rec: dict = {}
    code, _ = _run(monkeypatch, capsys, resp=_FakeResp(), record=rec,
                   extra_argv=["--unsafe"])
    assert code == 0
    assert rec["safe_mode"] is False


def test_blocked_write_warns_and_exits_zero(monkeypatch, capsys):
    # A SafeModeError is the *expected* outcome of a default (safe) run, not a
    # failure: the command surfaces it as a warning and still exits 0.
    code, err = _run(monkeypatch, capsys,
                     raises=SafeModeError("STOW-RS store blocked: safe mode is ON."))
    assert code == 0
    assert "safe mode is ON" in err
    assert "[W]" in err                      # routed to warning, not error


# ── success path ──────────────────────────────────────────────────────────────

def test_success_reports_status_and_exits_zero(monkeypatch, capsys):
    code, err = _run(monkeypatch, capsys, resp=_FakeResp(status_code=200))
    assert code == 0
    assert "STOW-RS status 200" in err


def test_response_body_is_echoed_only_under_debug(monkeypatch, capsys):
    body = "accession-conflict-detail-that-only-debug-should-show"
    # default: body stays hidden
    code, err = _run(monkeypatch, capsys, resp=_FakeResp(200, body))
    assert code == 0
    assert body not in err
    # --debug: body is echoed
    code, err = _run(monkeypatch, capsys, resp=_FakeResp(200, body),
                     extra_argv=["--debug"])
    assert code == 0
    assert body in err


# ── failure exit codes ─────────────────────────────────────────────────────────

def test_write_failure_exits_one(monkeypatch, capsys):
    # Any non-SafeModeError raised by the write is a real failure -> exit 1.
    code, err = _run(monkeypatch, capsys, raises=RuntimeError("409 Conflict"))
    assert code == 1
    assert "STOW failed" in err and "409 Conflict" in err


def test_unparseable_basic_auth_exits_two(monkeypatch, capsys):
    # --basic without a colon can't be split into USER:PASS; target_from_args
    # raises ValueError, which the command maps to exit code 2 (bad invocation),
    # before any client is constructed or any write attempted.
    def fail_if_called(*_a, **_k):  # pragma: no cover - must never run
        raise AssertionError("stow_store must not be reached on a bad target")

    monkeypatch.setattr(store_cmd.stow, "stow_store", fail_if_called)
    with pytest.raises(SystemExit) as exc:
        store_cmd.main(["https://pacs:8042/dicom-web", "--no-banner",
                        "payload.dcm", "--basic", "no-colon-here"])
    assert exc.value.code == 2
    assert "USER:PASS" in capsys.readouterr().err


# ── argument wiring ─────────────────────────────────────────────────────────────

def test_multiple_paths_are_threaded_through_unchanged(monkeypatch, capsys):
    rec: dict = {}
    code, _ = _run(monkeypatch, capsys, resp=_FakeResp(), record=rec,
                   paths=("a.dcm", "series-dir", "b.dcm"))
    assert code == 0
    assert rec["paths"] == ["a.dcm", "series-dir", "b.dcm"]


def test_at_least_one_path_is_required(monkeypatch, capsys):
    # paths uses nargs="+", so an invocation with no path is an argparse usage
    # error (exit 2), not a run with an empty upload set.
    def fail_if_called(*_a, **_k):  # pragma: no cover - must never run
        raise AssertionError("stow_store must not be reached without a path")

    monkeypatch.setattr(store_cmd.stow, "stow_store", fail_if_called)
    with pytest.raises(SystemExit) as exc:
        store_cmd.main(["https://pacs:8042/dicom-web", "--no-banner"])
    assert exc.value.code == 2
