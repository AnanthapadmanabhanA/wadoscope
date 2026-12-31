"""Tests for the ``query`` CLI command (``wadoscope.commands.query``).

The QIDO builders and the ``_query`` helper (param assembly, JSON parsing,
``flatten``) are covered as pure units in ``test_qido.py``. This file covers the
*command* that wires them to a client and renders the result — the layer the
coverage report shows as largely untested. ``query`` is the canonical command
the other subcommands mirror (see ``AGENTS.md``), so locking in its behaviour
guards the pattern as much as the command. It pins down what a user relies on:

* the **level dispatch** — ``studies`` / ``series`` / ``instances`` route to the
  matching ``qido.search_*`` function, with the study/series UIDs threaded
  through unchanged;
* the **argument-dependency exit codes** — ``series`` requires ``--study`` and
  ``instances`` requires both ``--study`` and ``--series``; a missing one is a
  usage error and must exit ``2`` *before* any query is issued;
* that a **denied or empty** result is not a failure: it is logged as a warning
  and the process exits ``0`` (a QIDO endpoint returning nothing to an
  unauthenticated principal is a normal, reportable outcome, not a crash);
* the two failure **exit codes** — ``2`` for a bad target (unparseable auth,
  rejected before any client is built) and ``1`` when the query itself raises;
* the **filter parsing** — ``-f KEY=VAL`` pairs are split on the first ``=`` and
  threaded to the builder, a value may itself contain ``=``, and a token with no
  ``=`` is dropped rather than crashing;
* that ``--limit 0`` (the "server default" sentinel) is passed through as
  ``None``, and a real limit is passed as-is.

Tests run fully in-process: the three ``qido.search_*`` functions are replaced
with a single stub that records how it was called and returns preset rows (or
raises), so the real ``DicomWebClient`` is constructed but never driven to the
network — constructing it opens no connection until a request is made.
``report.emit`` runs for real, so the command's render wiring is exercised end
to end. The ``--no-banner`` flag keeps captured stderr limited to the command's
own output, all of which goes through the logger to stderr.
"""
from __future__ import annotations

import pytest

from wadoscope.commands import query as query_cmd


def _run(monkeypatch, capsys, *, rows=None, raises=None, record=None,
         argv=("https://pacs:8042/dicom-web",)):
    """Drive ``query_cmd.main`` with all three ``qido.search_*`` stubbed.

    Every ``qido.search_{studies,series,instances}`` call is routed to one stub
    that, when *record* is a dict, stores the function name it stood in for and
    the positional args it received; it then raises *raises* if given, else
    returns *rows* (defaulting to an empty list). ``--no-banner`` is always
    appended. Returns ``(exit_code, stdout, stderr)``.
    """
    def make_stub(name):
        def stub(client, *args):
            if record is not None:
                record["fn"] = name
                record["args"] = args
            if raises is not None:
                raise raises
            return list(rows or [])
        return stub

    for name in ("search_studies", "search_series", "search_instances"):
        monkeypatch.setattr(query_cmd.qido, name, make_stub(name))

    with pytest.raises(SystemExit) as exc:
        query_cmd.main([*argv, "--no-banner"])
    captured = capsys.readouterr()
    return exc.value.code, captured.out, captured.err


# ── success + render ──────────────────────────────────────────────────────────

def test_studies_level_renders_rows_and_exits_zero(monkeypatch, capsys):
    rows = [{"StudyInstanceUID": "1.2.3", "PatientID": "X"}]
    code, out, err = _run(monkeypatch, capsys, rows=rows,
                          argv=("https://pacs:8042/dicom-web", "--format", "json"))
    assert code == 0
    assert "1 result(s)" in err
    # report.emit ran for real: the row is rendered to stdout as JSON.
    assert "1.2.3" in out


def test_empty_result_warns_and_exits_zero_without_rendering(monkeypatch, capsys):
    # A denied/empty query is a normal outcome, not a failure.
    code, out, err = _run(monkeypatch, capsys, rows=[])
    assert code == 0
    assert "No results" in err
    assert out == ""      # report.emit must not run when there are no rows


# ── level dispatch ────────────────────────────────────────────────────────────

def test_studies_is_the_default_level(monkeypatch, capsys):
    rec: dict = {}
    code, _, _ = _run(monkeypatch, capsys, rows=[{"a": "1"}], record=rec)
    assert code == 0
    assert rec["fn"] == "search_studies"


def test_series_level_routes_to_search_series_with_study_uid(monkeypatch, capsys):
    rec: dict = {}
    code, _, _ = _run(
        monkeypatch, capsys, rows=[{"a": "1"}], record=rec,
        argv=("https://pacs:8042/dicom-web", "--level", "series",
              "--study", "1.2.840.STUDY"),
    )
    assert code == 0
    assert rec["fn"] == "search_series"
    # first positional after the client is the study UID
    assert rec["args"][0] == "1.2.840.STUDY"


def test_instances_level_routes_to_search_instances_with_both_uids(monkeypatch, capsys):
    rec: dict = {}
    code, _, _ = _run(
        monkeypatch, capsys, rows=[{"a": "1"}], record=rec,
        argv=("https://pacs:8042/dicom-web", "--level", "instances",
              "--study", "1.2.840.STUDY", "--series", "1.2.840.SERIES"),
    )
    assert code == 0
    assert rec["fn"] == "search_instances"
    assert rec["args"][0] == "1.2.840.STUDY"
    assert rec["args"][1] == "1.2.840.SERIES"


# ── argument-dependency exit codes (usage errors, before any query) ───────────

def test_series_level_without_study_exits_two(monkeypatch, capsys):
    rec: dict = {}
    code, _, err = _run(
        monkeypatch, capsys, record=rec,
        argv=("https://pacs:8042/dicom-web", "--level", "series"),
    )
    assert code == 2
    assert "--study" in err
    assert rec == {}      # rejected before any search was issued


def test_instances_level_without_series_exits_two(monkeypatch, capsys):
    rec: dict = {}
    code, _, err = _run(
        monkeypatch, capsys, record=rec,
        argv=("https://pacs:8042/dicom-web", "--level", "instances",
              "--study", "1.2.840.STUDY"),
    )
    assert code == 2
    assert "--series" in err
    assert rec == {}


# ── failure exit codes ────────────────────────────────────────────────────────

def test_bad_basic_auth_target_exits_two(monkeypatch, capsys):
    # --basic without a colon is rejected in target_from_args, before a client
    # is built — a usage error (exit 2), not a query failure.
    rec: dict = {}
    code, _, err = _run(
        monkeypatch, capsys, record=rec,
        argv=("https://pacs:8042/dicom-web", "--basic", "nocolon"),
    )
    assert code == 2
    assert "--basic" in err
    assert rec == {}


def test_query_that_raises_exits_one(monkeypatch, capsys):
    code, _, err = _run(monkeypatch, capsys, raises=RuntimeError("boom"))
    assert code == 1
    assert "Query failed" in err
    assert "boom" in err


# ── filter parsing ────────────────────────────────────────────────────────────

def test_filters_are_split_on_first_equals_and_threaded(monkeypatch, capsys):
    rec: dict = {}
    code, _, _ = _run(
        monkeypatch, capsys, rows=[{"a": "1"}], record=rec,
        argv=("https://pacs:8042/dicom-web",
              "-f", "PatientID=123", "-f", "StudyDate=20260101-20261231"),
    )
    assert code == 0
    # studies: args are (filters, limit)
    filters = rec["args"][0]
    assert filters == {"PatientID": "123", "StudyDate": "20260101-20261231"}


def test_filter_value_may_contain_equals(monkeypatch, capsys):
    rec: dict = {}
    code, _, _ = _run(
        monkeypatch, capsys, rows=[{"a": "1"}], record=rec,
        argv=("https://pacs:8042/dicom-web", "-f", "k=a=b"),
    )
    assert code == 0
    assert rec["args"][0] == {"k": "a=b"}


def test_filter_token_without_equals_is_dropped(monkeypatch, capsys):
    rec: dict = {}
    code, _, _ = _run(
        monkeypatch, capsys, rows=[{"a": "1"}], record=rec,
        argv=("https://pacs:8042/dicom-web", "-f", "garbage"),
    )
    assert code == 0
    assert rec["args"][0] == {}


# ── limit sentinel ────────────────────────────────────────────────────────────

def test_limit_zero_is_passed_as_none(monkeypatch, capsys):
    # 0 is the "server default" sentinel; the command maps it to None.
    rec: dict = {}
    code, _, _ = _run(monkeypatch, capsys, rows=[{"a": "1"}], record=rec)
    assert code == 0
    assert rec["args"][1] is None


def test_explicit_limit_is_passed_through(monkeypatch, capsys):
    rec: dict = {}
    code, _, _ = _run(
        monkeypatch, capsys, rows=[{"a": "1"}], record=rec,
        argv=("https://pacs:8042/dicom-web", "--limit", "5"),
    )
    assert code == 0
    assert rec["args"][1] == 5
