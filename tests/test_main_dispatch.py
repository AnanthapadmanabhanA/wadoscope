"""Tests for the top-level command dispatcher in ``wadoscope.__main__``.

The dispatcher is the single routing point for every subcommand: it maps a
command name to a module, rewrites ``sys.argv`` for that command, and calls its
``main``. A regression here (a stale registry entry, a wrong exit code, a broken
argv rewrite) breaks *every* command at once, so these tests lock in the exit
codes and the registry integrity. They run fully in-process — no network, no
subprocess — by faking ``sys.argv`` and, for the dispatch case, replacing the
target command's ``main`` with a recorder.
"""
from __future__ import annotations

import importlib

import pytest

import wadoscope.__main__ as cli


def _run(argv, monkeypatch):
    """Invoke ``cli.main`` with a fake argv; return the ``SystemExit`` code."""
    monkeypatch.setattr(cli.sys, "argv", ["wadoscope", *argv])
    with pytest.raises(SystemExit) as exc:
        cli.main()
    return exc.value.code


def test_no_args_prints_usage_and_exits_zero(monkeypatch, capsys):
    assert _run([], monkeypatch) == 0
    err = capsys.readouterr().err
    assert "usage: python -m wadoscope" in err
    # usage lists both the dicomweb and the web-layer-check groups
    assert "dicomweb:" in err
    assert "web-layer checks:" in err


@pytest.mark.parametrize("flag", ["-h", "--help"])
def test_help_flag_exits_zero(flag, monkeypatch, capsys):
    assert _run([flag], monkeypatch) == 0
    assert "usage: python -m wadoscope" in capsys.readouterr().err


@pytest.mark.parametrize("flag", ["-V", "--version"])
def test_version_flag_prints_version_in_process(flag, monkeypatch, capsys):
    from wadoscope.version import __version__

    assert _run([flag], monkeypatch) == 0
    out = capsys.readouterr().out
    assert "wadoscope" in out.lower()
    assert __version__ in out


def test_unknown_command_exits_one_and_lists_available(monkeypatch, capsys):
    assert _run(["definitely-not-a-command"], monkeypatch) == 1
    err = capsys.readouterr().err
    assert "Unknown command" in err
    # the error message points the user at the real command names
    assert "discover" in err and "xss" in err


def test_dispatch_routes_to_module_and_rewrites_argv(monkeypatch):
    """A known command is dispatched to its module with argv rewritten to
    ``["wadoscope <cmd>", *rest]`` so the subcommand's own argparse sees a
    clean prog name and only its own options."""
    mod = importlib.import_module("wadoscope.commands.query")
    seen = {}

    def recorder(argv=None):
        # capture the process-level argv the dispatcher handed us
        seen["argv"] = list(cli.sys.argv)
        seen["called"] = True

    monkeypatch.setattr(mod, "main", recorder)
    monkeypatch.setattr(cli.sys, "argv", ["wadoscope", "query", "--limit", "5"])

    # dispatch returns normally (the recorder does not call sys.exit)
    cli.main()

    assert seen.get("called") is True
    assert seen["argv"] == ["wadoscope query", "--limit", "5"]


def test_registry_entries_are_importable_and_expose_main():
    """Every registered command must point at an importable module that
    exposes a callable ``main`` — this catches a typo'd module path or a
    command added to the registry without a working entry point."""
    assert set(cli._ALL) == set(cli._RECON) | set(cli._CHECKS)
    # the two groups are disjoint (no command registered twice)
    assert set(cli._RECON).isdisjoint(cli._CHECKS)
    assert cli._ALL, "command registry must not be empty"

    for name, (module_path, desc) in cli._ALL.items():
        mod = importlib.import_module(module_path)
        assert callable(getattr(mod, "main", None)), f"{name} -> {module_path} has no main()"
        assert desc.strip(), f"{name} has an empty description"
