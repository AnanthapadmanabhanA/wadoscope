"""Unit tests for the shared command wiring in ``commands/_common.py``.

``target_from_args`` turns argparse options into a :class:`WebTarget`, and owns
the ``--basic USER:PASS`` credential parsing that the individual commands rely
on.  ``parse_web_target`` (tested in ``test_target.py``) only ever sees already
split credentials, so the split/validation logic here is otherwise uncovered.
"""
from __future__ import annotations

import argparse

import pytest

from wadoscope.commands._common import target_from_args


def _opts(**kw):
    """Argparse-style options namespace with the fields the commands set."""
    base = dict(target="https://pacs.example.org/dicom-web",
                basic=None, bearer=None, insecure=False, timeout=30.0)
    base.update(kw)
    return argparse.Namespace(**base)


def test_no_credentials_is_auth_none():
    t = target_from_args(_opts())
    assert t.auth == "none"
    assert t.username == "" and t.password == "" and t.token == ""


def test_basic_splits_user_and_password():
    t = target_from_args(_opts(basic="alice:s3cret"))
    assert t.auth == "basic"
    assert t.username == "alice"
    assert t.password == "s3cret"


def test_basic_password_keeps_embedded_colons():
    # split(":", 1): a password containing ':' (common in generated secrets and
    # some tokens) must survive intact — only the first colon separates fields.
    t = target_from_args(_opts(basic="user:p:a:ss"))
    assert t.username == "user"
    assert t.password == "p:a:ss"


def test_basic_empty_password_is_allowed():
    t = target_from_args(_opts(basic="user:"))
    assert t.auth == "basic"
    assert t.username == "user"
    assert t.password == ""


def test_basic_without_colon_is_rejected():
    with pytest.raises(ValueError):
        target_from_args(_opts(basic="nocolon"))


def test_bearer_sets_token():
    t = target_from_args(_opts(bearer="abc.def.ghi"))
    assert t.auth == "bearer"
    assert t.token == "abc.def.ghi"


def test_bearer_takes_precedence_over_basic():
    # Both supplied: the token wins (parse_web_target prefers bearer), and the
    # basic creds are still carried on the target without flipping auth mode.
    t = target_from_args(_opts(basic="u:p", bearer="TOK"))
    assert t.auth == "bearer"
    assert t.token == "TOK"


def test_insecure_and_timeout_flow_through():
    t = target_from_args(_opts(insecure=True, timeout=5.0))
    assert t.verify_tls is False
    assert t.timeout == 5.0
