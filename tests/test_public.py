"""Public contract tests for the MMS association handler."""

from __future__ import annotations

import pytest

from mmsassoc import (
    MmsError,
    PolicyError,
    dispatch,
    negotiate,
    new_association,
    parse_apdu,
    parse_policy,
)

POLICY = parse_policy(
    """
version 1
max_pdu 4096
max_outstanding 2
services read write
allow IED1/MMXU1.Pos
"""
)


def active():
    state = new_association()
    event = negotiate(state, parse_apdu("initiate 1 1 65000 read|write"), POLICY)
    assert event.action == "accept"
    return state


def test_apdu_fields_and_canonical_encoding() -> None:
    apdu = parse_apdu("initiate 1 3 65000 read|write|report")
    assert (apdu.kind, apdu.invoke, apdu.version, apdu.max_pdu) == (
        "initiate",
        1,
        3,
        65000,
    )
    assert apdu.services == ("read", "write", "report")
    confirmed = parse_apdu("confirmed 2 read IED1/MMXU1.Pos -")
    assert (confirmed.service, confirmed.variable) == ("read", "IED1/MMXU1.Pos")
    for bad in (
        "initiate 007 3 65000 read",
        "initiate 1 3 65000 write|read",
        "initiate 1 3 65000 read|read",
        "confirmed 2 read ../x -",
        "response 2 maybe - -",
        "release 3 - -",
        "Initiate 1 3 65000 read",
    ):
        with pytest.raises(MmsError):
            parse_apdu(bad)


def test_negotiation_covers_version_size_and_services() -> None:
    state = new_association()
    newer = negotiate(state, parse_apdu("initiate 1 3 65000 read|write"), POLICY)
    assert newer.action == "reject"
    assert state.phase == "new"
    state = new_association()
    good = negotiate(state, parse_apdu("initiate 2 1 65000 read|write"), POLICY)
    assert good.action == "accept"
    assert (state.version, state.max_pdu, state.services) == (1, 4096, ("read", "write"))
    state = new_association()
    unoffered = negotiate(state, parse_apdu("initiate 3 1 65000 read|file"), POLICY)
    assert unoffered.action == "reject"


def test_confirmed_requests_need_negotiation_and_authorization() -> None:
    state = new_association()
    early = dispatch(state, parse_apdu("confirmed 1 read IED1/MMXU1.Pos -"), POLICY)
    assert (early.action, early.reason) == (
        "reject",
        "the association is not established",
    )
    state = active()
    denied = dispatch(state, parse_apdu("confirmed 2 read IED9/MMXU1.Pos -"), POLICY)
    assert denied.action == "reject"
    assert state.outstanding == set()
    allowed = dispatch(state, parse_apdu("confirmed 3 read IED1/MMXU1.Pos -"), POLICY)
    assert allowed.action == "accept"
    assert state.outstanding == {3}


def test_invoke_window_matches_requests_with_responses() -> None:
    state = active()
    first = dispatch(state, parse_apdu("confirmed 7 read IED1/MMXU1.Pos -"), POLICY)
    duplicate = dispatch(state, parse_apdu("confirmed 7 read IED1/MMXU1.Pos -"), POLICY)
    unknown = dispatch(state, parse_apdu("response 9 ok - -"), POLICY)
    matched = dispatch(state, parse_apdu("response 7 ok - -"), POLICY)
    assert (first.action, duplicate.action, unknown.action, matched.action) == (
        "accept",
        "reject",
        "reject",
        "accept",
    )
    assert state.outstanding == set()


def test_release_requires_an_empty_window_and_is_terminal() -> None:
    state = active()
    dispatch(state, parse_apdu("confirmed 3 read IED1/MMXU1.Pos -"), POLICY)
    busy = dispatch(state, parse_apdu("release 4 - - -"), POLICY)
    assert busy.action == "reject"
    assert state.outstanding == {3}
    dispatch(state, parse_apdu("response 3 ok - -"), POLICY)
    released = dispatch(state, parse_apdu("release 5 - - -"), POLICY)
    assert released.action == "accept"
    late = dispatch(state, parse_apdu("confirmed 6 read IED1/MMXU1.Pos -"), POLICY)
    assert late.action == "reject"
    assert state.phase == "released"
    with pytest.raises(PolicyError):
        parse_policy("version 1\nmax_pdu 4096")