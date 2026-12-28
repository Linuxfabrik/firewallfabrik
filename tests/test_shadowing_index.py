# Copyright (C) 2026 Linuxfabrik <info@linuxfabrik.ch>
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 2 of the License, or
# (at your option) any later version.
#
# On Debian systems, the complete text of the GNU General Public License
# version 2 can be found in /usr/share/common-licenses/GPL-2.
#
# SPDX-License-Identifier: GPL-2.0-or-later

"""The index must retain exactly the covering candidates in source order."""

import itertools
import uuid
from types import SimpleNamespace

import pytest

from firewallfabrik.compiler._compiler import Compiler
from firewallfabrik.compiler.processors._generic import DetectShadowing, _ShadowIndex
from firewallfabrik.core.objects import Address, Network, TCPService, UDPService
from tests.conftest import FIXTURES_DIR, _compile


def test_ordered_candidates_match_exhaustive_containment():
    detector = DetectShadowing()
    host = Address(
        id=uuid.uuid4(),
        name='host',
        inet_addr_mask={'address': '192.0.2.7', 'netmask': '255.255.255.255'},
    )
    net = Network(
        id=uuid.uuid4(),
        name='network',
        inet_addr_mask={'address': '192.0.2.0', 'netmask': '255.255.255.0'},
    )
    tcp = TCPService(id=uuid.uuid4(), name='tcp', data={})
    udp = UDPService(id=uuid.uuid4(), name='udp', data={})
    # Revisit each key after inserting new covering values. The second round
    # must also see all earlier occurrences of the same combination.
    addresses = [[host], [net], []]
    services = [[tcp], [udp], []]
    combinations = list(itertools.product(addresses, addresses, services))
    for i, (src, dst, srv) in enumerate(combinations * 2):
        rule = SimpleNamespace(src=src, dst=dst, srv=srv)
        expected = [
            id(prev)
            for prev in detector._rules_seen
            if detector._element_shadows(prev.src, rule.src)
            and detector._element_shadows(prev.dst, rule.dst)
            and detector._srv_element_shadows(prev.srv, rule.srv)
        ]
        candidates = list(detector._candidates(rule))
        if i >= len(combinations):
            assert [id(prev) for prev in candidates] == expected
        else:
            # A cold slot may admit extra candidates but cannot lose a match.
            assert [id(prev) for prev in candidates if id(prev) in expected] == expected
        detector._rules_seen.append(rule)


def test_ordered_pairs_need_no_algebraic_properties():
    # a covers b and b covers c, but a does not cover c. Only c covers
    # itself. Distinct instances can carry the same database identifier.
    a, b, c = (SimpleNamespace(id=None) for _ in range(3))

    def covers(left, right):
        return (
            (left[0] is a and right[0] is b)
            or (left[0] is b and right[0] is c)
            or (left[0] is c and right[0] is c)
        )

    index = _ShadowIndex(covers)
    seen = []
    for value in (b, a, b, c, c, a, b, c):
        expected = sum(
            1 << i for i, prior in enumerate(seen) if covers([prior], [value])
        )
        mask = index.query_and_add([value], 1 << len(seen))
        if any(value is prior for prior in seen):
            assert mask == expected
        else:
            assert mask == (1 << len(seen)) - 1
        seen.append(value)


@pytest.mark.parametrize('platform', ['ipt', 'nft'])
def test_fixture_warnings_match_the_exhaustive_pass(monkeypatch, tmp_path, platform):
    fixture = FIXTURES_DIR / 'compiler-tests.fwf'
    warnings = []
    original = Compiler.warning

    def capture(compiler, rule_or_msg, msg=None):
        warnings.append(msg if msg is not None else rule_or_msg)
        return original(compiler, rule_or_msg, msg)

    monkeypatch.setattr(Compiler, 'warning', capture)
    _compile(fixture, 'fw-shadowing', tmp_path, platform)
    indexed = warnings.copy()
    warnings.clear()
    monkeypatch.setattr(
        DetectShadowing,
        '_candidates',
        lambda detector, rule: iter(detector._rules_seen),
    )
    _compile(fixture, 'fw-shadowing', tmp_path, platform)
    assert any(' shadows rule ' in warning for warning in warnings)
    assert indexed == warnings


def test_full_index_leaves_all_earlier_rules_for_the_final_check(monkeypatch):
    monkeypatch.setattr(_ShadowIndex, '_MAX_ELEMENTS', 2)
    index = _ShadowIndex(lambda left, right: False)
    a, b = object(), object()
    assert index.query_and_add([a], 1) == 0
    assert index.query_and_add([b], 2) == 1
    assert index.query_and_add([a], 4) == 3
    assert index.query_and_add([object()], 8) == 7


def test_first_occurrences_do_not_trigger_pairwise_scans():
    def unexpected_comparison(left, right):
        pytest.fail('distinct elements should be checked by the ordinary pass')

    index = _ShadowIndex(unexpected_comparison)
    for position in range(100):
        bit = 1 << position
        assert index.query_and_add([object()], bit) == bit - 1
