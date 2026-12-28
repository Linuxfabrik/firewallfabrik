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

"""A rule that excludes interfaces matches on every other device.

"Not eth0, not eth1" is written as that on both platforms: one
`iifname != { "eth0", "eth1" }` on nftables, and on iptables a chain
that returns for each of the two and acts on what is left. The loopback
and an interface created while the firewall runs are among "every other
device" (#243).

Firewall Builder says one negated interface the same way and replaces
several by the other interfaces of the firewall object
(`Compiler::fullInterfaceNegationInRE`), which leaves those out.

Two things follow from "every other device" and hold for one negated
interface as well: the addresses of the excluded interface do not decide
whether the rule exists for an address family, and "not the loopback" is
not a rule about the loopback.
"""

import re
import uuid

import pytest

from firewallfabrik.compiler._comp_rule import CompRule
from firewallfabrik.compiler._rule_processor import BasicRuleProcessor
from firewallfabrik.compiler.processors._generic import DetectShadowing
from firewallfabrik.compiler.processors._policy import (
    InterfacePolicyRules,
    ItfNegation,
)
from firewallfabrik.core.objects import Interface, PolicyAction, TCPService

from .conftest import _find_fixture

_FIXTURE = 'negated_interfaces'

# Port of the rule -> (direction keyword on nft, flag on ipt, excluded).
_SEVERAL = {
    22: ('iifname', '-i', {'eth0', 'eth1'}),
    443: ('oifname', '-o', {'eth1', 'eth2'}),
}


def _nft_rules(text: str) -> dict[str, dict[str, list[str]]]:
    """Rules per address family and chain.

    Both families share a chain, and each rule names its own.
    """
    rules: dict[str, dict[str, list[str]]] = {'ip': {}, 'ip6': {}}
    chain = None
    for line in text.splitlines():
        m = re.match(r'\s+chain (\w+) \{', line)
        if m:
            chain = m.group(1)
            continue
        m = re.search(r' meta nfproto ipv([46]) ', line)
        if chain and m:
            family = 'ip' if m.group(1) == '4' else 'ip6'
            rules[family].setdefault(chain, []).append(line.strip())
    return rules


def _ipt_streams(text: str) -> list[list[str]]:
    """The rules of the filter table of each address family, IPv4 first."""
    streams = [
        re.findall(r'echo "(-A [^"]*)"', stream) for stream in text.split('echo COMMIT')
    ]
    return [
        rules for rules in streams if any(r.startswith('-A FORWARD ') for r in rules)
    ]


def _ipt_chain_of(rules: list[str], builtin: str, port: int) -> str | None:
    for rule in rules:
        m = re.match(rf'-A {builtin} .*--dport {port} .*-j (\S+)', rule)
        if m:
            return m.group(1)
    return None


@pytest.fixture()
def nft(compile_nft, tmp_path):
    out = compile_nft(_find_fixture(_FIXTURE), 'fw-test', tmp_path).read_text()
    return _nft_rules(out)


@pytest.fixture()
def ipt(compile_ipt, tmp_path):
    out = compile_ipt(_find_fixture(_FIXTURE), 'fw-test', tmp_path).read_text()
    return _ipt_streams(out)


@pytest.mark.parametrize('family', ['ip', 'ip6'])
@pytest.mark.parametrize(
    ('port', 'chains'), [(22, ('input', 'forward')), (443, ('forward', 'output'))]
)
def test_nft_excludes_several_interfaces_in_one_rule(nft, family, port, chains):
    keyword, _flag, excluded = _SEVERAL[port]
    names = ', '.join(f'"{name}"' for name in sorted(excluded))
    wanted = f'{keyword} != {{ {names} }} tcp dport {port} '
    for chain in chains:
        rules = [r for r in nft[family][chain] if f'tcp dport {port} ' in r]
        assert len(rules) == 1, chain
        assert rules[0].startswith(wanted), chain
        assert rules[0].endswith('accept'), chain


@pytest.mark.parametrize('stream', [0, 1], ids=['ip', 'ip6'])
@pytest.mark.parametrize(
    ('port', 'builtins'), [(22, ('INPUT', 'FORWARD')), (443, ('FORWARD', 'OUTPUT'))]
)
def test_ipt_returns_for_each_excluded_interface(ipt, stream, port, builtins):
    _keyword, flag, excluded = _SEVERAL[port]
    rules = ipt[stream]
    chains = {_ipt_chain_of(rules, builtin, port) for builtin in builtins}
    assert len(chains) == 1
    chain = re.escape(chains.pop())

    in_chain = [r for r in rules if re.match(rf'-A {chain}\s', r)]
    returns = [
        re.match(rf'-A {chain}\s+{flag}\s+(\S+)\s+-j RETURN$', r) for r in in_chain[:-1]
    ]
    assert all(returns)
    assert {m.group(1) for m in returns} == excluded
    assert re.match(rf'-A {chain}\s+-j ACCEPT$', in_chain[-1])


@pytest.mark.parametrize('stream', [0, 1], ids=['ip', 'ip6'])
def test_ipt_both_directions_get_a_chain_each(ipt, stream):
    rules = ipt[stream]
    inbound = _ipt_chain_of(rules, 'INPUT', 23)
    outbound = _ipt_chain_of(rules, 'OUTPUT', 23)
    assert inbound and outbound and inbound != outbound
    for chain, flag in ((inbound, '-i'), (outbound, '-o')):
        found = re.findall(
            rf'-A {re.escape(chain)}\s+{flag}\s+(\S+)\s+-j RETURN', '\n'.join(rules)
        )
        assert set(found) == {'eth0', 'eth2'}


@pytest.mark.parametrize('family', ['ip', 'ip6'])
def test_nft_keeps_the_rule_whatever_addresses_the_interface_has(nft, family):
    """eth1 has no IPv6 address, and "not eth1" is not about eth1."""
    for chain in ('input', 'forward'):
        assert any(
            r.startswith('iifname != "eth1" tcp dport 25 ') for r in nft[family][chain]
        ), chain


@pytest.mark.parametrize('stream', [0, 1], ids=['ip', 'ip6'])
def test_ipt_keeps_the_rule_whatever_addresses_the_interface_has(ipt, stream):
    for builtin in ('INPUT', 'FORWARD'):
        assert any(
            re.match(rf'-A {builtin} ! -i eth1 .*--dport 25 .*-j ACCEPT', r)
            for r in ipt[stream]
        ), builtin


@pytest.mark.parametrize('family', ['ip', 'ip6'])
def test_nft_not_the_loopback_covers_forwarded_traffic(nft, family):
    for chain in ('input', 'forward'):
        assert any(
            r.startswith('iif != "lo" tcp dport 143 ') for r in nft[family][chain]
        ), chain


@pytest.mark.parametrize('stream', [0, 1], ids=['ip', 'ip6'])
def test_ipt_not_the_loopback_covers_forwarded_traffic(ipt, stream):
    for builtin in ('INPUT', 'FORWARD'):
        assert any(
            re.match(rf'-A {builtin} ! -i lo .*--dport 143 .*-j DROP', r)
            for r in ipt[stream]
        ), builtin


def test_ipt_helper_assignment_keeps_its_service(compile_ipt, tmp_path):
    """The assignment is no part of the chain and still names the port."""
    out = compile_ipt(_find_fixture(_FIXTURE), 'fw-test', tmp_path).read_text()
    assignments = re.findall(r'echo "(-A [^"]*-j CT --helper ftp)"', out)
    assert (
        assignments == ['-A PREROUTING -p tcp -m tcp --dport 21 -j CT --helper ftp'] * 2
    )


@pytest.mark.parametrize('family', ['ip', 'ip6'])
def test_nft_helper_assignment_excludes_the_interfaces_too(nft, family):
    assignments = [
        rule
        for rules in nft[family].values()
        for rule in rules
        if rule.endswith('ct helper set "fwf_ftp_tcp"')
    ]
    assert assignments
    for rule in assignments:
        assert rule.startswith('iifname != { "eth0", "eth1" } tcp dport 21 ')


# -- Shadowing: the pass still lists the firewall's other interfaces. --

ETH0 = Interface(id=uuid.uuid4(), name='eth0')
ETH1 = Interface(id=uuid.uuid4(), name='eth1')
ETH2 = Interface(id=uuid.uuid4(), name='eth2')
LO = Interface(id=uuid.uuid4(), name='lo')


class _Firewall:
    interfaces = (ETH0, ETH1, ETH2, LO)

    def get_option(self, _key, default=None):
        return default


class _Compiler:
    def __init__(self) -> None:
        self.fw = _Firewall()
        self.warnings: list[str] = []

    def warning(self, msg, *args) -> None:
        self.warnings.append(msg if isinstance(msg, str) else str(args))


class _Feeder(BasicRuleProcessor):
    def __init__(self, rules):
        super().__init__(name='Feeder')
        self.tmp_queue.extend(rules)

    def process_next(self) -> bool:
        return False


def _rule(position, interfaces, negated):
    srv = TCPService(id=uuid.uuid4(), name='http')
    srv.dst_range_start = srv.dst_range_end = 80
    rule = CompRule(
        id=uuid.uuid4(),
        type='PolicyRule',
        position=position,
        label=f'{position} (global)',
        comment='',
        options={},
        negations={'itf': negated},
        action=PolicyAction.Accept,
    )
    rule.abs_rule_number = position
    rule.itf = list(interfaces)
    rule.srv = [srv]
    return rule


def _shadowing_warnings(rules):
    compiler = _Compiler()
    source = _Feeder(rules)
    for processor in (
        ItfNegation('process negation in Itf'),
        InterfacePolicyRules('process interface policy rules'),
        DetectShadowing('Detect shadowing'),
    ):
        processor.set_context(compiler)
        processor.set_data_source(source)
        while processor.process_next():
            pass
        source = processor
    return compiler.warnings


def test_a_rule_on_one_interface_does_not_shadow_one_that_excludes_the_others():
    """ "Not eth0, not eth1" also matches on the loopback, which eth2 is not."""
    above = _rule(0, [ETH2], negated=False)
    below = _rule(1, [ETH0, ETH1], negated=True)
    assert _shadowing_warnings([above, below]) == []


def test_a_rule_on_every_interface_shadows_one_that_excludes_some():
    above = _rule(0, [], negated=False)
    below = _rule(1, [ETH0, ETH1], negated=True)
    assert _shadowing_warnings([above, below])


def test_a_rule_that_excludes_less_shadows_one_that_excludes_more():
    above = _rule(0, [ETH0], negated=True)
    below = _rule(1, [ETH0, ETH1], negated=True)
    assert _shadowing_warnings([above, below])


def test_a_rule_that_excludes_more_does_not_shadow_one_that_excludes_less():
    """ "Not eth0" matches on eth1, which the rule above leaves out."""
    above = _rule(0, [ETH0, ETH1], negated=True)
    below = _rule(1, [ETH0], negated=True)
    assert _shadowing_warnings([above, below]) == []
