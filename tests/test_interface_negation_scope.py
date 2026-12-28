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

"""What the list of a firewall's "other interfaces" holds.

Firewall Builder reads "not these interfaces" as the firewall's *other*
protected interfaces: `Compiler::fullInterfaceNegationInRE` collects the
interfaces of the object tree and leaves out the loopback, the unprotected
ones (its bug #2710034), the bridge ports of a non-bridging firewall and the
cluster interfaces.

The policy rules no longer take that reading - they exclude the named
interfaces and match on every other device, see
`test_negated_interfaces.py` (#243). The list is still what the NAT
pipelines write for several negated interfaces, and what the shadowing
pass compares, so its content is pinned here, together with which
pipeline uses which reading.
"""

import uuid

import pytest

from firewallfabrik.compiler.processors._policy import (
    ItfNegation,
    SingleObjectNegationItf,
    expand_interface_negation,
)
from firewallfabrik.core.objects import Interface


def _interface(name: str, **kwargs) -> Interface:
    return Interface(id=uuid.uuid4(), name=name, **kwargs)


class _Firewall:
    def __init__(self, interfaces, options=None) -> None:
        self.interfaces = interfaces
        self.options = options or {}

    def get_option(self, key, default=None):
        return self.options.get(key, default)


class _Compiler:
    def __init__(self, fw) -> None:
        self.fw = fw
        self.messages: list[str] = []

    def warning(self, _rule, msg: str) -> None:
        self.messages.append(msg)


class _Rule:
    type = 'PolicyRule'

    def __init__(self, itf) -> None:
        self.itf = itf
        self.itf_single_object_negation = False
        self._neg = {'itf': True}

    def get_neg(self, slot):
        return self._neg.get(slot, False)

    def set_neg(self, slot, value):
        self._neg[slot] = value


ETH0 = _interface('eth0')
ETH1 = _interface('eth1')
ETH2 = _interface('eth2')
ETH3 = _interface('eth3')
LO = _interface('lo')
FW = _Firewall([ETH0, ETH1, ETH2, ETH3, LO])


def test_the_negation_leaves_the_loopback_out():
    """The reference output for firewall1 rule 7 names eth0 and eth2 only."""
    rule = _Rule([ETH1, ETH3])
    assert expand_interface_negation(_Compiler(FW), rule, 'itf')

    assert [iface.name for iface in rule.itf] == ['eth0', 'eth2']
    assert rule.get_neg('itf') is False


def test_the_negation_leaves_an_unprotected_interface_out():
    """The administrator asked for no rules on it at all."""
    unprotected = _interface('eth4', data={'unprotected': True})
    fw = _Firewall([ETH0, ETH1, ETH2, ETH3, LO, unprotected])
    rule = _Rule([ETH1, ETH3])

    assert expand_interface_negation(_Compiler(fw), rule, 'itf')

    assert [iface.name for iface in rule.itf] == ['eth0', 'eth2']


def test_the_negation_leaves_a_dedicated_failover_interface_out():
    """`Interface::isUnprotected()` answers for that checkbox as well.

    A dedicated failover link carries the cluster's heartbeat and nothing
    else, so Firewall Builder treats it exactly like an unprotected
    interface and writes no rule for it.
    """
    failover = _interface('eth4', data={'dedicated_failover': True})
    fw = _Firewall([ETH0, ETH1, ETH2, ETH3, LO, failover])
    rule = _Rule([ETH1, ETH3])

    assert expand_interface_negation(_Compiler(fw), rule, 'itf')

    assert [iface.name for iface in rule.itf] == ['eth0', 'eth2']


def test_the_negation_leaves_a_bridge_port_out_unless_the_firewall_bridges():
    """A routing firewall sees the packet on the bridge, not on the port."""
    bridge = _interface('br0', options={'type': 'bridge'})
    port = _interface('eth4', options={'type': 'ethernet'})
    port.parent_interface = bridge
    interfaces = [ETH0, ETH1, ETH2, ETH3, LO, bridge, port]

    rule = _Rule([ETH1, ETH3])
    assert expand_interface_negation(_Compiler(_Firewall(interfaces)), rule, 'itf')
    assert [iface.name for iface in rule.itf] == ['eth0', 'eth2', 'br0']

    bridging = _Firewall(interfaces, {'bridging_fw': True})
    rule = _Rule([ETH1, ETH3])
    assert expand_interface_negation(_Compiler(bridging), rule, 'itf')
    assert [iface.name for iface in rule.itf] == ['eth0', 'eth2', 'br0', 'eth4']


def test_the_negation_leaves_a_cluster_interface_out():
    """It belongs to the cluster, not to the member being compiled."""
    cluster_iface = _interface('eth4', options={'cluster_interface': True})
    fw = _Firewall([ETH0, ETH1, ETH2, ETH3, LO, cluster_iface])
    rule = _Rule([ETH1, ETH3])

    assert expand_interface_negation(_Compiler(fw), rule, 'itf')

    assert [iface.name for iface in rule.itf] == ['eth0', 'eth2']


def _pipeline_of(compiler_class):
    """The processor classes a compiler wires into its pipeline, by name."""
    import ast
    import inspect

    source = inspect.getsource(compiler_class.compile)
    return [
        call.args[0].func.id
        for call in ast.walk(ast.parse(source.lstrip()))
        if isinstance(call, ast.Call)
        and isinstance(call.func, ast.Attribute)
        and call.func.attr == 'add'
        and call.args
        and isinstance(call.args[0], ast.Call)
        and isinstance(call.args[0].func, ast.Name)
    ]


def _wired(platform: str, kind: str) -> list[str]:
    module = __import__(
        f'firewallfabrik.platforms.{platform}._{kind.lower()}_compiler',
        fromlist=['x'],
    )
    suffix = 'ipt' if platform == 'iptables' else 'nft'
    prefix = 'NAT' if kind == 'nat' else 'Policy'
    return _pipeline_of(getattr(module, f'{prefix}Compiler_{suffix}'))


def test_the_nftables_policy_pipeline_negates_in_the_rule():
    """`iifname != { ... }` takes any number of interfaces."""
    wired = _wired('nftables', 'policy')

    assert SingleObjectNegationItf.__name__ in wired
    assert ItfNegation.__name__ not in wired


def test_the_iptables_policy_pipeline_builds_its_chain_after_the_direction_split():
    """The RETURN rules say `-i` or `-o`, so the direction has to be known."""
    wired = _wired('iptables', 'policy')

    assert wired.index(SingleObjectNegationItf.__name__) < wired.index(
        'SplitIfIfaceAndDirectionBoth'
    )
    assert wired.index('SplitIfIfaceAndDirectionBoth') < wired.index('ItfNegation')


@pytest.mark.parametrize('platform', ['iptables', 'nftables'])
def test_both_nat_pipelines_list_the_other_interfaces(platform):
    wired = _wired(platform, 'nat')

    for single, several in (
        ('SingleObjectNegationItfInb', 'ItfInbNegation'),
        ('SingleObjectNegationItfOutb', 'ItfOutbNegation'),
    ):
        assert wired.index(single) < wired.index(several)


def test_a_single_negated_interface_stays_an_inline_negation():
    """Both tools can say "not this one", and fwbuilder says it too."""
    rule = _Rule([ETH1])
    proc = SingleObjectNegationItf('single')
    proc.compiler = _Compiler(FW)
    proc.set_data_source(_Feeder(rule))
    proc.process_next()

    assert rule.itf_single_object_negation is True
    assert [iface.name for iface in rule.itf] == ['eth1']


class _Feeder:
    def __init__(self, rule) -> None:
        self._rule = rule

    def get_next_rule(self):
        rule, self._rule = self._rule, None
        return rule
