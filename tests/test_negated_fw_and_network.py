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

"""A network in a negated list is excluded for the firewall's traffic too.

A rule that accepts "not to this address of the firewall and not into
that network" is split into a copy for the traffic to the firewall and
one for the rest. Firewall Builder hands the first copy the firewall's
objects and the second copy the others (PolicyCompiler_ipt.cpp,
splitIfDstNegAndFw and splitIfSrcNegAndFw). A network is not one of the
firewall's objects, but it can hold another address of the firewall, and
the copy for the traffic to the firewall then accepts what the rule
excludes. That copy keeps the whole list.

The copy for the other chains is the one Firewall Builder writes, and so
is the split of a list of firewall objects only.
"""

import re

import pytest

from .conftest import _find_fixture

_FIXTURE = 'negated_fw_and_network'

# Address family -> (address of the firewall, network holding another one).
_EXCLUDED = {
    'ip': ('192.0.2.1', '198.51.100.0/24'),
    'ip6': ('2001:db8:1::1', '2001:db8:2::/64'),
}


def _nft_chains(text: str) -> dict[str, list[str]]:
    chains: dict[str, list[str]] = {}
    current = None
    for line in text.splitlines():
        m = re.match(r'\s+chain (\w+) \{', line)
        if m:
            current = m.group(1)
            continue
        if current and line.strip() and not line.strip().startswith('#'):
            chains.setdefault(current, []).append(line.strip())
    return chains


def _ipt_returns(text: str, builtin: str, port: int, flag: str) -> list[set[str]]:
    """Return what each chain `builtin` jumps to for `port` returns on.

    One set per address family, IPv4 first. The script holds one restore
    stream per family and both use the same chain names, so each stream
    is read on its own.
    """
    found = []
    for stream in text.split('echo COMMIT'):
        rules = re.findall(r'echo "(-A [^"]*)"', stream)
        for rule in rules:
            m = re.match(rf'-A {builtin} .*--dport {port} .*-j (\S+)', rule)
            if not m:
                continue
            chain = re.escape(m.group(1))
            returns = (
                re.match(rf'-A {chain}\s+{flag}\s+(\S+)\s+-j RETURN', x) for x in rules
            )
            found.append({r.group(1) for r in returns if r})
    return found


@pytest.fixture()
def nft(compile_nft, tmp_path):
    out = compile_nft(_find_fixture(_FIXTURE), 'fw-test', tmp_path).read_text()
    return _nft_chains(out)


@pytest.fixture()
def ipt(compile_ipt, tmp_path):
    return compile_ipt(_find_fixture(_FIXTURE), 'fw-test', tmp_path).read_text()


@pytest.mark.parametrize('family', ['ip', 'ip6'])
@pytest.mark.parametrize(
    ('chain', 'side', 'port'), [('input', 'daddr', 443), ('output', 'saddr', 22)]
)
def test_nft_firewall_side_excludes_the_whole_list(nft, chain, family, side, port):
    address, network = _EXCLUDED[family]
    wanted = f'{family} {side} != {{ {address}, {network} }} tcp dport {port} '
    assert any(
        line.startswith(wanted) and line.endswith('accept') for line in nft[chain]
    )


@pytest.mark.parametrize('family', ['ip', 'ip6'])
@pytest.mark.parametrize(
    ('chains', 'side', 'port'),
    [(('forward', 'output'), 'daddr', 443), (('input', 'forward'), 'saddr', 22)],
)
def test_nft_other_chains_exclude_the_network(nft, chains, family, side, port):
    wanted = f'{family} {side} != {_EXCLUDED[family][1]} tcp dport {port} '
    for chain in chains:
        assert any(
            line.startswith(wanted) and line.endswith('accept') for line in nft[chain]
        ), chain


@pytest.mark.parametrize(
    ('builtin', 'flag', 'port'), [('INPUT', '-d', 443), ('OUTPUT', '-s', 22)]
)
def test_ipt_firewall_side_excludes_the_whole_list(ipt, builtin, flag, port):
    assert _ipt_returns(ipt, builtin, port, flag) == [
        set(_EXCLUDED['ip']),
        set(_EXCLUDED['ip6']),
    ]


@pytest.mark.parametrize(
    ('builtins', 'flag', 'port'),
    [(('FORWARD', 'OUTPUT'), '-d', 443), (('INPUT', 'FORWARD'), '-s', 22)],
)
def test_ipt_other_chains_exclude_the_network(ipt, builtins, flag, port):
    for builtin in builtins:
        assert _ipt_returns(ipt, builtin, port, flag) == [
            {_EXCLUDED['ip'][1]},
            {_EXCLUDED['ip6'][1]},
        ], builtin


def test_nft_firewall_only_list_is_split_as_before(nft):
    assert any(
        line.startswith('ip daddr != 192.0.2.1 tcp dport 8443 ')
        for line in nft['input']
    )
    for chain in ('forward', 'output'):
        assert any(line.startswith('tcp dport 8443 ') for line in nft[chain])
        assert not any('daddr' in line and '8443' in line for line in nft[chain])


def test_ipt_firewall_only_list_is_split_as_before(ipt):
    assert _ipt_returns(ipt, 'INPUT', 8443, '-d') == [
        {'192.0.2.1'},
        {'2001:db8:1::1'},
    ]
    for builtin in ('FORWARD', 'OUTPUT'):
        assert (
            len(re.findall(rf'-A {builtin} [^"]*--dport 8443 [^"]*-j ACCEPT', ipt)) == 2
        )
