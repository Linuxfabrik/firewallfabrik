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

"""An error about a rule says what became of the rule (#167).

"Interface "eth0" has no addresses" names a fault and leaves the
administrator guessing whether the Deny rule it is about is in the script,
written differently, or gone.  Every `error(rule, message)` in the
compilers therefore ends in what happened - "the rule is left out", "the
rule is written without it" - or in what to do instead.

The check reads the source: a message put together at run time passes
when its last part is computed, which is how the endings that depend on
the rule are written (`_fate_without_address`).
"""

import ast
import uuid
from pathlib import Path

import pytest

from firewallfabrik.compiler._comp_rule import CompRule
from firewallfabrik.compiler._rule_processor import BasicRuleProcessor
from firewallfabrik.compiler.processors._policy import AddressRangesInSrc
from firewallfabrik.core.objects import AddressRange
from firewallfabrik.platforms.iptables._nat_print_rule import NATPrintRule
from firewallfabrik.platforms.iptables._print_rule import PrintRule

SRC = Path(__file__).resolve().parent.parent / 'src' / 'firewallfabrik'

#: What a message may say about the rule.
SAYS = (
    'has no effect',
    'is ignored',
    'left out',
    'not written for',
    'remove the rule',
    'split it',
    'written without',
)


def _text(node: ast.AST) -> str | None:
    """The literal text of a message, None when its ending is computed."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        if node.values and isinstance(node.values[-1], ast.FormattedValue):
            return None
        return ''.join(
            _text(value) or '' if not isinstance(value, ast.FormattedValue) else '{}'
            for value in node.values
        )
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        right = _text(node.right)
        left = _text(node.left)
        return None if right is None else (left or '') + right
    return None


def _silent_messages() -> list[str]:
    found = []
    for path in sorted(SRC.rglob('*.py')):
        for node in ast.walk(ast.parse(path.read_text())):
            if not (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == 'error'
                and len(node.args) == 2
            ):
                continue
            message = _text(node.args[1])
            if message is None:
                continue
            if not any(phrase in message.lower() for phrase in SAYS):
                found.append(f'{path.relative_to(SRC)}:{node.lineno}: {message}')
    return found


def test_every_error_about_a_rule_says_what_became_of_the_rule():
    silent = _silent_messages()
    assert not silent, '\n'.join(silent)


def test_the_check_finds_a_message_that_does_not():
    tree = ast.parse("self.compiler.error(rule, 'Interface has no addresses')")
    call = tree.body[0].value
    assert _text(call.args[1]) == 'Interface has no addresses'
    assert not any(phrase in _text(call.args[1]).lower() for phrase in SAYS)


def _rule(target: str) -> CompRule:
    rule = CompRule(
        id=uuid.uuid4(),
        type='PolicyRule',
        position=0,
        label='0 (global)',
        comment='',
        options={},
        negations={},
        action=None,
    )
    rule.ipt_target = target
    return rule


@pytest.mark.parametrize('printer', [PrintRule, NATPrintRule])
def test_an_iptables_rule_that_lost_its_address_says_which_of_the_two(printer):
    """The copy for the object goes; a RETURN of a negation chain stays."""
    assert printer._fate_without_address(_rule('ACCEPT')) == (
        '; the rule is not written for this address'
    )
    assert printer._fate_without_address(_rule('RETURN')) == (
        '; the rule has no effect'
    )


class _Feeder(BasicRuleProcessor):
    def __init__(self, rules):
        super().__init__(name='Feeder')
        for rule in rules:
            self.tmp_queue.append(rule)

    def process_next(self) -> bool:
        return False


class _Compiler:
    def __init__(self) -> None:
        self.errors: list[str] = []

    def error(self, _rule, msg: str = '') -> None:
        self.errors.append(msg)


def _range(start: str, end: str) -> AddressRange:
    obj = AddressRange()
    obj.name = 'range'
    obj.start_address = {'address': start}
    obj.end_address = {'address': end}
    return obj


def _expand(start: str, end: str):
    rule = _rule('ACCEPT')
    rule.src = [_range(start, end)]
    proc = AddressRangesInSrc('ranges in Src')
    proc.compiler = _Compiler()
    proc.set_data_source(_Feeder([rule]))
    assert proc.process_next() is True
    return list(proc.tmp_queue), proc.compiler.errors


def test_a_range_across_two_address_families_costs_the_rule():
    """It used to stay in the rule, for iptables to refuse in the script."""
    out, errors = _expand('192.0.2.1', '2001:db8::1')
    assert not out
    assert errors == [
        'Address range "range" does not name two addresses of the same '
        'family. The rule is left out'
    ]


def test_a_range_of_one_family_is_expanded_as_before():
    out, errors = _expand('192.0.2.0', '192.0.2.255')
    assert len(out) == 1
    assert not errors
