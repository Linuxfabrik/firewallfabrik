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

"""Service rule processors shared across platforms.

Corresponds to fwbuilder's ServiceRuleProcessors.cpp.
Provides the SeparateServiceObject base class and concrete subclasses
for splitting rules by service type, as well as service validation.
"""

from __future__ import annotations

from firewallfabrik.compiler._rule_processor import BasicRuleProcessor
from firewallfabrik.core.objects import (
    CustomService,
    ICMPService,
    IPService,
    PolicyAction,
    TagService,
    TCPService,
    UDPService,
    UserService,
    is_standard_library_object,
)
from firewallfabrik.platforms.linux._conntrack_helpers import service_helper
from firewallfabrik.platforms.linux._netfilter import custom_service_code


class SeparateServiceObject(BasicRuleProcessor):
    """Base class for separating service objects that match a condition.

    For each service in the rule's service element that satisfies
    ``condition()``, creates a new rule with just that service.
    Remaining (non-matching) services stay in the original rule.

    A **negated** element is left whole.  Its objects are not
    alternatives: "none of these" is a conjunction, so a rule per service
    says "not this *or* not that", which every packet satisfies as soon as
    two of the services differ - the rule then matches everything.  The
    nftables print rule excludes such an element in one rule
    (``print_negated_services``) and reports it where it cannot.  The
    iptables compiler never gets here with a negated element: its
    ``SrvNegation`` has moved the services into a temporary chain long
    before, which is what makes the conjunction on that platform.

    Corresponds to C++ ``Compiler::separateServiceObject``.
    """

    def condition(self, srv) -> bool:
        """Return True if this service should be separated."""
        raise NotImplementedError

    def process_next(self) -> bool:
        rule = self.prev_processor.get_next_rule()
        if rule is None:
            return False

        # Use srv for policy rules, osrv for NAT rules
        slot = 'srv' if rule.type == 'PolicyRule' else 'osrv'
        services = getattr(rule, slot)

        negated = rule.get_neg(slot) or bool(
            getattr(rule, f'{slot}_single_object_negation', False)
        )
        if len(services) <= 1 or negated:
            self.tmp_queue.append(rule)
            return True

        # Separate matching services into individual rules
        separated = []
        for srv in services:
            if self.condition(srv):
                r = rule.clone()
                setattr(r, slot, [srv])
                self.tmp_queue.append(r)
                separated.append(srv)

        # Remove separated services from the original
        remaining = [s for s in services if s not in separated]
        setattr(rule, slot, remaining)

        if remaining:
            self.tmp_queue.append(rule)

        return True


class SeparateSrcPort(SeparateServiceObject):
    """Separate TCP/UDP services that specify source ports.

    Services with source ports cannot be combined with destination-only
    services in multiport matching.

    Corresponds to C++ ``Compiler::separateSrcPort``.
    """

    def condition(self, srv) -> bool:
        if not isinstance(srv, (TCPService, UDPService)):
            return False
        srs = srv.src_range_start or 0
        sre = srv.src_range_end or 0
        if srs != 0 and sre == 0:
            sre = srs
        return srs != 0 or sre != 0


class SeparateSrcAndDstPort(SeparateServiceObject):
    """Separate TCP/UDP services that specify both source and destination ports.

    Corresponds to C++ ``Compiler::separateSrcAndDstPort``.
    """

    def condition(self, srv) -> bool:
        if not isinstance(srv, (TCPService, UDPService)):
            return False
        srs = srv.src_range_start or 0
        sre = srv.src_range_end or 0
        drs = srv.dst_range_start or 0
        dre = srv.dst_range_end or 0
        if srs != 0 and sre == 0:
            sre = srs
        if drs != 0 and dre == 0:
            dre = drs
        return (srs != 0 or sre != 0) and (drs != 0 or dre != 0)


class SeparateTCPWithFlags(SeparateServiceObject):
    """Separate TCP services with flag inspection.

    TCP services with flags (SYN, ACK, etc.) cannot be combined with
    other services in multiport matching.

    Corresponds to C++ ``Compiler::separateTCPWithFlags``.
    """

    def condition(self, srv) -> bool:
        if not isinstance(srv, TCPService):
            return False
        # Match fwbuilder's TCPService::inspectFlags() which returns true
        # only when actual TCP flag masks are set (not just all-false dicts
        # from the standard library).
        masks = srv.tcp_flags_masks
        if not masks:
            return False
        return any(masks.values())


class SeparateUserServices(SeparateServiceObject):
    """Separate UserService objects into individual rules.

    Corresponds to C++ ``Compiler::separateUserServices``.
    """

    def condition(self, srv) -> bool:
        return isinstance(srv, UserService)


class SeparateCustom(SeparateServiceObject):
    """Separate CustomService objects into individual rules.

    Corresponds to C++ ``Compiler::separateCustom``.
    """

    def condition(self, srv) -> bool:
        return isinstance(srv, CustomService)


class SeparateTagged(SeparateServiceObject):
    """Separate TagService objects into individual rules.

    Corresponds to C++ ``Compiler::separateTagged``.
    """

    def condition(self, srv) -> bool:
        return isinstance(srv, TagService)


class VerifyCustomServices(BasicRuleProcessor):
    """Verify that CustomService objects have code for the current platform.

    Corresponds to C++ ``Compiler::verifyCustomServices``.
    """

    def process_next(self) -> bool:
        rule = self.prev_processor.get_next_rule()
        if rule is None:
            return False

        self.tmp_queue.append(rule)

        slot = 'srv' if rule.type == 'PolicyRule' else 'osrv'
        services = getattr(rule, slot)
        platform = self.compiler.my_platform_name()

        for srv in services:
            if isinstance(srv, CustomService):
                code = custom_service_code(srv, platform)
                if not code:
                    self.compiler.abort(
                        rule,
                        f"Custom service '{srv.name}' is not configured "
                        f"for the platform '{platform}'",
                    )

        return True


# The slots of a rule that hold services, per rule type.  A NAT rule names
# the service it matches on in ``osrv`` and the one it translates to in
# ``tsrv``; both reach a command line.
_SERVICE_SLOTS = {
    'PolicyRule': ('srv',),
    'NATRule': ('osrv', 'tsrv'),
}

# A port number is 16 bits.  iptables bounds it in `xtables_parse_port`
# (netfilter iptables libxtables/xtables.c) and nftables answers
# "Service out of range"; both editors bound the field, so only a
# hand-edited or corrupt data file can carry more.
MAX_PORT_NUMBER = 65535


def port_range_problem(srv) -> str:
    """Return why *srv* names a port range neither tool takes, or ``''``.

    A range whose end is below its start is refused outright.  iptables
    answers ``invalid portrange (min > max)`` for ``--dport`` and
    ``invalid portrange specified`` for ``-m multiport``, which stops the
    activation script with the built-in policies already at DROP;
    nftables answers ``Range negative size`` and refuses the **whole**
    ruleset, so the firewall never gets the new policy at all.  Both
    verified against iptables 1.8.11 and nft 1.1.6.

    Firewall Builder corrects the value in its editor instead
    (``TCPServiceDialog::applyChanges``, its bug #1695481, and the same
    in ``UDPServiceDialog``), so its compiler never has to ask.  A data
    file written by an older release, by another tool or by hand carries
    whatever it carries, which is why the question is asked here.
    """
    if not isinstance(srv, (TCPService, UDPService)):
        return ''
    for what, start, end in (
        ('source', srv.src_range_start or 0, srv.src_range_end or 0),
        ('destination', srv.dst_range_start or 0, srv.dst_range_end or 0),
    ):
        for port in (start, end):
            # A port number is 16 bits: `xtables_parse_port` bounds it at
            # UINT16_MAX ("invalid port/service `%s' specified") and
            # nftables answers "Service out of range".
            if not 0 <= port <= MAX_PORT_NUMBER:
                return f'names the {what} port {port}, which is not a port number'
        # An end of 0 is "no range", not "port 0": the printers write the
        # start alone for it.
        if end and start > end:
            return f'names the {what} port range {start}-{end}, which runs backwards'
    return ''


# An ICMP type and an ICMP code are one byte each in the header, and both
# tools bound them there: iptables reads the pair with
# `xtables_strtoui(str, ..., 0, 255)` and answers "Unknown ICMP type" or
# "Unknown ICMP code" (netfilter iptables extensions/libxt_icmp.h), which
# stops the activation script with the built-in policies already at DROP,
# and nftables answers "Value 300 exceeds valid range 0-255" and refuses
# the whole ruleset.  Both editors bound the field to -1..255, so only a
# hand-edited or foreign data file can carry more.
MAX_ICMP_TYPE = 255


def icmp_type_and_code(srv) -> tuple[int, int]:
    """The ICMP type and code *srv* names, ``-1`` for "any".

    One reader for every print rule, because the readers used to
    disagree: ``icmp_type_problem`` waves an empty value through as
    "any", the way ``FWObject::getInt`` answers -1 for an empty string,
    while three print rules read the same value with a bare ``int()``
    and ended the compile with a `ValueError` on it.

    A value that is no number at all comes back as "any" here as well;
    it is `icmp_type_problem` that reports it and leaves the rule out,
    and it runs first.
    """
    codes = getattr(srv, 'codes', None) or getattr(srv, 'data', None) or {}
    result = []
    for what in ('type', 'code'):
        raw = codes.get(what, -1)
        try:
            result.append(-1 if raw is None or str(raw).strip() == '' else int(raw))
        except (TypeError, ValueError):
            result.append(-1)
    return result[0], result[1]


def icmp_type_problem(srv) -> str:
    """Return why *srv* names an ICMP type or code neither tool takes.

    ``-1`` is the model's "any", which is what the print rules read the
    absence of the attribute as, so only a value above the byte the
    header has - or one that is no number at all - is a problem.
    """
    if not isinstance(srv, ICMPService):
        return ''
    codes = getattr(srv, 'codes', None) or srv.data or {}
    for what in ('type', 'code'):
        raw = codes.get(what, -1)
        if raw is None or raw == '':
            continue
        try:
            value = int(raw)
        except (TypeError, ValueError):
            return f'names the ICMP {what} "{raw}", which is not a number'
        if value > MAX_ICMP_TYPE:
            return f'names the ICMP {what} {value}, and the header has one byte for it'
    return ''


# An IP protocol number is one byte of the header, and both tools bound it
# there.  iptables reads the argument of `-p` with `xtables_strtoui(s, NULL,
# &proto, 0, UINT8_MAX)` and falls through to a name lookup for anything
# larger, which ends in `unknown protocol "300" specified` (netfilter
# iptables libxtables/xtables.c, xtables_parse_protocol) and stops the
# activation script with the built-in policies already at DROP; nftables
# answers `meta l4proto 300` with "Protocol out of range" and refuses the
# whole ruleset.  Both editors bound the field to 0..255 with a spin box, so
# only a hand-edited or foreign data file can carry more.
MAX_IP_PROTOCOL = 255


def ip_protocol_problem(srv) -> str:
    """Return why *srv* names an IP protocol neither tool takes, or ``''``.

    A value that is no number at all is the worse half: every print rule
    reads it with ``int()`` and writes no protocol match when that fails,
    so a rule written for one protocol goes out matching all of them.
    Only the decimal spelling counts, because that is the one the print
    rules read and the one Firewall Builder writes; a value in any other
    notation reaches neither tool as itself and is reported instead.

    An IPService that names no protocol at all is the model's "any" and
    stays silent.
    """
    if not isinstance(srv, IPService):
        return ''
    raw = str(srv.get_stored_protocol() or '').strip()
    if not raw:
        return ''
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return f'names the IP protocol "{raw}", which is not a protocol number'
    if not 0 <= value <= MAX_IP_PROTOCOL:
        return f'names the IP protocol {value}, and the header has one byte for it'
    return ''


class VerifyPortRanges(BasicRuleProcessor):
    """Leave out a rule whose service names a port range that runs backwards.

    The condition has no place in the generated command: writing the range
    the other way round would match traffic the administrator did not name,
    and leaving the ports off altogether would widen the rule to the whole
    protocol.  So the rule goes and the service is named, once per service.
    """

    def process_next(self) -> bool:
        rule = self.prev_processor.get_next_rule()
        if rule is None:
            return False

        for slot in _SERVICE_SLOTS.get(rule.type, ('srv',)):
            for srv in getattr(rule, slot, None) or []:
                problem = port_range_problem(srv)
                if not problem:
                    continue
                self.compiler.error(
                    rule,
                    f'Service "{srv.name}" {problem}; iptables and nftables '
                    'both refuse it, so the rule is left out. Correct the '
                    'port range in the service object.',
                )
                return True

        self.tmp_queue.append(rule)
        return True


class WarnAnyTCPUDPService(BasicRuleProcessor):
    """Warn when an Accept rule names a TCP or UDP service with every port 0.

    Such a service matches every port of its protocol.  That is how "any
    TCP port" is written, and the Standard library ships All TCP and All
    UDP for it, but a new TCP service starts out with port 0, so a user
    who forgets to set one ends up accepting all TCP traffic.  The rule
    still compiles; only the administrator can tell whether it was meant.

    The two predefined services are recognised by the library they are in
    and not by their name.  A service with flags or any port range is
    not "any" (``Service.is_any``), and a negated element says the
    opposite of what the warning is about.
    """

    def process_next(self) -> bool:
        rule = self.prev_processor.get_next_rule()
        if rule is None:
            return False

        if (
            rule.type == 'PolicyRule'
            and rule.action == PolicyAction.Accept
            and getattr(self.compiler, 'my_table', 'filter') == 'filter'
            and not rule.get_neg('srv')
            and not rule.srv_single_object_negation
        ):
            for srv in rule.srv:
                if (
                    isinstance(srv, (TCPService, UDPService))
                    and srv.is_any()
                    and not is_standard_library_object(srv)
                ):
                    protocol = 'TCP' if isinstance(srv, TCPService) else 'UDP'
                    self.compiler.warning(
                        rule,
                        f'Service "{srv.name}" matches ALL {protocol} ports '
                        '(source and destination ports are 0). Set a port if '
                        'this is not intended.',
                    )

        self.tmp_queue.append(rule)
        return True


class VerifyIcmpTypes(BasicRuleProcessor):
    """Leave out a rule whose ICMP service names a type or code there is not.

    Dropping the type instead would widen the rule from one ICMP message
    to every one of them, so the rule goes and the service is named.  See
    ``icmp_type_problem`` for what each tool answers.
    """

    def process_next(self) -> bool:
        rule = self.prev_processor.get_next_rule()
        if rule is None:
            return False

        for slot in _SERVICE_SLOTS.get(rule.type, ('srv',)):
            for srv in getattr(rule, slot, None) or []:
                problem = icmp_type_problem(srv)
                if not problem:
                    continue
                self.compiler.error(
                    rule,
                    f'Service "{srv.name}" {problem}; iptables stops the '
                    'activation over it and nftables refuses the whole '
                    'ruleset, so the rule is left out. Correct the service '
                    'object.',
                )
                return True

        self.tmp_queue.append(rule)
        return True


class VerifyIpProtocols(BasicRuleProcessor):
    """Leave out a rule whose IP service names a protocol there is not.

    Writing the rule without its protocol would widen it from one
    protocol to every one of them, so the rule goes and the service is
    named.  See ``ip_protocol_problem`` for what each tool answers.
    """

    def process_next(self) -> bool:
        rule = self.prev_processor.get_next_rule()
        if rule is None:
            return False

        for slot in _SERVICE_SLOTS.get(rule.type, ('srv',)):
            for srv in getattr(rule, slot, None) or []:
                problem = ip_protocol_problem(srv)
                if not problem:
                    continue
                self.compiler.error(
                    rule,
                    f'Service "{srv.name}" {problem}; the rule would match '
                    'every protocol instead of that one, so it is left out. '
                    'Correct the service object.',
                )
                return True

        self.tmp_queue.append(rule)
        return True


class SplitHelperAssignment(BasicRuleProcessor):
    """Add a helper assignment for every accepting rule with such a service.

    A TCP or UDP service can name a connection tracking helper
    (``data['conntrack_helper']``), which a rule accepting the service
    has to attach to the connection: the kernel no longer does it on its
    own (see ``platforms/linux/_conntrack_helpers.py``).  The assignment is
    a copy of the rule with only the services of one helper, marked with
    ``helper_assign``, which the print rules write as the assignment
    (``-j CT --helper`` in the raw table, ``ct helper set``) and as the
    matching RELATED accept.

    The copy is made here, before negation, logging and the optimisations
    move a rule into temporary chains whose rules no longer carry the
    addresses or the service - an assignment derived from the finished
    rule would be lost for every logged rule.  The copy carries no
    logging, limit or state option: it accepts nothing itself.  A negated
    source or destination is widened to "any" in the copy, because the
    assignment only decides which connections the helper reads, and the
    rule itself still decides which it accepts; a negated time window
    goes the same way, for the same reason, and so do several excluded
    interfaces on iptables, which would otherwise become a chain in
    ``ItfNegation`` (one excluded interface, and any number on nftables,
    is said in the rule and stays).  A negated service element assigns
    nothing: "not FTP" is not a request for the FTP helper.

    The copy goes in front of the rule: on nftables the assignment is a
    statement of its own in the same chain, and it has to see the first
    packet before the rule accepts it.
    """

    def process_next(self) -> bool:
        rule = self.prev_processor.get_next_rule()
        if rule is None:
            return False

        helpers: dict[str, list] = {}
        if (
            rule.type == 'PolicyRule'
            and rule.action == PolicyAction.Accept
            and getattr(self.compiler, 'my_table', 'filter') == 'filter'
            and not rule.get_neg('srv')
            and not rule.srv_single_object_negation
        ):
            for srv in rule.srv:
                if isinstance(srv, (TCPService, UDPService)):
                    helper = service_helper(srv)
                    if helper:
                        helpers.setdefault(helper, []).append(srv)

        for helper, services in helpers.items():
            copy_rule = rule.clone()
            copy_rule.srv = services
            copy_rule.helper_assign = helper
            copy_rule.options = {'stateless': True}
            for slot in ('src', 'dst', 'when', 'itf'):
                if copy_rule.get_neg(slot):
                    setattr(copy_rule, slot, [])
                    copy_rule.negations[slot] = False
            self.tmp_queue.append(copy_rule)

        self.tmp_queue.append(rule)
        return True
