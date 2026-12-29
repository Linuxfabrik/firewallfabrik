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

"""NATCompiler_nft: nftables NAT rule compilation.

Compiles NAT rules into nftables NAT chain rules.
Unlike iptables, nftables NAT is simpler:
- Uses `snat to`, `dnat to`, `masquerade` inline
- No separate SNAT/DNAT/MASQUERADE targets
- No -t nat table flag needed (tables are user-defined)
"""

from __future__ import annotations

import hashlib
from typing import TYPE_CHECKING, cast

from firewallfabrik.compiler._nat_compiler import NATCompiler
from firewallfabrik.compiler._rule_processor import NATRuleProcessor
from firewallfabrik.compiler.processors._generic import (
    AddVirtualAddress,
    Begin,
    DropIPv4Rules,
    DropIPv6Rules,
    DynamicInterfaceInODst,
    EmptyGroupsInRE,
    ExpandGroups,
    ExpandMultipleAddressesInNAT,
    NATCheckForDynamicInterfacesOfOtherObjects,
    NATSpecialCaseWithUnnumberedInterface,
    PrintTotalNumberOfRules,
    RecursiveGroupsInRE,
    ReplaceClusterInterfaceInItfRE,
    ResolveMultiAddress,
    SimplePrintProgress,
    VerifyAddresses,
    VerifyAddressRanges,
    VerifyMacAddresses,
    VerifyRules,
    VerifyScriptLiterals,
)
from firewallfabrik.compiler.processors._policy import (
    expand_interface_negation,
)
from firewallfabrik.compiler.processors._service import (
    SeparateSrcPort,
    SeparateTCPWithFlags,
    VerifyCustomServices,
    VerifyIcmpTypes,
    VerifyIpProtocols,
    VerifyPortRanges,
)
from firewallfabrik.core.objects import (
    Address,
    Cluster,
    Firewall,
    Interface,
    NATAction,
    NATRuleType,
    Network,
    NetworkIPv6,
    TagService,
    TCPUDPService,
    UserService,
)
from firewallfabrik.platforms.iptables._utils import single_negation_qualifies
from firewallfabrik.platforms.linux._netfilter import (
    branch_closes_a_loop,
    build_interface_groups,
    destination_port_half,
    interface_group_object,
    nat_interface_problem,
    strip_mac_objects,
)
from firewallfabrik.platforms.nftables._identifiers import nft_object_name
from firewallfabrik.platforms.nftables._print_rule import (
    OTHER_PROTOCOLS_OPTION,
    negated_service_excludes_whole_protocol,
    negated_services_are_renderable,
    negated_services_need_a_chain,
    other_protocols_for,
)

if TYPE_CHECKING:
    import sqlalchemy.orm

    from firewallfabrik.compiler._comp_rule import CompRule
    from firewallfabrik.compiler._os_configurator import OSConfigurator


def _tsrv_translation(osrv, tsrv) -> tuple[bool, bool]:
    """Report whether the translated service changes the src or dst port.

    Returns ``(translates_src_port, translates_dst_port)``.  A translated
    service that repeats the port of the original service translates
    nothing.  Mirrors the iptables ``ClassifyNATRule``.
    """
    if not isinstance(osrv, TCPUDPService) or not isinstance(tsrv, TCPUDPService):
        return (False, False)

    src = (tsrv.src_range_start or 0) != 0 and (tsrv.dst_range_start or 0) == 0
    dst = (tsrv.src_range_start or 0) == 0 and (tsrv.dst_range_start or 0) != 0

    if dst and (
        (osrv.dst_range_start or 0) == (tsrv.dst_range_start or 0)
        and (osrv.dst_range_end or 0) == (tsrv.dst_range_end or 0)
    ):
        dst = False
    if src and (
        (osrv.src_range_start or 0) == (tsrv.src_range_start or 0)
        and (osrv.src_range_end or 0) == (tsrv.src_range_end or 0)
    ):
        src = False

    return (src, dst)


class NATCompiler_nft(NATCompiler):
    """nftables NAT compiler."""

    def __init__(
        self,
        session: sqlalchemy.orm.Session,
        fw: Firewall,
        ipv6_policy: bool,
        oscnf: OSConfigurator | None = None,
    ) -> None:
        super().__init__(session, fw, ipv6_policy)
        self.oscnf = oscnf
        # Named sets an address table is rendered as, keyed by set name and
        # holding the file the activation script reads the elements from.
        self.address_tables: dict[str, tuple[str, bool, str]] = {}

        # The regular chains that hold a translation to an address only the
        # firewall knows, keyed by chain name and holding the interface the
        # address comes from, its address family and the rule the script
        # writes once per address it finds.  See `NATPrintRule_nft.
        # _runtime_translation_chain`.
        self.runtime_nat_chains: dict[str, tuple[str, bool, str]] = {}

        # Per-chain rule collection for nftables output assembly
        self.chain_rules: dict[str, list[str]] = {
            'prerouting': [],
            'postrouting': [],
            'output': [],
        }

        # The chain a branch rule set writes into, set by the driver.
        # Empty for the top rule set.
        self.rule_set_chain: str = ''

        # Which chains each branch rule set ended up using, set by the
        # driver.  A rule branching into one of them can only jump to a
        # chain the branch really filled, and each rule set is compiled by a
        # compiler of its own, so the answer has to be handed over.
        self.branch_ruleset_to_chain_mapping: dict[str, list[str]] | None = None

        # The branch jumps that close a cycle, by rule set name, set by the
        # driver: only it sees every rule set of the script.
        self.branch_loop_edges: set[tuple[str, str]] = set()

        # The regular chains a negated element is excluded in, and the
        # counter their names are made unique with.  See
        # `get_new_tmp_chain_name`.
        self.temp_chains: set[str] = set()
        self.tmp_chain_counters: dict[str, int] = {}

    def get_new_tmp_chain_name(self, rule: CompRule) -> str:
        """Name a regular chain for *rule* and declare it.

        The same shape as ``PolicyCompiler_nft.get_new_tmp_chain_name``,
        and the name is built the way ``NATCompiler_ipt`` builds it - out
        of the rule set, the position and the subrule suffix - so a second
        compile of the same rule set produces the same script.  A chain
        nothing declares costs nftables the whole ruleset, so the name goes
        into ``chain_rules`` here rather than where the first rule happens
        to be printed, and into ``temp_chains`` so the print rule knows the
        target is a jump and not a translation.
        """
        stable_key = f'{self.rule_set_key()}:{rule.position}:{rule.subrule_suffix}'
        chain_id = hashlib.md5(  # nosec B324
            stable_key.encode(),
            usedforsecurity=False,
        ).hexdigest()[:12]
        n = self.tmp_chain_counters.get(chain_id, 0)
        name = f'C{chain_id}.{n}'
        self.tmp_chain_counters[chain_id] = n + 1
        self.temp_chains.add(name)
        self.chain_rules.setdefault(name, [])
        if rule.ipt_chain:
            self.insert_upstream_chain(rule.ipt_chain, name)
        return name

    def my_platform_name(self) -> str:
        return 'nftables'

    def register_rule_set_chain(self, chain_name: str) -> None:
        """Give a branch rule set a regular chain of its own."""
        self.chain_rules.setdefault(chain_name, [])
        # Only the first call names this compiler's own rule set; the later
        # ones register the per-direction chains derived from it.
        if not self.rule_set_chain:
            self.rule_set_chain = chain_name

    def get_used_chains(self) -> list[str]:
        """Return the chains this rule set actually put rules into."""
        return [chain for chain, rules in self.chain_rules.items() if rules]

    def get_rule_set_name(self) -> str:
        if self.source_ruleset:
            return self.source_ruleset.name
        return 'NAT'

    def prolog(self) -> int:
        n = super().prolog()

        # A branch rule set runs only where a rule with the Branch action
        # jumps to it, so its rules belong in a regular chain rather than in
        # one a hook feeds.  Every chain decision downstream keeps a chain
        # that is already set, so presetting it here is all it takes
        # (fwbuilder CompilerDriver_ipt::assignRuleSetChain), and
        # `DecideOnChain` turns it into the per-direction chain the rule
        # really needs.
        if self.rule_set_chain:
            for rule in self.rules:
                rule.ipt_chain = self.rule_set_chain

        return n

    def compile(self) -> None:
        banner = f' Compiling NAT ruleset {self.get_rule_set_name()} for nftables'
        if self.ipv6_policy:
            banner += ', IPv6'
        self.info(banner)

        super().compile()

        self.add(Begin())
        self.add(PrintTotalNumberOfRules())

        self.add(ExpandGroupsInItfInb('expand groups in inbound Interface'))
        self.add(
            ReplaceClusterInterfaceInItfRE(
                'replace cluster interfaces inbound', 'itf_inb'
            )
        )
        self.add(
            SingleObjectNegationItfInb('process single object negation in inbound Itf')
        )
        self.add(ItfInbNegation('process negation in inbound Itf'))
        self.add(ExpandGroupsInItfOutb('expand groups in outbound Interface'))
        self.add(
            ReplaceClusterInterfaceInItfRE(
                'replace cluster interfaces outbound', 'itf_outb'
            )
        )
        self.add(
            SingleObjectNegationItfOutb(
                'process single object negation in outbound Itf'
            )
        )
        self.add(ItfOutbNegation('process negation in outbound Itf'))

        self.add(ResolveMultiAddress('resolve compile-time MultiAddress'))

        self.add(RecursiveGroupsInRE('check for recursive groups in OSRC', 'osrc'))
        self.add(RecursiveGroupsInRE('check for recursive groups in ODST', 'odst'))
        self.add(RecursiveGroupsInRE('check for recursive groups in OSRV', 'osrv'))
        self.add(RecursiveGroupsInRE('check for recursive groups in TSRC', 'tsrc'))
        self.add(RecursiveGroupsInRE('check for recursive groups in TDST', 'tdst'))
        self.add(RecursiveGroupsInRE('check for recursive groups in TSRV', 'tsrv'))
        self.add(EmptyGroupsInRE('check for empty groups in OSRC', 'osrc'))
        self.add(EmptyGroupsInRE('check for empty groups in ODST', 'odst'))
        self.add(EmptyGroupsInRE('check for empty groups in OSRV', 'osrv'))
        self.add(EmptyGroupsInRE('check for empty groups in TSRC', 'tsrc'))
        self.add(EmptyGroupsInRE('check for empty groups in TDST', 'tdst'))
        self.add(EmptyGroupsInRE('check for empty groups in TSRV', 'tsrv'))

        self.add(ExpandGroups('Expand groups'))
        self.add(DropRuleWithEmptyRE('drop rules with empty rule elements'))

        if self.ipv6_policy:
            self.add(DropIPv4Rules('drop ipv4 rules'))
        else:
            self.add(DropIPv6Rules('drop ipv6 rules'))

        self.add(EliminateDuplicatesInOSRC('eliminate duplicates in OSRC'))
        self.add(EliminateDuplicatesInODST('eliminate duplicates in ODST'))
        self.add(EliminateDuplicatesInOSRV('eliminate duplicates in OSRV'))

        self.add(ClassifyNATRule('classify NAT rule'))
        self.add(SplitSDNATRule('split SDNAT rules'))
        self.add(ClassifyNATRule('reclassify rules'))
        self.add(ConvertLoadBalancingRules('convert load balancing rules'))
        self.add(VerifyRules('verify rules'))

        self.add(SingleObjectNegationOSrc('negation in OSrc if it holds single object'))
        self.add(SingleObjectNegationODst('negation in ODst if it holds single object'))

        self.add(NftNegationOSrc('process negation in OSrc'))
        self.add(NftNegationODst('process negation in ODst'))
        self.add(
            AddOtherProtocolsForNegatedServiceInNAT('negated service: other protocols')
        )
        self.add(NftNegationOSrv('process negation in OSrv'))

        self.add(SplitOnODst('split on ODst'))
        self.add(PortTranslationRules('port translation rules'))
        self.add(SpecialCaseWithRedirect('special case with redirect'))

        if self.fw.get_option('local_nat'):
            if self.fw.get_option('firewall_is_part_of_any_and_networks'):
                self.add(SplitIfOSrcAny('split rule if OSrc is any'))
            self.add(SplitIfOSrcMatchesFw('split rule if OSrc matches FW'))

        self.add(SplitNONATRule('NAT rules that request no translation'))
        self.add(SplitNATBranchRule('Split Branch rules to use all chains'))
        self.add(LocalNATRule('local NAT rule'))
        self.add(DecideOnChain('decide on chain'))
        self.add(DecideOnTarget('decide on target'))

        self.add(
            SplitODstForSNAT(
                'split rule if objects in ODst belong to different subnets'
            )
        )
        self.add(ReplaceFirewallObjectsODst('replace firewall in ODst'))
        self.add(ReplaceFirewallObjectsTSrc('replace firewall in TSrc'))
        self.add(ExpandMultipleAddressesInNAT('expand multiple addresses'))
        self.add(DropRuleWithEmptyRE('drop rules with empty rule elements'))

        if self.ipv6_policy:
            self.add(DropIPv4Rules('drop ipv4 rules'))
        else:
            self.add(DropIPv6Rules('drop ipv6 rules'))

        self.add(DropRuleWithEmptyRE('drop rules with empty rule elements'))

        self.add(
            NATSpecialCaseWithUnnumberedInterface(
                'handle unnumbered interfaces in NAT rules'
            )
        )
        # A dynamic interface of another object resolves to nothing here,
        # and a set filled from the local interface of that name translates
        # for the wrong host.  The iptables NAT pipeline has always had this
        # check; this one had none, so the rule went out without a word.
        self.add(
            NATCheckForDynamicInterfacesOfOtherObjects(
                'check for dynamic interfaces of other objects'
            )
        )
        self.add(VerifyRuleWithMAC('verify MAC address usage in NAT rules'))
        self.add(
            CheckUserServiceInWrongChains('check user service against the NAT chain')
        )

        self.add(GroupServicesByProtocol('group services by protocol'))
        # A TCP service may inspect the flags, and one nat rule carries one
        # flag comparison, so a service that names flags needs a rule of its
        # own before the printer merges the rest into a port set.  The
        # policy pipelines have split on it since they were written; the NAT
        # pipelines never did, here or in fwbuilder, and the printer's
        # multi-service branch writes ports alone - so a rule naming a
        # SYN-only service next to any second service translated every TCP
        # packet on those ports instead of the handshake stage it was
        # written for.
        self.add(SeparateTCPWithFlags('split on TCP services with flags'))
        # A Custom Service is a fragment of platform text, so a rule using
        # one on a platform it carries no text for cannot be built.  The
        # processor reads a NAT rule's OSrv as well as a policy rule's Srv,
        # but only the policy pipelines ever ran it, on either platform and
        # in fwbuilder.  On nftables that is the whole rule: the print rule
        # answers None for the missing code and the rule disappears without
        # a word, so traffic the administrator meant to translate crosses
        # the firewall untranslated.
        self.add(VerifyCustomServices('verify custom services'))
        self.add(VerifyPortRanges('verify port ranges'))
        self.add(VerifyIcmpTypes('verify ICMP types'))
        self.add(VerifyIpProtocols('verify IP protocols'))
        self.add(VerifyAddressRanges('verify address ranges'))
        self.add(VerifyScriptLiterals('verify names reaching the script'))
        self.add(VerifyAddresses('verify addresses'))
        self.add(VerifyMacAddresses('verify MAC addresses'))
        self.add(VerifyRules2('check correctness of TSrv'))
        self.add(SeparatePortRanges('separate port ranges'))

        # One nft rule carries one source-port match, and the print rule
        # takes it from the first service while merging the destination
        # ports of all of them.  A service restricted to a source port
        # therefore has to leave the group, or its restriction is either
        # dropped or applied to services that never asked for it.  The
        # iptables NAT pipeline has had this since forever
        # (NATCompiler_ipt.cpp:2594).
        self.add(SeparateSrcPort('separate services with a source port'))

        self.add(SplitMultipleServices('split rule with several services'))
        self.add(ConvertToAtomicForAddresses('convert to atomic rules'))
        self.add(AddVirtualAddress('add virtual addresses'))
        self.add(AssignInterface('assign rules to interfaces'))
        self.add(DynamicInterfaceInODst('split if dynamic interface in ODst'))
        self.add(
            DynamicInterfaceInTSrc('masquerade if TSrc has no compile-time address')
        )
        self.add(AlwaysUseMasquerade('always use masquerading target instead of SNAT'))
        self.add(VerifyRules3('check combination of interface spec and chain'))

        self.add(ConvertToAtomicForItfInb('convert to atomic for inbound interface'))
        self.add(ConvertToAtomicForItfOutb('convert to atomic for outbound interface'))

        self.add(CheckForObjectsWithErrors('check for objects with errors'))

        # Print rule
        from firewallfabrik.platforms.nftables._nat_print_rule import NATPrintRule_nft

        pr = NATPrintRule_nft('generate nftables NAT rules')
        pr.set_context(self)
        pr.initialize()
        self.add(pr)

        self.add(SimplePrintProgress('print progress'))

        self.run_rule_processors()

    def epilog(self) -> None:
        pass


# -- Rule Processors --


class SingleObjectNegationItfInb(NATRuleProcessor):
    """Handle single-object negation for inbound interface in NAT rules.

    If the inbound interface element has negation and contains exactly
    one object, convert to inline '!=' negation.
    """

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False
        if rule.get_neg('itf_inb') and len(rule.itf_inb) == 1:
            rule.set_neg('itf_inb', False)
            rule.itf_inb_single_object_negation = True
        self.tmp_queue.append(rule)
        return True


class SingleObjectNegationItfOutb(NATRuleProcessor):
    """Handle single-object negation for outbound interface in NAT rules.

    If the outbound interface element has negation and contains exactly
    one object, convert to inline '!=' negation.
    """

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False
        if rule.get_neg('itf_outb') and len(rule.itf_outb) == 1:
            rule.set_neg('itf_outb', False)
            rule.itf_outb_single_object_negation = True
        self.tmp_queue.append(rule)
        return True


class SingleObjectNegationOSrc(NATRuleProcessor):
    """Handle single-object negation for OSrc in NAT rules.

    If OSrc has negation and contains exactly one object that can be
    excluded with one ``!``, say so and clear the negation flag.

    Corresponds to C++ NATCompiler::singleObjectNegationOSrc, and asks
    :func:`single_negation_qualifies` - the same question the iptables
    pipelines ask.  Asking ``isinstance(obj, Address)`` instead answers
    by class where the C++ asks the object
    (``countInetAddresses(true) == 1``), and fwbuilder's Host derives
    from Address while this model's does not, so a host with one address
    never qualified here.
    """

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False
        if (
            rule.get_neg('osrc')
            and len(rule.osrc) == 1
            and single_negation_qualifies(self.compiler, rule.osrc[0])
        ):
            rule.osrc_single_object_negation = True
            rule.set_neg('osrc', False)
        self.tmp_queue.append(rule)
        return True


class SingleObjectNegationODst(NATRuleProcessor):
    """Handle single-object negation for ODst in NAT rules.

    The ODst twin of :class:`SingleObjectNegationOSrc`, and it decides
    more than how the exclusion is written: the address a destination
    translation names is the one the firewall has to answer for, and
    ``AddVirtualAddress`` reads it out of this element.
    """

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False
        if (
            rule.get_neg('odst')
            and len(rule.odst) == 1
            and single_negation_qualifies(self.compiler, rule.odst[0])
        ):
            rule.odst_single_object_negation = True
            rule.set_neg('odst', False)
        self.tmp_queue.append(rule)
        return True


class _PassthroughNAT(NATRuleProcessor):
    """Base for processors that pass rules through."""

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False
        self.tmp_queue.append(rule)
        return True


class ConvertToAtomicForItfInb(NATRuleProcessor):
    """Split rules with multiple inbound interfaces into separate rules.

    Corresponds to C++ NATCompiler::ConvertToAtomicForItfInb.
    """

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False

        if len(rule.itf_inb) <= 1:
            self.tmp_queue.append(rule)
            return True

        for itf_obj in rule.itf_inb:
            r = rule.clone()
            r.itf_inb = [itf_obj]
            self.tmp_queue.append(r)

        return True


class ConvertToAtomicForItfOutb(NATRuleProcessor):
    """Split rules with multiple outbound interfaces into separate rules.

    Corresponds to C++ NATCompiler::ConvertToAtomicForItfOutb.
    """

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False

        if len(rule.itf_outb) <= 1:
            self.tmp_queue.append(rule)
            return True

        for itf_obj in rule.itf_outb:
            r = rule.clone()
            r.itf_outb = [itf_obj]
            self.tmp_queue.append(r)

        return True


class CheckForObjectsWithErrors(NATRuleProcessor):
    """Check for objects with compilation errors in NAT rules."""

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False
        for slot in ('osrc', 'odst', 'osrv', 'tsrc', 'tdst', 'tsrv'):
            for obj in getattr(rule, slot):
                data = getattr(obj, 'data', None) or {}
                if data.get('rule_error', False):
                    name = getattr(obj, 'name', str(obj))
                    # An object that failed to resolve renders to nothing,
                    # and an element that renders to nothing is "any", so a
                    # translation rule kept here translates traffic it never
                    # named.
                    self.compiler.abort(
                        rule, f"Object '{name}' has errors. The rule is left out"
                    )
                    return True
        self.tmp_queue.append(rule)
        return True


class DropRuleWithEmptyRE(NATRuleProcessor):
    """Drop rules where a required rule element became empty."""

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False

        if rule.has_empty_re:
            reason = rule.empty_re_reason or 'one of its elements is empty'
            self.compiler.warning(rule, f'Rule is left out because {reason}')
            return True

        self.tmp_queue.append(rule)
        return True


class EliminateDuplicatesInOSRC(NATRuleProcessor):
    """Eliminate duplicate objects in OSrc by ID."""

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False
        seen = set()
        unique = []
        for obj in rule.osrc:
            oid = id(obj)
            if oid not in seen:
                seen.add(oid)
                unique.append(obj)
        rule.osrc = unique
        self.tmp_queue.append(rule)
        return True


class EliminateDuplicatesInODST(NATRuleProcessor):
    """Eliminate duplicate objects in ODst by ID."""

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False
        seen = set()
        unique = []
        for obj in rule.odst:
            oid = id(obj)
            if oid not in seen:
                seen.add(oid)
                unique.append(obj)
        rule.odst = unique
        self.tmp_queue.append(rule)
        return True


class EliminateDuplicatesInOSRV(NATRuleProcessor):
    """Eliminate duplicate objects in OSrv by ID."""

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False
        seen = set()
        unique = []
        for obj in rule.osrv:
            oid = id(obj)
            if oid not in seen:
                seen.add(oid)
                unique.append(obj)
        rule.osrv = unique
        self.tmp_queue.append(rule)
        return True


class ExpandGroupsInItfInb(NATRuleProcessor):
    """Expand groups in the inbound interface element."""

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False
        self.compiler.expand_groups_in_element(rule, 'itf_inb')
        self.tmp_queue.append(rule)
        return True


class ExpandGroupsInItfOutb(NATRuleProcessor):
    """Expand groups in the outbound interface element."""

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False
        self.compiler.expand_groups_in_element(rule, 'itf_outb')
        self.tmp_queue.append(rule)
        return True


class ItfInbNegation(NATRuleProcessor):
    """Replace negated inbound interface with all other interfaces.

    When the inbound interface element has multi-object negation
    (not handled by SingleObjectNegationItfInb), replace the negated
    set with all non-loopback interfaces not in the negated set.
    """

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False
        if expand_interface_negation(self.compiler, rule, 'itf_inb'):
            self.tmp_queue.append(rule)
        return True


class ItfOutbNegation(NATRuleProcessor):
    """Replace negated outbound interface with all other interfaces.

    When the outbound interface element has multi-object negation
    (not handled by SingleObjectNegationItfOutb), replace the negated
    set with all non-loopback interfaces not in the negated set.
    """

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False
        if expand_interface_negation(self.compiler, rule, 'itf_outb'):
            self.tmp_queue.append(rule)
        return True


class ClassifyNATRule(NATRuleProcessor):
    """Classify NAT rule type based on TSrc/TDst/TSrv contents.

    A rule may translate nothing but the port, in which case TSrc and TDst
    are both "any" and only TSrv is set.  Which side is translated then
    follows from TSrv: a source port makes it an SNAT, a destination port a
    DNAT.  Mirrors the iptables ``ClassifyNATRule``.
    """

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False

        self.tmp_queue.append(rule)

        if rule.nat_rule_type is not None and rule.nat_rule_type != NATRuleType.Unknown:
            return True

        tsrc = rule.tsrc[0] if rule.tsrc else None
        tdst = rule.tdst[0] if rule.tdst else None
        tsrv = rule.tsrv[0] if rule.tsrv else None
        osrv = rule.osrv[0] if rule.osrv else None

        tsrc_any = tsrc is None
        tdst_any = tdst is None
        tsrv_any = tsrv is None

        # A branch jumps into another rule set and translates nothing
        # itself, so whatever the editor left in the translated elements is
        # not compiled - and saying so beats leaving it there for a later
        # processor to read (NATCompiler::classifyNATRule).
        if rule.action == NATAction.Branch:
            rule.nat_rule_type = NATRuleType.NATBranch
            if rule.tsrc or rule.tdst or rule.tsrv:
                rule.tsrc = []
                rule.tdst = []
                rule.tsrv = []
                self.compiler.warning(
                    rule,
                    'Translated Src, Dst and Srv are ignored in the NAT rule '
                    "with action 'Branch'",
                )
            return True

        if tsrc_any and tdst_any and tsrv_any:
            rule.nat_rule_type = NATRuleType.NONAT
            return True

        translates_src_port, translates_dst_port = _tsrv_translation(osrv, tsrv)

        if (
            (not tsrc_any and not tdst_any)
            or (not tsrc_any and translates_dst_port)
            or (not tdst_any and translates_src_port)
        ):
            rule.nat_rule_type = NATRuleType.SDNAT
            return True

        if (not tsrc_any and tdst_any) or (
            tsrc_any and tdst_any and translates_src_port
        ):
            if isinstance(tsrc, Network | NetworkIPv6):
                rule.nat_rule_type = NATRuleType.SNetnat
            else:
                rule.nat_rule_type = NATRuleType.SNAT
            return True

        if (tsrc_any and not tdst_any) or (
            tsrc_any and tdst_any and translates_dst_port
        ):
            if isinstance(tdst, Network | NetworkIPv6):
                rule.nat_rule_type = NATRuleType.DNetnat
            elif isinstance(tdst, Firewall) and tdst.id == self.compiler.fw.id:
                rule.nat_rule_type = NATRuleType.Redirect
            else:
                rule.nat_rule_type = NATRuleType.DNAT
            return True

        # `NATCompiler::classifyNATRule` names the rule here, and the
        # message is the only thing an administrator has to go on: the
        # rule translates something the compiler cannot classify - a port
        # with no original service to translate it from, which is what a
        # negated original service leaves behind once its temporary chain
        # has taken the services out.  Without the rule the report says
        # "Unsupported NAT rule" and nothing else.
        self.compiler.abort(rule, 'Unsupported NAT rule')
        return True


class SpecialCaseWithRedirect(NATRuleProcessor):
    """Convert a DNAT rule to Redirect when TDst is the firewall.

    ``PortTranslationRules`` fills TDst in for a port-only translation that
    targets the firewall; such a rule is a redirect to a local port, not a
    DNAT.  Mirrors the iptables ``SpecialCaseWithRedirect``.
    """

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False

        if rule.nat_rule_type == NATRuleType.DNAT and rule.tdst:
            tdst = rule.tdst[0]
            # A rule of a cluster names the cluster object where a
            # firewall's own rule names the firewall, and both mean this
            # box (`NATCompiler_ipt::specialCaseWithRedirect`).
            cluster = self.compiler.get_cluster()
            if isinstance(tdst, Firewall) and (
                tdst.id == self.compiler.fw.id
                or (cluster is not None and tdst.id == cluster.id)
            ):
                rule.nat_rule_type = NATRuleType.Redirect

        self.tmp_queue.append(rule)
        return True


class ConvertLoadBalancingRules(NATRuleProcessor):
    """Convert DNAT rules with multiple TDst into load-balanced rules.

    Unlike iptables (which uses the nth module to create N separate rules),
    nftables uses native ``numgen inc mod N map { ... }`` for round-robin
    load balancing.

    If a DNAT rule has multiple TDst addresses, this processor:
    - Stores the list of backend addresses in rule options
    - Keeps a single TDst entry so downstream processors treat it as atomic
    - Sets the ``nft_load_balance`` flag so NATPrintRule_nft emits the
      ``numgen inc mod`` map syntax
    """

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False

        self.tmp_queue.append(rule)

        if rule.nat_rule_type not in (NATRuleType.DNAT, NATRuleType.LB):
            return True

        if len(rule.tdst) <= 1:
            return True

        # The backends are usually Host objects, and only an Address answers
        # `get_address`.  fwbuilder gets this for free because its Host
        # derives from Address; here the expansion the pipeline runs later
        # has to happen first, exactly as `NATCompiler_ipt` does it.  It is
        # idempotent, so `ExpandMultipleAddresses` still does the right
        # thing after.
        self.compiler.expand_addr(rule, 'tdst')

        # Collect backend addresses
        backends: list[str] = []
        for obj in rule.tdst:
            addr_str = getattr(obj, 'get_address', lambda: None)()
            if addr_str:
                backends.append(addr_str)
            else:
                # A backend that contributes no address would silently drop
                # out of the map and never see a connection.
                self.compiler.error(
                    rule,
                    f'Translated Destination of a load balancing NAT rule '
                    f'holds "{getattr(obj, "name", obj)}", which has no '
                    f'address; the rule is left out',
                )
                self.tmp_queue.pop()
                return True

        if len(backends) <= 1:
            return True

        # Store backends and flag the rule for numgen map output
        rule.set_option('nft_load_balance', True)
        rule.set_option('nft_lb_backends', backends)

        # Reclassify as DNAT (in case it was LB)
        rule.nat_rule_type = NATRuleType.DNAT

        # Keep only the first TDst so ConvertToAtomicForAddresses
        # does not split this into N separate rules
        rule.tdst = [rule.tdst[0]]

        return True


class NftNegationODst(NATRuleProcessor):
    """Convert ODst negation to single_object_negation (nftables native !=).

    nftables supports native '!=' matching, so multi-object negation in
    ODst can be converted to inline negation without temporary chains.
    """

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False
        if rule.get_neg('odst'):
            rule.odst_single_object_negation = True
            # Which mechanism excluded the addresses matters downstream:
            # iptables moves them into a temporary chain and the element
            # is empty from here on, so `AddVirtualAddress` never sees
            # them.  Here they stay, and an address the rule excludes is
            # not one the firewall has to answer for.
            rule.odst_inline_negation = True
            rule.set_neg('odst', False)
        self.tmp_queue.append(rule)
        return True


class NftNegationOSrc(NATRuleProcessor):
    """Convert OSrc negation to single_object_negation (nftables native !=).

    nftables supports native '!=' matching, so multi-object negation in
    OSrc can be converted to inline negation without temporary chains.
    """

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False
        if rule.get_neg('osrc'):
            rule.osrc_single_object_negation = True
            rule.set_neg('osrc', False)
        self.tmp_queue.append(rule)
        return True


class AddOtherProtocolsForNegatedServiceInNAT(NATRuleProcessor):
    """The NAT twin of ``AddOtherProtocolsForNegatedService``.

    A NAT rule whose original service is negated translates everything the
    service does not describe, other protocols included.  iptables builds
    the same temporary chain here as it does for a policy rule
    (``NATCompiler_ipt::doOSrvNegation``), so a UDP packet reaches the
    translation of a rule written as "not TCP port 80".  nftables writes
    ``!=`` into the rule, which carries a protocol dependency with it and
    therefore never sees that packet, so the connection crossed the
    firewall untranslated.

    A rule that also translates a **port** gets no such second rule.  A
    port belongs to a protocol, and both tools say so: nftables answers
    "transport protocol mapping is only valid after transport protocol
    match" and refuses the whole ruleset, iptables answers "Need TCP, UDP,
    SCTP or DCCP with port specification" and stops the activation.  The
    rule is reported instead, because the protocols it does not name keep
    crossing the firewall untranslated.
    """

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False

        # The flag has to be read before the element is emptied below:
        # `get_neg` answers False for an element that names nothing.
        negated = rule.get_neg('osrv')
        protocols = (
            other_protocols_for(rule.osrv, self.compiler.ipv6_policy) if negated else []
        )
        if not protocols:
            self.tmp_queue.append(rule)
            return True

        if rule.tsrv:
            # A translated port rules the companion out, so a service
            # excluding a whole protocol has nowhere to be said: the
            # protocol split would leave a bare `meta l4proto != 50`
            # beside the other groups, and that matches every packet of
            # every other protocol - the rule would translate exactly the
            # traffic it excludes.
            if len(rule.osrv) > 1 and any(
                negated_service_excludes_whole_protocol(
                    srv, bool(self.compiler.ipv6_policy)
                )
                for srv in rule.osrv
            ):
                self.compiler.error(
                    rule,
                    'the original service excludes a whole protocol beside '
                    'another service and the rule translates a port, which '
                    'leaves nftables no way to exclude them together; the '
                    'rule is left out',
                )
                return True
            self.compiler.warning(
                rule,
                'the original service is negated and the rule translates '
                'a port, so nftables cannot cover the protocols the '
                'service does not name; traffic of those protocols '
                'passes untranslated',
            )
            self.tmp_queue.append(rule)
            return True

        # A service excluding its whole protocol is excluded by the
        # companion rule below and must not stay behind as a rule of its
        # own - see `negated_service_excludes_whole_protocol`.  The
        # element may be left with nothing, and then the companion is the
        # whole answer.
        rule.osrv = [
            srv
            for srv in rule.osrv
            if not negated_service_excludes_whole_protocol(
                srv, bool(self.compiler.ipv6_policy)
            )
        ]
        if rule.osrv:
            self.tmp_queue.append(rule)

        other = rule.clone()
        other.osrv = []
        other.set_neg('osrv', False)
        other.set_option(OTHER_PROTOCOLS_OPTION, protocols)
        self.tmp_queue.append(other)
        return True


class NftNegationOSrv(NATRuleProcessor):
    """Exclude an Original Service element nftables cannot exclude in place.

    Most negated elements are said where they stand: nftables inverts a
    match with ``!=`` and a whole element with a set, and the companion
    :class:`AddOtherProtocolsForNegatedServiceInNAT` covers the protocols
    it does not name.

    The rest get the three-rule expansion
    ``NATCompiler_ipt::doOSrvNegation`` uses for every negated Original
    Service, which excludes the services instead of inverting them:

    1. a jump rule carrying the rest of the match into a new chain,
    2. a return rule per service, so traffic the element names leaves
       again untranslated,
    3. the translation, which everything that did not return reaches.

    A nat hook does reach a regular chain: the chain a rule jumps to is
    validated against the hook it is reached from, so a ``dnat`` in it is
    as legal as in the base chain - measured by loading exactly this shape
    into a kernel.  This compiler already jumps that way for a translation
    to an address only the running firewall knows.

    A chain missing one of its return rules would translate all traffic,
    so an element naming a service the print rule may not be able to
    render is reported and the whole rule left out, unless it names that
    one service alone, where dropping the rule is what the printer does
    anyway.
    """

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False
        if not rule.get_neg('osrv') or not rule.osrv:
            self.tmp_queue.append(rule)
            return True

        if not negated_services_are_renderable(
            rule.osrv, self.compiler.my_platform_name()
        ):
            if len(rule.osrv) == 1:
                # One service is one rule, and a print rule that cannot
                # render it drops that rule - which is the whole rule, so
                # nothing is left translating what the element excludes.
                self.tmp_queue.append(rule)
                return True
            self.compiler.error(
                rule,
                'this rule excludes several services and the nftables '
                'compiler cannot match one of them, so it cannot exclude '
                'them together; the rule is left out',
            )
            return True

        ipv6 = bool(getattr(self.compiler, 'ipv6_policy', False))
        if not negated_services_need_a_chain(rule.osrv, ipv6):
            rule.osrv_single_object_negation = True
            rule.set_neg('osrv', False)
            self.tmp_queue.append(rule)
            return True

        nat_comp = cast('NATCompiler_nft', self.compiler)
        rule.set_neg('osrv', False)
        new_chain = nat_comp.get_new_tmp_chain_name(rule)

        # Jump rule: everything except the service, which is checked in
        # the chain.  It keeps its rule type, so the chain decision puts
        # the jump into the hook the translation belongs to.
        r_jump = rule.clone()
        r_jump.osrv = []
        r_jump.ipt_target = new_chain
        r_jump.set_option('rule_added_for_osrv_neg', True)
        self.tmp_queue.append(r_jump)

        # Return rule: the services, no longer negated, so the ordinary
        # splitting downstream gives each of them the match it needs.
        r_return = rule.clone()
        r_return.osrc = []
        r_return.odst = []
        r_return.tsrc = []
        r_return.tdst = []
        r_return.itf_inb = []
        r_return.itf_outb = []
        r_return.set_neg('osrc', False)
        r_return.set_neg('odst', False)
        r_return.nat_rule_type = NATRuleType.Return
        r_return.ipt_target = 'return'
        r_return.ipt_chain = new_chain
        r_return.set_option('rule_added_for_osrv_neg', True)
        self.tmp_queue.append(r_return)

        # The translation, for everything that did not return.  The
        # original elements are cleared: the jump rule carries them, and
        # anything left here would narrow the translation a second time.
        r_action = rule.clone()
        r_action.osrc = []
        r_action.odst = []
        r_action.osrv = []
        r_action.set_neg('osrc', False)
        r_action.set_neg('odst', False)
        r_action.ipt_chain = new_chain
        self.tmp_queue.append(r_action)
        return True


class PortTranslationRules(NATRuleProcessor):
    """Copy ODst into TDst for a port-only translation rule.

    When a DNAT rule has TSrc=Any, TDst=Any, TSrv!=Any, and ODst is set,
    copy ODst into TDst so the port translation targets the original
    destination address.  ``SpecialCaseWithRedirect`` then turns the rule
    into a redirect when that destination is the firewall itself.  Mirrors
    the iptables ``PortTranslationRules``.
    """

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False

        if (
            rule.nat_rule_type == NATRuleType.DNAT
            and not rule.tsrc
            and not rule.tdst
            and rule.tsrv
            and rule.odst
        ):
            odst = rule.odst[0]
            if isinstance(odst, Firewall) and odst.id == self.compiler.fw.id:
                rule.tdst = [odst]

        self.tmp_queue.append(rule)
        return True


class SeparatePortRanges(_PassthroughNAT):
    """Separate port range services in NAT.

    Nothing to do here.  iptables has to pull a port range out of a rule
    because ``-m multiport`` takes a list of single ports, but nftables
    writes a range as it stands and accepts one inside a set as well
    (``tcp dport { 22, 749-750 }``), which is what the print rule emits.
    """

    pass


class SplitMultipleServices(NATRuleProcessor):
    """Give every service that cannot share a match a rule of its own.

    Only TCP and UDP ports go into one set.  An ICMP type, an IP protocol
    number, a custom service, a packet mark and a connection owner each
    need their own match, and the print rule renders one service per rule,
    so a list of them would otherwise be cut down to its first entry and
    the rest would translate nothing.  The counterpart of the policy
    compiler's ``PrepareForMultiport``, which splits the same way.

    A service that names no port at all ("All TCP", "All UDP") cannot go
    into the set either: it contributes no element, so merging it in
    narrows the rule to the ports the other services name and the protocol
    as a whole stops being translated.  The policy compiler pulls the same
    service out for the same reason.

    A **negated** element is the exception.  "None of these" is a
    conjunction, so a rule each says "not this *or* not that", which every
    packet satisfies as soon as two of the services differ - the rule then
    translates the traffic it was written to leave alone.  Such an element
    stays whole and ``print_negated_services`` excludes it in one rule.
    """

    @staticmethod
    def _names_no_port(srv) -> bool:
        return not (
            (srv.src_range_start or 0)
            or (srv.src_range_end or 0)
            or (srv.dst_range_start or 0)
            or (srv.dst_range_end or 0)
        )

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False

        if len(rule.osrv) <= 1 or rule.osrv_single_object_negation:
            self.tmp_queue.append(rule)
            return True

        first_srv = rule.osrv[0]
        if isinstance(first_srv, TCPUDPService) and not any(
            self._names_no_port(srv) for srv in rule.osrv
        ):
            self.tmp_queue.append(rule)
            return True

        for srv in rule.osrv:
            r = rule.clone()
            r.osrv = [srv]
            self.tmp_queue.append(r)

        return True


class SplitNATBranchRule(NATRuleProcessor):
    """Send a NAT Branch rule to the chains the branch rule set really uses.

    A branch rule set is compiled into regular chains of its own, one per
    direction, because NAT reaches prerouting and postrouting through
    different hooks.  The branching rule therefore becomes one rule per
    chain the branch filled, each jumping to the matching branch chain
    (NATCompiler_ipt::splitNATBranchRule).

    Without the mapping there is no way to tell which of the two the branch
    needs, and a copy in the wrong chain carries a translation that chain
    cannot perform, so the rule is reported and left out.
    """

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False

        if rule.nat_rule_type != NATRuleType.NATBranch:
            self.tmp_queue.append(rule)
            return True

        if branch_closes_a_loop(self.compiler, rule):
            return True

        nat_comp = cast('NATCompiler_nft', self.compiler)
        branch_name = rule.get_option('branch_name', '')

        if not branch_name:
            self.compiler.abort(rule, 'NAT branching rule misses branch rule set.')
            return True

        mapping = nat_comp.branch_ruleset_to_chain_mapping or {}
        chains = mapping.get(nft_object_name(branch_name))
        if chains == []:
            # The rule set was compiled and filled no chain for this
            # address family - an inet table's "meta nfproto ipv4 ... dnat"
            # (firewalld) leaves the IPv6 run nothing.  A jump into nothing
            # does nothing, so there is no rule to install; iptables leaves
            # it out the same way (SplitNATBranchRule there).
            return True
        if not chains:
            self.compiler.error(
                rule,
                f'The NAT rule set "{branch_name}" this rule branches into '
                'installs no rule, so there is nothing to jump to'
                '. The rule is left out',
            )
            return True

        for branch_chain in chains:
            prefix = f'{nft_object_name(branch_name)}_'
            if not branch_chain.startswith(prefix):
                continue
            my_chain = branch_chain[len(prefix) :]
            # A branching rule that is itself part of a branch rule set
            # belongs in that rule set's chain, not in the hooked one.
            if nat_comp.rule_set_chain:
                my_chain = f'{nat_comp.rule_set_chain}_{my_chain}'
                nat_comp.register_rule_set_chain(my_chain)
            r = rule.clone()
            r.ipt_chain = my_chain
            r.ipt_target = branch_chain
            self.tmp_queue.append(r)

        return True


class SplitNONATRule(NATRuleProcessor):
    """Split NONAT rules into postrouting + prerouting/output.

    NONAT rules need accept in both chains to prevent accidental
    translation by other rules. Uses nftables lowercase chain names.

    A copy goes only into a chain that can match the rule's interfaces,
    as on iptables (see the iptables `SplitNONATRule`): one naming an
    outgoing interface has nothing to say in prerouting.  A rule no chain
    can match keeps both copies, so that `VerifyRules3` reports it.
    """

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False

        if not rule.ipt_chain and rule.nat_rule_type == NATRuleType.NONAT:
            osrc = rule.osrc[0] if rule.osrc else None
            osrc_is_fw = isinstance(osrc, Firewall) and osrc.id == self.compiler.fw.id

            # First copy: postrouting
            r = rule.clone()
            r.ipt_chain = 'postrouting'

            # Second copy: output (if OSrc is fw) or prerouting
            if osrc_is_fw:
                rule.ipt_chain = 'output'
                rule.osrc = []
            else:
                rule.ipt_chain = 'prerouting'
            copies = [r, rule]
            matchable = [
                c
                for c in copies
                if not nat_interface_problem(
                    c.ipt_chain,
                    has_itf_inb=bool(c.itf_inb),
                    has_itf_outb=bool(c.itf_outb),
                    iif_in_postrouting=True,
                )
            ]
            self.tmp_queue.extend(matchable or copies)
        else:
            self.tmp_queue.append(rule)

        return True


class SplitOnODst(NATRuleProcessor):
    """Split DNAT/DNetnat rules with multiple ODst into separate rules.

    The objects of an element are alternatives, and one nftables rule
    matches one address, so each needs a rule of its own.

    A negated element is the exception and stays whole: "none of these"
    is a conjunction, and one rule per object says "not this *or* not
    that", which every packet satisfies as soon as the objects differ -
    the rule then translates everything.  The print rule renders such an
    element as one `!=` against a set.  Same guard as the policy
    compiler's `SplitIfSrcMatchesFw`.
    """

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False

        if (
            len(rule.odst) > 1
            and not rule.odst_single_object_negation
            and rule.nat_rule_type
            in (
                NATRuleType.DNAT,
                NATRuleType.DNetnat,
            )
        ):
            for obj in rule.odst:
                r = rule.clone()
                r.odst = [obj]
                self.tmp_queue.append(r)
        else:
            self.tmp_queue.append(rule)

        return True


class SplitSDNATRule(NATRuleProcessor):
    """Split SDNAT rules into separate DNAT + SNAT rules.

    The first rule translates the destination (clears TSrc), the second the
    source (clears TDst and matches on the translated destination).  The
    translated service goes to the half it belongs to, otherwise the halves
    keep looking like an SDNAT rule and the reclassification never resolves
    them.  Mirrors the iptables ``SplitSDNATRule``.
    """

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False

        if rule.nat_rule_type != NATRuleType.SDNAT:
            self.tmp_queue.append(rule)
            return True

        osrv = rule.osrv[0] if rule.osrv else None
        tsrv = rule.tsrv[0] if rule.tsrv else None
        translates_src_port, translates_dst_port = _tsrv_translation(osrv, tsrv)

        # DNAT part: keep odst/tdst, clear tsrc
        r1 = rule.clone()
        r1.tsrc = []
        r1.nat_rule_type = NATRuleType.Unknown
        if translates_src_port:
            r1.tsrv = []
        self.tmp_queue.append(r1)

        # SNAT part: keep osrc/tsrc, clear tdst
        r2 = rule.clone()
        r2.tdst = []
        r2.nat_rule_type = NATRuleType.Unknown
        # ODst = original TDst (translated destination becomes match for SNAT)
        r2.odst = list(rule.tdst)
        r2.set_neg('odst', False)
        # The first rule already translated the destination port, so the
        # second one has to match the translated port, not the original -
        # and only the destination half of it, because a destination
        # translation never writes a source port.
        if (
            isinstance(tsrv, TCPUDPService)
            and not rule.is_tsrv_any()
            and (tsrv.dst_range_start or 0) != 0
        ):
            r2.osrv = [destination_port_half(tsrv)]
        if translates_dst_port:
            r2.tsrv = []
        self.tmp_queue.append(r2)

        return True


class VerifyRules2(NATRuleProcessor):
    """Verify OSrv/TSrv consistency after groupServicesByProtocol.

    Checks that TSrv is not set when OSrv is 'Any', and that
    TSrv protocol matches OSrv protocol.
    """

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False

        # "TagService is not allowed in translated service"
        # (RuleElementTSrv::validateChild, fwbuilder5 RuleElement.cpp:569).
        # A packet mark is no port to translate to, and neither print rule
        # has anything to write for it, so the rule would translate without
        # the service the editor shows.
        tags = [obj for obj in rule.tsrv if isinstance(obj, TagService)]
        if tags:
            self.compiler.error(
                rule,
                f'Tag Service "{tags[0].name}" cannot be a translated '
                f'service; the rule is left out',
            )
            return True

        if rule.nat_rule_type != NATRuleType.Return:
            osrv_any = not rule.osrv
            tsrv_any = not rule.tsrv

            if osrv_any and not tsrv_any:
                self.compiler.abort(
                    rule,
                    'Can not use service object in Translated Service '
                    "if Original Service is 'Any'.",
                )
                return True

            if not tsrv_any:
                s1 = rule.osrv[0] if rule.osrv else None
                s2 = rule.tsrv[0] if rule.tsrv else None
                if s1 is not None and s2 is not None:
                    p1 = getattr(s1, 'get_protocol_name', lambda: '')()
                    p2 = getattr(s2, 'get_protocol_name', lambda: '')()
                    if p1 and p2 and p1 != p2:
                        self.compiler.abort(
                            rule,
                            'Translated Service should be either '
                            "'Original' or should contain object of the "
                            'same type as Original Service.',
                        )
                        return True

        self.tmp_queue.append(rule)
        return True


class VerifyRules3(NATRuleProcessor):
    """Drop NAT rules whose chain never sees the interface they match on.

    Counterpart of the iptables ``VerifyRules3``.  iptables refuses ``-i``
    in postrouting and ``-o`` in prerouting outright, so there the mistake
    surfaces at activation time; nftables takes ``iifname`` and ``oifname``
    in either chain without complaining and then never matches the rule, so
    a source translation with an inbound interface would silently translate
    nothing.  Report it and leave the rule out, as the iptables compiler
    does.
    """

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False

        problem = nat_interface_problem(
            rule.ipt_chain or '',
            has_itf_inb=bool(rule.itf_inb),
            has_itf_outb=bool(rule.itf_outb),
            # `iifname` in a nat postrouting chain loads and matches the
            # device a routed packet came in on (kernel commit 28f8bfd1ac94,
            # v5.5); verified by loading such a rule in a namespace.
            iif_in_postrouting=True,
        )
        if problem:
            self.compiler.error(rule, f'Rule {problem}; the rule is left out')
            return True

        self.tmp_queue.append(rule)
        return True


class SplitIfOSrcAny(NATRuleProcessor):
    """Split DNAT rule if OSrc is 'any' and local_nat + firewall_is_part_of_any are on.

    Corresponds to C++ NATCompiler_ipt::splitIfOSrcAny.
    For DNAT rules where OSrc is "any" (empty) or has single_object_negation,
    and the inbound interface is "any", creates a copy with OSrc set to the
    firewall object.
    """

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False

        # Always push the original rule first
        self.tmp_queue.append(rule)

        # Do not split if user nailed inbound interface
        if rule.itf_inb:
            return True

        # Skip rules added to handle negation
        if rule.get_option('rule_added_for_osrc_neg', False):
            return True
        if rule.get_option('rule_added_for_odst_neg', False):
            return True
        if rule.get_option('rule_added_for_osrv_neg', False):
            return True

        if rule.nat_rule_type == NATRuleType.DNAT and (
            rule.is_osrc_any() or rule.osrc_single_object_negation
        ):
            r = rule.clone()
            r.osrc = [self.compiler.fw]
            self.tmp_queue.append(r)

        return True


class SplitIfOSrcMatchesFw(NATRuleProcessor):
    """Split rule if OSrc contains the firewall among other objects.

    Corresponds to C++ NATCompiler_ipt::splitIfOSrcMatchesFw.
    When OSrc has multiple objects and some match the firewall,
    extract those into separate rules.
    """

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False

        # A negated element is left whole for the reason `SplitOnODst`
        # gives: its objects are a conjunction, and one rule each turns
        # them into a disjunction that holds for every packet.
        if len(rule.osrc) <= 1 or rule.osrc_single_object_negation:
            self.tmp_queue.append(rule)
            return True

        nat_comp = cast('NATCompiler_nft', self.compiler)
        fw_likes: list = []
        not_fw_likes: list = []
        for obj in rule.osrc:
            if nat_comp.complex_match(obj, nat_comp.fw):
                fw_likes.append(obj)
            else:
                not_fw_likes.append(obj)

        if fw_likes and not_fw_likes:
            for obj in fw_likes:
                r = rule.clone()
                r.osrc = [obj]
                self.tmp_queue.append(r)
            rule.osrc = not_fw_likes

        self.tmp_queue.append(rule)
        return True


class LocalNATRule(NATRuleProcessor):
    """Assign output chain for DNAT/DNetnat/Redirect rules where OSrc matches FW.

    Corresponds to C++ NATCompiler_ipt::localNATRule.
    For DNAT/DNetnat/Redirect rules: if OSrc matches the firewall, set chain
    to output. If OSrc IS the firewall object itself, clear OSrc to "any".
    """

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False

        nat_comp = cast('NATCompiler_nft', self.compiler)

        if rule.nat_rule_type in (
            NATRuleType.DNAT,
            NATRuleType.DNetnat,
            NATRuleType.Redirect,
        ):
            osrc = rule.osrc[0] if rule.osrc else None
            if osrc is not None and nat_comp.complex_match(osrc, nat_comp.fw):
                rule.ipt_chain = 'output'
                if isinstance(osrc, Firewall) and osrc.id == nat_comp.fw.id:
                    rule.osrc = []

        self.tmp_queue.append(rule)
        return True


class DecideOnChain(NATRuleProcessor):
    """Assign rules to prerouting, postrouting, or output chains."""

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False

        self.tmp_queue.append(rule)

        chain_map = {
            NATRuleType.SNAT: 'postrouting',
            NATRuleType.SNetnat: 'postrouting',
            NATRuleType.Masq: 'postrouting',
            NATRuleType.DNAT: 'prerouting',
            NATRuleType.DNetnat: 'prerouting',
            NATRuleType.Redirect: 'prerouting',
        }

        rt = rule.nat_rule_type
        chain = chain_map.get(rt, '') if rt is not None else ''

        if rule.ipt_chain:
            nat_comp = cast('NATCompiler_nft', self.compiler)
            if rule.ipt_chain == nat_comp.rule_set_chain and chain:
                # A branch rule set writes into a chain of its own, but NAT
                # reaches prerouting and postrouting through different
                # hooks, so the branch needs one chain per direction
                # (NATCompiler_ipt::decideOnChain).
                new_chain = f'{nat_comp.rule_set_chain}_{chain}'
                nat_comp.register_rule_set_chain(new_chain)
                rule.ipt_chain = new_chain
            return True

        if chain:
            rule.ipt_chain = chain
        else:
            no_chain_types = {NATRuleType.NONAT, NATRuleType.Return, NATRuleType.SDNAT}
            if rule.nat_rule_type not in no_chain_types:
                # The printer would put a rule without a chain into
                # postrouting, whatever it translates; it ends here.
                self.compiler.error(
                    rule,
                    f'No chain assignment for NAT rule type: {rule.nat_rule_type}'
                    '. The rule is left out',
                )
                self.tmp_queue.remove(rule)

        return True


class DecideOnTarget(NATRuleProcessor):
    """Assign nftables NAT target based on rule type.

    Maps NAT rule types to nftables verdicts/statements:
    snat, dnat, masquerade, redirect, accept (for NONAT), return.
    """

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False

        self.tmp_queue.append(rule)

        if rule.ipt_target:
            return True

        target_map = {
            NATRuleType.NONAT: 'accept',
            NATRuleType.SNAT: 'snat',
            NATRuleType.SNetnat: 'snat',
            NATRuleType.DNAT: 'dnat',
            NATRuleType.DNetnat: 'dnat',
            NATRuleType.Masq: 'masquerade',
            NATRuleType.Redirect: 'redirect',
            NATRuleType.Return: 'return',
        }

        rt = rule.nat_rule_type
        if rt is not None:
            target = target_map.get(rt, '')
            if target:
                rule.ipt_target = target

        return True


class ReplaceFirewallObjectsODst(NATRuleProcessor):
    """Replace Firewall object in ODst with its non-loopback interfaces.

    For NAT rules where ODst is the firewall itself, replaces it with
    the firewall's Interface objects so that address expansion can
    produce the actual addresses. Skips Masquerade rule types.
    """

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False

        self.tmp_queue.append(rule)

        if rule.nat_rule_type == NATRuleType.Masq:
            return True

        if not rule.odst:
            return True

        odst = rule.odst[0]
        cluster = self.compiler.get_cluster()
        names_this_box = isinstance(odst, Firewall) and (
            odst.id == self.compiler.fw.id
            or (cluster is not None and odst.id == cluster.id)
        )
        if names_this_box:
            # On a cluster member only the copies of the cluster
            # interfaces count: the traffic is addressed to the address
            # the cluster shares, not to the member's own
            # (`NATCompiler_ipt::ReplaceFirewallObjectsODst`, fwbuilder
            # ticket #1185).
            interfaces = [
                iface
                for iface in self.compiler.fw.interfaces
                if not iface.is_loopback()
                and (
                    cluster is None
                    or self.compiler.is_cluster_interface_of(iface, cluster)
                )
            ]
            if interfaces:
                rule.odst = interfaces

        return True


class SplitODstForSNAT(NATRuleProcessor):
    """Give each group of destinations behind one interface its own rule.

    Ports ``NATCompiler::splitODstForSNAT`` (NATCompiler.cpp:851).
    ``ReplaceFirewallObjectsTSrc`` resolves the firewall object in TSrc
    from the *first* original destination and writes the answer into the
    whole rule, and ``AssignInterface`` derives the outgoing interface
    from that same answer.  With destinations behind two interfaces the
    second rule therefore carried the first interface's name and address:
    it could never match, so that traffic left the firewall with its
    private source address untranslated and nothing came back.

    Must run before ``ReplaceFirewallObjectsTSrc``, which is where the
    single answer is picked.

    A negated destination is left whole: "none of these" is one condition,
    and one rule per destination would ask "not this one" in each, which
    together let nearly everything through.  nftables keeps such an element
    as a single ``!=`` over a set, so there is nothing to group anyway.
    """

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False

        if (
            rule.nat_rule_type != NATRuleType.SNAT
            or len(rule.odst) <= 1
            or rule.odst_single_object_negation
            or rule.get_neg('odst')
        ):
            self.tmp_queue.append(rule)
            return True

        groups: dict[str, list] = {}
        for obj in rule.odst:
            iface = self.compiler.find_interface_for(obj, self.compiler.fw)
            groups.setdefault(str(iface.id) if iface is not None else '', []).append(
                obj
            )

        if len(groups) <= 1:
            self.tmp_queue.append(rule)
            return True

        for objects in groups.values():
            r = rule.clone()
            r.odst = objects
            self.tmp_queue.append(r)

        return True


class ReplaceFirewallObjectsTSrc(NATRuleProcessor):
    """Replace Firewall object in TSrc with the interface facing ODst.

    Corresponds to C++ NATCompiler_ipt::ReplaceFirewallObjectsTSrc.
    For SNAT rules where TSrc is the firewall itself, finds the
    interface whose network contains the ODst address and uses that
    interface.  Falls back to all eligible interfaces when ODst is
    "any" or no matching interface is found.
    """

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False

        self.tmp_queue.append(rule)

        if rule.nat_rule_type in (NATRuleType.Masq, NATRuleType.Redirect):
            return True

        if not rule.tsrc:
            return True

        tsrc = rule.tsrc[0]
        cluster = self.compiler.get_cluster()
        if not (
            isinstance(tsrc, Firewall)
            and (
                tsrc.id == self.compiler.fw.id
                or (cluster is not None and tsrc.id == cluster.id)
            )
        ):
            return True

        # TSrc is the firewall — replace with the interface facing ODst.
        # On a cluster member the interface facing the destination is
        # looked for on the *cluster*, because that is where the shared
        # addresses are (`NATCompiler_ipt::ReplaceFirewallObjectsTSrc`);
        # the one facing the source stays the member's own.
        odst = rule.odst[0] if rule.odst else None
        osrc = rule.osrc[0] if rule.osrc else None

        odst_owner = cluster if cluster is not None else self.compiler.fw
        odst_iface = (
            self.compiler.find_interface_for(odst, odst_owner) if odst else None
        )
        osrc_iface = (
            self.compiler.find_interface_for(osrc, self.compiler.fw) if osrc else None
        )

        # When ODst has single_object_negation, skip the direct match
        # and fall through to the fallback (excluding odst_iface).
        if odst_iface is not None and not rule.odst_single_object_negation:
            rule.tsrc = [odst_iface]
            return True

        # Fallback: use all non-loopback, non-unnumbered, non-bridge interfaces,
        # excluding the interface facing OSrc (per C++ logic).
        # Also exclude odst_iface when single_object_negation is set.
        # The C++ compares the two interfaces by *name* here and says
        # why: on a cluster member `odst_iface` is a child of the cluster
        # and `osrc_iface` a child of the firewall, so their ids never
        # match even where they stand for the same NIC.
        interfaces = [
            iface
            for iface in self.compiler.fw.interfaces
            if not iface.is_loopback()
            and not iface.is_unnumbered()
            and not iface.is_bridge_port()
            and not (osrc_iface and iface.name == osrc_iface.name)
            and not (
                rule.odst_single_object_negation
                and odst_iface
                and iface.name == odst_iface.name
            )
            and (
                cluster is None or self.compiler.is_cluster_interface_of(iface, cluster)
            )
        ]
        if interfaces:
            rule.tsrc = interfaces
        else:
            self.compiler.abort(
                rule,
                'Could not find suitable interface for the NAT rule. '
                'Perhaps all interfaces are unnumbered?',
            )

        return True


class DynamicInterfaceInTSrc(NATRuleProcessor):
    """Masquerade a source translation whose address is only known at run time.

    An interface that is not regular (dynamic, unnumbered, bridge port)
    carries no address the compiler could write into the rule, so the rule
    masquerades: the address of the outgoing interface, picked per packet.

    "Use SNAT instead of MASQUERADE" asks for the address itself, and the
    rule then keeps its type - ``NATPrintRule_nft`` writes it into a chain
    the script fills once the ruleset is loaded, one rule per address the
    device turns out to carry.  That is the same answer the iptables
    compiler gives (C++ ``NATCompiler_ipt::dynamicInterfaceInTSrc``, whose
    print rule writes the loop over ``$i_<iface>_list``), and it is why the
    option exists: masquerading looks the address up for every packet,
    where SNAT names it once.
    """

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False

        self.tmp_queue.append(rule)

        if rule.nat_rule_type != NATRuleType.SNAT or not rule.tsrc:
            return True

        tsrc = rule.tsrc[0]
        if not isinstance(tsrc, Interface) or tsrc.is_regular():
            return True

        if tsrc.is_failover_interface():
            # The cluster's interface exists on no machine, so the script
            # would read the address of a device that is not there - and
            # with "use SNAT instead of MASQUERADE" the translation then
            # names nothing and the packets leave with their own source
            # address.  The interface the member firewall actually has is
            # what the failover group names
            # (C++ ``NATCompiler_ipt::dynamicInterfaceInTSrc``).
            rule.tsrc = [self.compiler.correct_for_cluster(tsrc), *rule.tsrc[1:]]

        if not rule.get_option('ipt_use_snat_instead_of_masq', False):
            rule.nat_rule_type = NATRuleType.Masq
            rule.ipt_target = 'masquerade'

        return True


class AlwaysUseMasquerade(NATRuleProcessor):
    """Masquerade a source translation the rule asks to masquerade.

    The NAT rule options carry a "Use MASQUERADE target" checkbox
    (``ipt_use_masq``).  Its name is historical, the option is offered for
    every NAT rule, and nftables has the ``masquerade`` statement, so the
    answer has to be the same on both platforms: translate the source to
    the address of the interface the packet leaves by instead of the
    address the rule names.  Same shape as the iptables
    ``AlwaysUseMasquerade`` (C++ ``NATCompiler_ipt::alwaysUseMasquerading``,
    NATCompiler_ipt.cpp:1335), and it runs after
    ``DynamicInterfaceInTSrc`` for the same reason: a translation that
    already masquerades needs no second look.
    """

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False

        self.tmp_queue.append(rule)

        if rule.nat_rule_type != NATRuleType.SNAT:
            return True

        if rule.get_option('ipt_use_masq', False):
            rule.nat_rule_type = NATRuleType.Masq
            rule.ipt_target = 'masquerade'

        return True


class VerifyRuleWithMAC(NATRuleProcessor):
    """Take the MAC out of a NAT rule in a chain that cannot see one.

    A locally generated packet has no link-layer header, and
    ``nft_payload_eval`` gives up on any ``NFT_PAYLOAD_LL_HEADER`` read
    without one (``net/netfilter/nft_payload.c``: ``if
    (!skb_mac_header_was_set(skb) || skb_mac_header_len(skb) == 0) goto
    err``).  The rule loads and then never matches, so a translation
    carrying one would silently stop translating.

    Postrouting is deliberately not on the list, the same answer this
    platform's ``CheckMACInOUTPUTChain`` gives: a forwarded packet still
    carries the header it arrived with, so an ``ether saddr`` there is a
    real match.  iptables has no such distinction - ``xt_mac`` does not
    register for the hook at all - so its ``VerifyRuleWithMAC`` strips the
    MAC in postrouting and the two platforms differ there on purpose.

    All three shapes a MAC arrives in are searched, because the print rule
    renders an ``ether`` match for every one of them: a bare
    ``PhysAddress``, a ``CombinedAddress`` pairing one with an address, and
    an interface or host whose only address is a MAC.  A combined address
    keeps its IP half and loses only the MAC, which is what the iptables
    sibling and ``NATCompiler_ipt.cpp:2288`` do.
    """

    #: The chains an ethernet address cannot be matched in.
    FORBIDDEN_CHAINS = ('output',)

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False

        if not rule.osrc or (rule.ipt_chain or '').lower() not in (
            self.FORBIDDEN_CHAINS
        ):
            self.tmp_queue.append(rule)
            return True

        kept, mac_name = strip_mac_objects(rule.osrc)
        if not mac_name:
            self.tmp_queue.append(rule)
            return True

        rule.osrc = kept

        if not kept:
            self.compiler.abort(
                rule,
                f'NAT rule can not match MAC address, and after removing '
                f"object '{mac_name}' from OSrc it becomes 'Any'",
            )
            return True

        self.compiler.warning(
            rule,
            f'NAT rule can not match MAC address in the '
            f"{rule.ipt_chain} chain. Object '{mac_name}' removed from the rule",
        )
        self.tmp_queue.append(rule)
        return True


class CheckUserServiceInWrongChains(NATRuleProcessor):
    """Drop a NAT rule that matches the connection owner in prerouting.

    ``meta skuid`` reads the socket the packet came from, which a packet
    arriving from the wire does not have.  The kernel registers the socket
    metadata for the local-out and postrouting hooks only (the same mask
    ``net/netfilter/xt_owner.c`` declares for the iptables owner match), so
    the rule is refused and, with it, the whole ruleset.  The policy
    compiler already guards this; a NAT rule reaches prerouting through
    every DNAT and Redirect rule.
    """

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False

        srv = rule.osrv[0] if rule.osrv else None
        if isinstance(srv, UserService) and (rule.ipt_chain or '').lower() == (
            'prerouting'
        ):
            self.compiler.warning(
                rule,
                'nftables matches the connection owner only in the output and '
                'postrouting chains, where the packet still has the socket '
                'that produced it',
            )
            return True  # drop rule

        self.tmp_queue.append(rule)
        return True


class GroupServicesByProtocol(NATRuleProcessor):
    """Split rules with mixed-protocol services."""

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False

        if len(rule.osrv) <= 1:
            self.tmp_queue.append(rule)
            return True

        groups: dict[int, list] = {}
        for srv in rule.osrv:
            proto = srv.get_protocol_number()
            groups.setdefault(proto, []).append(srv)

        if len(groups) <= 1:
            self.tmp_queue.append(rule)
            return True

        for srv_list in groups.values():
            r = rule.clone()
            r.osrv = srv_list
            self.tmp_queue.append(r)

        return True


class ConvertToAtomicForAddresses(NATRuleProcessor):
    """Split rules with multiple addresses into individual atomic rules.

    A negated element is kept whole.  "Not one of these addresses" means
    none of them, so splitting it into one rule per address would turn the
    condition into "not this one", which every other address satisfies; the
    print rule renders the list as ``!= { a, b }`` instead.
    """

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False

        keep_osrc = bool(rule.osrc_single_object_negation) and len(rule.osrc) > 1
        keep_odst = bool(rule.odst_single_object_negation) and len(rule.odst) > 1

        osrc_list = [None] if keep_osrc else (rule.osrc or [None])
        odst_list = [None] if keep_odst else (rule.odst or [None])
        tsrc_list = rule.tsrc or [None]
        tdst_list = rule.tdst or [None]

        for osrc in osrc_list:
            for odst in odst_list:
                for tsrc in tsrc_list:
                    for tdst in tdst_list:
                        r = rule.clone()
                        if not keep_osrc:
                            r.osrc = [osrc] if osrc is not None else []
                        if not keep_odst:
                            r.odst = [odst] if odst is not None else []
                        r.tsrc = [tsrc] if tsrc is not None else []
                        r.tdst = [tdst] if tdst is not None else []
                        self.tmp_queue.append(r)

        return True


class AssignInterface(NATRuleProcessor):
    """Assign outbound interface for SNAT/Masquerade rules."""

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False

        if rule.nat_rule_type not in (NATRuleType.SNAT, NATRuleType.Masq):
            self.tmp_queue.append(rule)
            return True

        if rule.itf_inb or rule.itf_outb:
            self.tmp_queue.append(rule)
            return True

        # "Original" leaves the element empty, and such a rule still has
        # to name the interfaces it can leave by: the C++ reads the Any
        # object here, fails the Interface cast and falls through to the
        # interface groups below.
        tsrc = rule.tsrc[0] if rule.tsrc else None

        iface = None
        if isinstance(tsrc, Interface):
            iface = tsrc
        elif isinstance(tsrc, Address) and tsrc.interface is not None:
            iface = tsrc.interface

        if iface is not None:
            owner = iface.device
            if iface.device_id == self.compiler.fw.id:
                rule.itf_outb = [iface]
                self.tmp_queue.append(rule)
                return True
            if isinstance(owner, Cluster):
                # The rule translates to a cluster interface, so it leaves
                # by the interface this member has in the failover group -
                # and TSrc stays the cluster interface, because the address
                # it translates to is the one the cluster shares
                # (NATCompiler_ipt::AssignInterface says so in the same
                # words).  A cluster interface with no failover group is
                # the copy of a member interface and is used as it stands.
                member_iface = iface
                if iface.is_failover_interface():
                    member_iface = iface.get_failover_group().get_interface_for_member(
                        self.compiler.fw
                    )
                if member_iface is not None:
                    rule.itf_outb = [member_iface]
                    self.tmp_queue.append(rule)
                    return True

        # TSrc is not tied to an interface of this firewall, so the rule
        # has to name every interface the translated traffic could leave
        # by - one rule per interface *group*, the way fwbuilder's
        # `regular_interfaces` map does it, so eth0..eth3 become one
        # `oifname "eth*"` instead of four rules.
        groups = build_interface_groups(
            self.compiler.fw, bool(getattr(self.compiler, 'ipv6', False))
        )
        n = 0
        for group_name, members in sorted(groups.items()):
            if group_name == '*' or not members:
                continue
            r = rule.clone()
            r.itf_outb = [interface_group_object(self.compiler.fw, group_name)]
            self.tmp_queue.append(r)
            n += 1

        if n == 0:
            self.tmp_queue.append(rule)

        return True
