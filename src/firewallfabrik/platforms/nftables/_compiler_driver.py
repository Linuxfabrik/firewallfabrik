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

"""CompilerDriver_nft: nftables compilation orchestrator.

This is the main entry point for nftables compilation. The run() method
orchestrates: preprocessor -> NAT compilation -> policy compilation ->
routing compilation -> nft script assembly -> file writing.

Output is a Bash shell script wrapper that applies the compiled nft
rules via a heredoc piped to ``nft -f``.
"""

from __future__ import annotations

import io
import os
import socket
import textwrap
from pathlib import Path
from typing import TYPE_CHECKING

import sqlalchemy

from firewallfabrik.compiler._base import CompilerStatus
from firewallfabrik.compiler._comp_rule import load_rules
from firewallfabrik.compiler.processors._policy import (
    is_mangle_only_rule_set,
    rule_set_classifies,
    rule_set_has_mangle_rules,
)
from firewallfabrik.core.objects import (
    NAT,
    Firewall,
    Policy,
    Routing,
    RuleSet,
)
from firewallfabrik.driver._compiler_driver import CompilerDriver
from firewallfabrik.driver._configlet import Configlet
from firewallfabrik.driver._jinja2_template import Jinja2Template
from firewallfabrik.platforms.linux._automatic_rules import AutomaticRules
from firewallfabrik.platforms.linux._conntrack_helpers import (
    anti_spoofing_warning,
    helpers_used,
    nat_helper_modules,
)
from firewallfabrik.platforms.linux._netfilter import (
    forwarding_is_off,
    is_valid_mgmt_address,
    mgmt_address_family,
    mgmt_address_is_ipv6,
)
from firewallfabrik.platforms.nftables import __compiler_version__
from firewallfabrik.platforms.nftables._identifiers import nft_object_name
from firewallfabrik.platforms.nftables._utils import (
    get_nftables_version,
    nft_chain_priority,
    nft_mangle_chain_type,
    nft_tcp_flags,
)

if TYPE_CHECKING:
    import sqlalchemy.orm

    from firewallfabrik.core._database import DatabaseManager

AF_INET = socket.AF_INET
AF_INET6 = socket.AF_INET6


def _declare_dynamic_sets(sets: dict[str, str | tuple[str, bool, int]]) -> str:
    """Declare the dynamic sets a per-source connection limit counts in.

    A rule can only add elements to a set that is already an object of the
    table (netfilter nftables doc/sets.txt).  `flags dynamic` is what lets
    the rule create the elements as it sees new addresses.
    """
    if not sets:
        return ''
    out = []
    for name, spec in sorted(sets.items()):
        addr_type, timeout, size = spec if isinstance(spec, tuple) else (spec, False, 0)
        flags = 'dynamic,timeout' if timeout else 'dynamic'
        out.append(f'    set {name} {{\n        type {addr_type}\n')
        if size:
            out.append(f'        size {size}\n')
        out.append(f'        flags {flags}\n    }}\n')
    out.append('\n')
    return ''.join(out)


def _declare_limits(limits: dict[str, str]) -> str:
    """Declare the named limit objects the rate-limited rules count in.

    Like a counter, a limit has to exist as an object of the table before
    a rule can name it (netfilter nftables doc/stateful-objects.txt).
    """
    if not limits:
        return ''
    out = []
    for name, rate in limits.items():
        out.append(f'    limit {name} {{\n        {rate}\n    }}\n')
    out.append('\n')
    return ''.join(out)


def _declare_counters(names: list[str]) -> str:
    """Declare the named counter objects an accounting rule counts into.

    A counter has to exist as an object of the table before a rule can name
    it (netfilter nftables doc/stateful-objects.txt).
    """
    if not names:
        return ''
    out = []
    for name in names:
        out.append(f'    counter {name} {{\n    }}\n')
    out.append('\n')
    return ''.join(out)


_SET_LOADERS = {
    'file': 'load_address_table',
    'host': 'load_dns_name',
    'interface': 'load_interface_address',
}


def _declare_address_tables(tables: dict[str, tuple[str, bool, str]]) -> str:
    """Declare the named sets an address table rule matches against.

    The set has to exist before a rule can name it.  ``flags interval``
    makes it hold networks as well as single addresses, which is what an
    address table file may carry, and ``auto-merge`` folds the ones that
    overlap into each other: an interval set otherwise refuses the whole
    element list with "conflicting intervals specified", and a hand-kept
    block list regularly holds a host that is already covered by one of its
    networks (netfilter nftables doc/sets.txt).
    """
    if not tables:
        return ''
    out = []
    for name, (_source, ipv6, _kind) in sorted(tables.items()):
        addr_type = 'ipv6_addr' if ipv6 else 'ipv4_addr'
        out.append(
            f'    set {name} {{\n'
            f'        type {addr_type}\n'
            f'        flags interval\n'
            f'        auto-merge\n'
            f'    }}\n'
        )
    out.append('\n')
    return ''.join(out)


def _prepend(prefix: str, text: str) -> str:
    """Prepend a string to every non-empty line."""
    if not text:
        return text
    lines = text.split('\n')
    return '\n'.join(prefix + line if line else '' for line in lines)


class CompilerDriver_nft(CompilerDriver):
    """Orchestrates full nftables compilation.

    Creates and runs NAT and policy compilers, then assembles the
    output into a Bash shell script wrapper.
    """

    def my_platform_name(self) -> str:
        return 'nftables'

    def __init__(self, db: DatabaseManager) -> None:
        super().__init__(db)
        self.have_nat: bool = False
        self.have_filter: bool = False
        # Whether any rule set asks for IPv6.  Decides the filter and mangle
        # table family (`inet` when both families share one, `ip` otherwise)
        # and, through that, whether a rule has to name its family itself.
        self._any_rs_ipv6: bool = False
        self._branch_chains: set[str] = set()
        # The branch jumps that close a cycle, by (source, target) rule set
        # name; the kernel refuses such a jump.
        self._branch_loop_edges: set[tuple[str, str]] = set()
        self._mangle_only_branch_chains: set[str] = set()
        self._mangle_branch_chains: set[str] = set()
        self._classifying_branch_chains: set[str] = set()
        # Which chains each NAT branch rule set filled, per address family.
        # A NAT table is per family, so a branch that only has IPv4 rules
        # must not be jumped to from the IPv6 table.
        self._nat_branch_chains: dict[str, list[str]] = {}
        self.have_connmark: bool = False
        self.have_connmark_in_output: bool = False
        # The shape each meter was given, across every rule set and both
        # table passes.  A meter is a set, and nftables refuses the whole
        # ruleset when a second rule asks the same one for a different key
        # or a different timeout - which a compiler that only sees its own
        # rule set cannot notice.
        self._meters: dict[str, tuple[str, str, str, str]] = {}
        self._automatic_rules: list = []
        self.filter_counters: list[str] = []
        self.mangle_counters: list[str] = []
        # Connection tracking helpers: the names the accepting rules assign,
        # scanned before any rule set is compiled, and the `ct helper`
        # objects of the filter table, shared by every compiler of it.
        self._helpers_used: set[str] = set()
        self._firewall_has_nat: bool = False
        self.filter_helper_objects: dict[str, str] = {}
        # Named limit objects, per table.  Every compiler of the table gets
        # the same dict, so a rate limit table name two rule sets share is
        # seen as shared.
        self.filter_limits: dict[str, str] = {}
        self.mangle_limits: dict[str, str] = {}
        # Dynamic sets a per-source connection limit counts in, per table.
        self.filter_dynamic_sets: dict[str, str | tuple[str, bool, int]] = {}
        self.mangle_dynamic_sets: dict[str, str | tuple[str, bool, int]] = {}
        # Address tables rendered as named sets, per table of the ruleset.
        # Each maps the set name to the file the script reads it from.
        self.filter_address_tables: dict[str, tuple[str, bool, str]] = {}
        self.mangle_address_tables: dict[str, tuple[str, bool, str]] = {}
        self.nat_address_tables: dict[str, dict[str, tuple[str, bool, str]]] = {}
        # The regular chains a NAT rule translating to a run-time address
        # jumps into, per address family.  Each maps the chain name to the
        # interface the address comes from and the rule the script writes
        # once per address it finds.
        self.nat_runtime_chains: dict[str, dict[str, tuple[str, bool, str]]] = {}
        # The (family, name) pairs the generated ruleset installs.
        self.installed_tables: list[tuple[str, str]] = []

    def run(
        self,
        cluster_id: str,
        fw_id: str,
        single_rule_id: str,
    ) -> str:
        """Main compilation entry point.

        Performs the full nftables compilation pipeline:
        1. Look up firewall object
        2. Create OS configurator
        3. For each address family (IPv4/IPv6):
           a. Compile NAT rules
           b. Compile policy rules
        4. Compile routing rules
        5. Assemble shell script with embedded nft rules
        6. Write output file
        """
        from firewallfabrik.platforms.nftables._os_configurator import (
            OSConfigurator_nft,
        )

        # -- Look up firewall --
        with self.compile_session() as session:
            if not fw_id:
                self.error('No firewall ID provided')
                return ''

            cluster, fw = self.get_firewall_and_cluster(session, cluster_id, fw_id)

            if fw is None:
                self.error(f'Firewall {fw_id} not found')
                return ''
            if cluster_id and cluster is None:
                self.error(f'Cluster {cluster_id} not found')
                return ''

            self.fw = fw
            self.cluster = cluster

            # A member firewall inherits the cluster's interfaces and rule
            # sets before anything else looks at it
            # (CompilerDriver::populateClusterElements).  The session is
            # rolled back when the compile ends, so none of it reaches the
            # object tree the editor shows.
            if cluster is not None:
                cluster_problem = self.populate_cluster_elements(session, cluster, fw)
                if cluster_problem:
                    self.error(cluster_problem)
                    return ''
                # A cluster member has to see the other members, or both
                # consider themselves master and conntrackd replicates
                # nothing (AutomaticRules_ipt, called from
                # CompilerDriver_ipt::run before the rule ids are
                # assigned).
                automatic_rules = AutomaticRules(fw, session)
                self._automatic_rules = automatic_rules.build()
                for problem in automatic_rules.problems:
                    self.error(problem)

            iface_err = self.check_interface_addresses(fw)
            if iface_err:
                self.all_errors.append(iface_err)
                return ''

            try:
                options = fw.options or {}

                self._warn_unsupported_options(options, fw)
                self._warn_unset_release(fw, 'nftables')

                # Create OS configurator
                oscnf = OSConfigurator_nft(session, fw)

                # Gather all rule sets
                all_policies = (
                    session.execute(
                        sqlalchemy.select(Policy).where(
                            Policy.device_id == fw.id,
                        ),
                    )
                    .scalars()
                    .all()
                )

                all_nat = (
                    session.execute(
                        sqlalchemy.select(NAT).where(
                            NAT.device_id == fw.id,
                        ),
                    )
                    .scalars()
                    .all()
                )

                all_routing = (
                    session.execute(
                        sqlalchemy.select(Routing).where(
                            Routing.device_id == fw.id,
                        ),
                    )
                    .scalars()
                    .all()
                )

                # A cluster's rule sets are what its members have in
                # common; a member overrides one by giving a rule set of its
                # own the same name (CompilerDriver::mergeRuleSets).  All
                # three kinds move across, the way the C++ calls the merge
                # once per type (CompilerDriver.cpp:1095): where a cluster
                # keeps the routes its members share, a member compiled
                # without them installs the new packet filter and none of
                # the routes it needs to reach anything.
                if cluster is not None:
                    all_policies = self.merge_rule_sets(
                        cluster, fw, all_policies, Policy
                    )
                    all_nat = self.merge_rule_sets(cluster, fw, all_nat, NAT)
                    all_routing = self.merge_rule_sets(
                        cluster, fw, all_routing, Routing
                    )

                self.warn_about_missing_top_rule_sets(fw, all_policies, all_nat)

                # A Branch rule may point at a rule set of another firewall
                # object; that rule set is compiled into this ruleset, or
                # the jump names a chain nothing declares and nft refuses
                # the whole thing
                # (CompilerDriver::findImportedRuleSets, issue #156).
                imported_policies = self.find_imported_rule_sets(
                    session, fw, list(all_policies), Policy
                )
                imported_nat = self.find_imported_rule_sets(
                    session, fw, list(all_nat), NAT
                )
                self._imported_rule_sets = {
                    rs.id for rs in (*imported_policies, *imported_nat)
                }
                all_policies = [*all_policies, *imported_policies]
                all_nat = [*all_nat, *imported_nat]

                # Every reader after this point names the branch target by
                # the name on the rule, and only the id beside it is kept
                # current.
                self.resolve_branch_names(session, [*all_policies, *all_nat])

                # The automatic rules at the top of the base chains send the
                # RELATED connections of exactly these helpers through the
                # helper chains, and a branch rule set is compiled before
                # the top one, so they have to be known first.
                self._helpers_used = helpers_used(session, all_policies)
                self._firewall_has_nat = any(
                    not rule.disabled
                    for nat_rs in all_nat
                    for rule in load_rules(session, nat_rs)
                )
                warning = anti_spoofing_warning(
                    fw,
                    self._helpers_used,
                    self.ipv4_run and any(rs.ipv4 for rs in all_policies),
                    self.ipv6_run and any(rs.ipv6 for rs in all_policies),
                )
                if warning:
                    self.all_warnings.append(warning)

                # Determine whether to run IPv4/IPv6 compilation passes
                # based on the rule sets' explicit address-family flags.
                # If no rule set enables IPv6, skip the IPv6 pass entirely.
                self._any_rs_ipv6 = any(rs.ipv6 for rs in (*all_policies, *all_nat))
                if not self._any_rs_ipv6:
                    self.ipv6_run = False

                # Every branch rule set becomes a regular chain of that name.
                # Each rule set is compiled by a compiler of its own, so the
                # names have to be collected here for the one compiling the
                # rule that jumps into a branch to recognise its target.
                self._branch_chains = {
                    nft_object_name(rs.name)
                    for rs in all_policies
                    if not self._is_top_ruleset(rs)
                }
                # Of those, the ones that compile into the mangle table
                # alone: a rule branching into one has nothing to jump to in
                # the filter table.
                self._mangle_only_branch_chains = {
                    nft_object_name(rs.name)
                    for rs in all_policies
                    if not self._is_top_ruleset(rs) and is_mangle_only_rule_set(rs)
                }
                # And the ones holding a rule that tags or classifies: a
                # rule branching into one has to be compiled into the mangle
                # table as well, or nothing ever reaches those rules
                # (CompilerDriver_ipt::findBranchesInMangleTable, which sets
                # the rule's own "branch in mangle table" option for it).
                self._mangle_branch_chains = {
                    nft_object_name(rs.name)
                    for rs in all_policies
                    if not self._is_top_ruleset(rs) and rule_set_has_mangle_rules(rs)
                }
                # Of those, the ones that assign a traffic class: iptables
                # refuses a jump into them from prerouting.
                self._classifying_branch_chains = {
                    nft_object_name(rs.name)
                    for rs in all_policies
                    if not self._is_top_ruleset(rs) and rule_set_classifies(rs)
                }
                # A jump into a chain that can reach itself is refused
                # by the kernel; only the jump that closes the cycle is
                # named, so the rest of the branch tree stays reachable.
                # The names are the rule sets' own, not the sanitised chain
                # names, because that is what a Branch rule carries.
                self._branch_loop_edges = self.find_branch_loop_edges(
                    session, [*all_policies, *all_nat]
                )

                # Determine IPv4/IPv6 run order (based on GUI option)
                ipv4_6_runs: list[int] = []
                ipv4_6_order = self.firewall_option(fw, 'ipv4_6_order')
                if not ipv4_6_order or ipv4_6_order == 'ipv4_first':
                    if self.ipv4_run:
                        ipv4_6_runs.append(AF_INET)
                    if self.ipv6_run:
                        ipv4_6_runs.append(AF_INET6)
                elif ipv4_6_order == 'ipv6_first':
                    if self.ipv6_run:
                        ipv4_6_runs.append(AF_INET6)
                    if self.ipv4_run:
                        ipv4_6_runs.append(AF_INET)

                # Collect all compiled rules per chain per AF
                # Structure: {chain_name: [rule_lines]}
                filter_chains: dict[str, list[str]] = {
                    'input': [],
                    'forward': [],
                    'output': [],
                }
                # Rules that set a packet mark or a traffic class need a
                # chain in front of the routing decision, which the filter
                # hooks run after; they go into a table of their own.
                mangle_chains: dict[str, list[str]] = {
                    'prerouting': [],
                    'input': [],
                    'forward': [],
                    'output': [],
                    'postrouting': [],
                }
                # NAT rules are kept per address family: nftables rejects an
                # `ip6` match inside an `ip` table (and vice versa), so each
                # family needs its own NAT table.
                nat_chains: dict[str, dict[str, list[str]]] = {
                    'ip': {'prerouting': [], 'postrouting': [], 'output': []},
                    'ip6': {'prerouting': [], 'postrouting': [], 'output': []},
                }

                for policy_af in ipv4_6_runs:
                    ipv6_policy = policy_af == AF_INET6

                    # Run preprocessor if we have rules
                    nat_count = sum(
                        1
                        for nat_rs in all_nat
                        if self._matching_address_family(nat_rs, policy_af)
                    )
                    policy_count = sum(
                        1
                        for pol_rs in all_policies
                        if self._matching_address_family(pol_rs, policy_af)
                    )

                    if nat_count or policy_count:
                        from firewallfabrik.platforms.linux._preprocessor import (
                            PreprocessorLinux,
                        )

                        prep = PreprocessorLinux(session, fw, ipv6_policy)
                        if single_rule_id:
                            prep.single_rule_compile_mode = True
                        prep.compile()

                    # --- NAT compilation ---
                    # The NAT table is per address family, so what a branch
                    # rule set filled in the other pass says nothing about
                    # this one: a jump to a chain that stays empty here
                    # would be a jump to a chain nobody declares.
                    self._nat_branch_chains = {}
                    # A branch rule set is compiled before the one branching
                    # into it, so the chains it filled are known when that
                    # rule is written; the top rule set is last, because
                    # every branch is reached from it.
                    top_nat = None
                    for nat_rs in all_nat:
                        if self._matching_address_family(
                            nat_rs, policy_af
                        ) and self._is_top_ruleset(nat_rs):
                            top_nat = nat_rs
                    branch_nat = self.order_branch_rule_sets(
                        session,
                        [rs for rs in all_nat if not self._is_top_ruleset(rs)],
                        self._branch_loop_edges,
                    )
                    for nat_rs in branch_nat:
                        if not self._matching_address_family(nat_rs, policy_af):
                            continue
                        self._process_nat_rule_set(
                            session,
                            fw,
                            nat_rs,
                            single_rule_id,
                            nat_chains,
                            oscnf,
                            policy_af,
                        )

                    if top_nat is not None:
                        self._process_nat_rule_set(
                            session,
                            fw,
                            top_nat,
                            single_rule_id,
                            nat_chains,
                            oscnf,
                            policy_af,
                        )

                    # --- Policy compilation ---
                    for all_top in range(2):
                        for pol_rs in all_policies:
                            if not self._matching_address_family(pol_rs, policy_af):
                                continue
                            is_top = self._is_top_ruleset(pol_rs)
                            if is_top and all_top == 0:
                                continue
                            if not is_top and all_top == 1:
                                continue

                            self._process_policy_rule_set(
                                session,
                                fw,
                                pol_rs,
                                single_rule_id,
                                filter_chains,
                                oscnf,
                                policy_af,
                            )
                            self._process_mangle_rule_set(
                                session,
                                fw,
                                pol_rs,
                                single_rule_id,
                                mangle_chains,
                                oscnf,
                                policy_af,
                            )

                # --- Routing compilation ---
                from firewallfabrik.platforms.linux._routing_compiler import (
                    RoutingCompilerLinux,
                )

                routing_output = ''
                routing_rs = self.routing_rule_set(fw, all_routing)

                if routing_rs:
                    routing_compiler = RoutingCompilerLinux(session, fw, False)
                    routing_compiler.set_source_ruleset(routing_rs)
                    routing_compiler.source_ruleset = routing_rs

                    if single_rule_id:
                        routing_compiler.single_rule_compile_mode = True
                        routing_compiler.single_rule_id = single_rule_id
                    routing_compiler.verbose = self.verbose > 0
                    # --xr, the routing counterpart of --xp and --xn.  The
                    # two siblings were handed to their compilers and this
                    # one was not, so the flag did nothing on either
                    # platform although the developer guide documents it.
                    routing_compiler.debug_rule = self.debug_rule_routing
                    routing_compiler.rule_debug_on = self.debug_rule_routing >= 0
                    routing_compiler.source_dir = self.source_dir

                    routing_rules_count = routing_compiler.prolog()
                    if routing_rules_count > 0:
                        routing_compiler.compile()
                        routing_compiler.epilog()

                    routing_output = routing_compiler.output.getvalue()

                    if routing_compiler.get_errors() or routing_compiler.get_warnings():
                        self.all_errors.extend(routing_compiler.get_errors())
                        self.all_warnings.extend(routing_compiler.get_warnings())

                # --- Assemble nft rules body ---
                nft_rules_body = self._assemble_nft_rules_body(
                    fw,
                    oscnf,
                    filter_chains,
                    nat_chains,
                    self._any_rs_ipv6,
                    mangle_chains,
                )

                # Single-rule compile mode: return raw rules (no shell wrapper)
                if self.single_rule_compile_on:
                    errors_str = '\n'.join(self.all_errors)
                    return errors_str + nft_rules_body + routing_output

                # --- Determine output file names (needed for manifest) ---
                cluster_name = cluster.name if cluster is not None else ''
                self.determine_output_file_names(fw, cluster_name)

                # --- Assemble shell script ---
                script = self._assemble_shell_script(
                    fw,
                    nft_rules_body,
                    routing_output,
                    oscnf,
                )

                # --- Write output file ---
                fw_id_str = str(fw.id)
                output_path = self.file_names.get(fw_id_str, '')
                if output_path:
                    self.info(f'Output file name: {output_path}')
                    try:
                        out_p = Path(output_path)
                        out_p.parent.mkdir(parents=True, exist_ok=True)
                        # The script runs on a Linux host whatever OS compiled
                        # it. Without newline='\n' Python writes os.linesep,
                        # which on Windows is CRLF, and the shebang line then
                        # names '/bin/sh\r' (#175).
                        out_p.write_text(script, encoding='utf-8', newline='\n')
                        out_p.chmod(0o755)
                        if self.all_errors:
                            self.info(' Compiled with errors')
                        elif self.all_warnings:
                            self.info(' Compiled with warnings')
                        else:
                            self.info(' Compiled successfully')
                    except OSError as ex:
                        self.error(
                            f'Failed to open file {output_path} for writing: {ex}'
                        )
                        return str(ex)

            except Exception as ex:
                self._status = CompilerStatus.FWCOMPILER_ERROR
                return str(ex)

        return ''

    def _process_nat_rule_set(
        self,
        session: sqlalchemy.orm.Session,
        fw: Firewall,
        nat_rs: RuleSet,
        single_rule_id: str,
        nat_chains: dict[str, dict[str, list[str]]],
        oscnf,
        policy_af: int,
    ) -> None:
        """Compile a single NAT rule set."""
        from firewallfabrik.platforms.nftables._nat_compiler import (
            NATCompiler_nft,
        )

        ipv6_policy = policy_af == AF_INET6

        nat_compiler = NATCompiler_nft(session, fw, ipv6_policy, oscnf)
        # Which chains a branch rule set ended up using decides where a rule
        # branching into it can jump.  Each rule set gets its own compiler,
        # so the answer is collected here and handed to the next one; a
        # branch rule set is compiled before the top one, so a branch of the
        # top rule set finds its entry.
        nat_compiler.branch_ruleset_to_chain_mapping = self._nat_branch_chains
        nat_compiler.branch_loop_edges = self._branch_loop_edges
        if not self._is_top_ruleset(nat_rs):
            nat_compiler.register_rule_set_chain(nft_object_name(nat_rs.name))
        nat_compiler.set_source_ruleset(nat_rs)
        nat_compiler.source_ruleset = nat_rs

        if single_rule_id:
            nat_compiler.single_rule_compile_mode = True
            nat_compiler.single_rule_id = single_rule_id
        nat_compiler.verbose = self.verbose > 0
        # Whether a rule the address-family filter empties is still
        # compiled for the family it does name.
        nat_compiler.other_family_is_compiled = self._other_family_is_compiled(
            nat_rs, policy_af
        )
        nat_compiler.source_dir = self.source_dir
        nat_compiler.debug_rule = self.debug_rule_nat
        nat_compiler.rule_debug_on = self.debug_rule_nat >= 0

        nat_rules_count = nat_compiler.prolog()
        if nat_rules_count > 0:
            nat_compiler.compile()
            nat_compiler.epilog()

        self.have_nat = self.have_nat or (nat_rules_count > 0)

        # Collect per-chain rules from the compiler into this rule set's
        # address family, so IPv4 and IPv6 NAT rules land in separate tables.
        family_key = 'ip6' if ipv6_policy else 'ip'
        fam_chains = nat_chains.setdefault(
            family_key, {'prerouting': [], 'postrouting': [], 'output': []}
        )
        for chain_name, rules in nat_compiler.chain_rules.items():
            if rules:
                fam_chains.setdefault(chain_name, []).extend(rules)

        if not self._is_top_ruleset(nat_rs):
            self._nat_branch_chains[nft_object_name(nat_rs.name)] = (
                nat_compiler.get_used_chains()
            )

        self.nat_address_tables.setdefault(family_key, {}).update(
            nat_compiler.address_tables
        )
        self.nat_runtime_chains.setdefault(family_key, {}).update(
            nat_compiler.runtime_nat_chains
        )

        if nat_compiler.get_errors() or nat_compiler.get_warnings():
            self.all_errors.extend(nat_compiler.get_errors())
            self.all_warnings.extend(nat_compiler.get_warnings())

    def _process_policy_rule_set(
        self,
        session: sqlalchemy.orm.Session,
        fw: Firewall,
        pol_rs: RuleSet,
        single_rule_id: str,
        filter_chains: dict[str, list[str]],
        oscnf,
        policy_af: int,
    ) -> None:
        """Compile a single policy rule set."""
        from firewallfabrik.platforms.nftables._policy_compiler import (
            PolicyCompiler_nft,
        )

        ipv6_policy = policy_af == AF_INET6

        policy_compiler = PolicyCompiler_nft(session, fw, ipv6_policy, oscnf)
        policy_compiler.automatic_rules = self._automatic_rules
        policy_compiler.meters = self._meters
        policy_compiler.limits = self.filter_limits
        policy_compiler.helpers_used = self._helpers_used
        policy_compiler.helper_objects = self.filter_helper_objects
        policy_compiler.shared_inet_table = self._any_rs_ipv6
        policy_compiler.branch_chains = self._branch_chains
        policy_compiler.branch_loop_edges = self._branch_loop_edges
        policy_compiler.mangle_only_branch_chains = self._mangle_only_branch_chains
        policy_compiler.mangle_branch_chains = self._mangle_branch_chains
        policy_compiler.classifying_branch_chains = self._classifying_branch_chains
        if not self._is_top_ruleset(pol_rs):
            policy_compiler.register_rule_set_chain(nft_object_name(pol_rs.name))
        policy_compiler.set_source_ruleset(pol_rs)
        policy_compiler.source_ruleset = pol_rs

        if single_rule_id:
            policy_compiler.single_rule_compile_mode = True
            policy_compiler.single_rule_id = single_rule_id
        policy_compiler.verbose = self.verbose > 0
        # Whether a rule the address-family filter empties is still
        # compiled for the family it does name.
        policy_compiler.other_family_is_compiled = self._other_family_is_compiled(
            pol_rs, policy_af
        )
        policy_compiler.source_dir = self.source_dir
        policy_compiler.debug_rule = self.debug_rule_policy
        policy_compiler.rule_debug_on = self.debug_rule_policy >= 0

        policy_rules_count = policy_compiler.prolog()
        if policy_rules_count > 0:
            policy_compiler.compile()
            policy_compiler.epilog()

        # Collect per-chain rules from the compiler.  A branch chain is kept
        # even when it stays empty: nftables refuses the whole ruleset over a
        # jump to a chain that is not declared, and the rule that jumps into
        # this branch lives in another rule set.
        if policy_compiler.rule_set_chain:
            filter_chains.setdefault(policy_compiler.rule_set_chain, [])
        # The automatic rules jump to the helper chains whether or not a
        # rule of this family accepted anything into them, and nftables
        # refuses the whole ruleset over a jump to a chain it does not know.
        if policy_compiler.uses_helper_chain():
            for helper_chain in policy_compiler.HELPER_CHAINS.values():
                filter_chains.setdefault(helper_chain, [])
        for chain_name, rules in policy_compiler.chain_rules.items():
            if rules:
                self.have_filter = True
                filter_chains.setdefault(chain_name, []).extend(rules)

        for counter in policy_compiler.counters:
            if counter not in self.filter_counters:
                self.filter_counters.append(counter)

        self.filter_dynamic_sets.update(policy_compiler.dynamic_sets)

        self.filter_address_tables.update(policy_compiler.address_tables)

        if policy_compiler.get_errors() or policy_compiler.get_warnings():
            self.all_errors.extend(policy_compiler.get_errors())
            self.all_warnings.extend(policy_compiler.get_warnings())

    def _process_mangle_rule_set(
        self,
        session: sqlalchemy.orm.Session,
        fw: Firewall,
        pol_rs: RuleSet,
        single_rule_id: str,
        mangle_chains: dict[str, list[str]],
        oscnf,
        policy_af: int,
    ) -> None:
        """Compile the mangle half of a single policy rule set."""
        from firewallfabrik.platforms.nftables._mangle_compiler import (
            MangleCompiler_nft,
        )

        ipv6_policy = policy_af == AF_INET6

        mangle_compiler = MangleCompiler_nft(session, fw, ipv6_policy, oscnf)
        mangle_compiler.automatic_rules = self._automatic_rules
        mangle_compiler.meters = self._meters
        mangle_compiler.limits = self.mangle_limits
        mangle_compiler.shared_inet_table = self._any_rs_ipv6
        mangle_compiler.branch_chains = self._branch_chains
        mangle_compiler.branch_loop_edges = self._branch_loop_edges
        mangle_compiler.mangle_only_branch_chains = self._mangle_only_branch_chains
        mangle_compiler.mangle_branch_chains = self._mangle_branch_chains
        mangle_compiler.classifying_branch_chains = self._classifying_branch_chains
        # A branch rule set has a chain of its own in the mangle table too.
        # Without this the chain of its rules is never pinned, and
        # SetChainPreroutingForTag, SetChainPostroutingForTag and
        # DecideOnChainForClassify put them into the hooked mangle chains,
        # where they act on all traffic instead of only where a rule with
        # the Branch action jumps to them (CompilerDriver_ipt does the same
        # for the mangle table).
        if not self._is_top_ruleset(pol_rs):
            mangle_compiler.register_rule_set_chain(nft_object_name(pol_rs.name))
        mangle_compiler.set_source_ruleset(pol_rs)
        mangle_compiler.source_ruleset = pol_rs

        if single_rule_id:
            mangle_compiler.single_rule_compile_mode = True
            mangle_compiler.single_rule_id = single_rule_id
        mangle_compiler.verbose = self.verbose > 0
        # Whether a rule the address-family filter empties is still
        # compiled for the family it does name.
        mangle_compiler.other_family_is_compiled = self._other_family_is_compiled(
            pol_rs, policy_af
        )
        mangle_compiler.source_dir = self.source_dir
        mangle_compiler.debug_rule = self.debug_rule_policy
        mangle_compiler.rule_debug_on = self.debug_rule_policy >= 0

        mangle_rules_count = mangle_compiler.prolog()
        if mangle_rules_count > 0:
            mangle_compiler.compile()
            mangle_compiler.epilog()

        # A branch chain is kept even when it stays empty: nftables refuses
        # the whole ruleset over a jump to a chain that is not declared, and
        # the rule that jumps into this branch lives in another rule set.
        if mangle_compiler.rule_set_chain:
            mangle_chains.setdefault(mangle_compiler.rule_set_chain, [])
        for chain_name, rules in mangle_compiler.chain_rules.items():
            if rules:
                mangle_chains.setdefault(chain_name, []).extend(rules)

        self.have_connmark = self.have_connmark or mangle_compiler.have_connmark
        self.have_connmark_in_output = (
            self.have_connmark_in_output or mangle_compiler.have_connmark_in_output
        )

        for counter in mangle_compiler.counters:
            if counter not in self.mangle_counters:
                self.mangle_counters.append(counter)

        self.mangle_dynamic_sets.update(mangle_compiler.dynamic_sets)

        self.mangle_address_tables.update(mangle_compiler.address_tables)

        if mangle_compiler.get_errors() or mangle_compiler.get_warnings():
            self.all_errors.extend(mangle_compiler.get_errors())
            self.all_warnings.extend(mangle_compiler.get_warnings())

    def _assemble_nft_rules_body(
        self,
        fw: Firewall,
        oscnf,
        filter_chains: dict[str, list[str]],
        nat_chains: dict[str, dict[str, list[str]]],
        have_ipv6: bool,
        mangle_chains: dict[str, list[str]] | None = None,
    ) -> str:
        """Assemble the nft rules body for embedding in a heredoc.

        Returns only the nft-format content (table/chain declarations
        and inline rules) without any shebang, header comments, or
        routing commands.  Each table is flushed individually so that
        rules managed by other tools (Docker, CrowdSec, fail2ban)
        remain untouched.
        """
        # The base name comes from the firewall object, so it goes
        # through the sanitiser before it names three nft tables.
        table_name = nft_object_name(self.firewall_option(fw, 'table_name') or 'fwf')
        filter_table = f'{table_name}_filter'
        nat_table = f'{table_name}_nat'
        mangle_table = f'{table_name}_mangle'
        mangle_chains = mangle_chains or {}

        # A standard priority is written by name where the target release
        # reads one, and as its number everywhere else: the name sits on
        # the first line of every base chain, so getting it wrong costs the
        # whole ruleset rather than one rule.
        dstnat_priority = nft_chain_priority(fw, 'dstnat')
        output_nat_priority = nft_chain_priority(fw, 'dstnat', hook='output')
        filter_priority = nft_chain_priority(fw, 'filter')
        mangle_priority = nft_chain_priority(fw, 'mangle')
        srcnat_priority = nft_chain_priority(fw, 'srcnat')

        out = io.StringIO()

        # Determine address family
        family = 'inet' if have_ipv6 else 'ip'

        # Default policy from firewall options
        input_policy = 'drop'
        output_policy = 'drop'
        forward_policy = 'drop'

        # --- Filter table ---
        # Automatic rules (accept established/related, drop invalid, ...) are
        # emitted in every filter chain. A firewall may carry no explicit
        # policy rules yet still rely on these plus the default-drop policy
        # for its protection, so they too must force the filter table to
        # exist. Otherwise nftables loads an empty ruleset that filters
        # nothing (fail-open), unlike the iptables output which always
        # installs the default-drop chains.
        oscnf.helper_names = (
            sorted(self._helpers_used)
            if self._helpers_used and self.firewall_option(fw, 'accept_established')
            else []
        )
        auto_rules = {
            chain: oscnf.generate_automatic_rules(chain, have_ipv6)
            for chain in ('input', 'forward', 'output')
        }

        input_rules = ''.join(filter_chains.get('input', []))
        forward_rules = ''.join(filter_chains.get('forward', []))
        output_rules = ''.join(filter_chains.get('output', []))
        # Everything else a rule set claimed is a branch chain.  Empty ones
        # are declared too, because nftables refuses the whole ruleset over a
        # jump to a chain that does not exist.
        branch_chains = sorted(
            chain
            for chain in filter_chains
            if chain not in ('input', 'forward', 'output')
        )
        have_filter = bool(
            input_rules.strip()
            or forward_rules.strip()
            or output_rules.strip()
            or any(''.join(filter_chains[chain]).strip() for chain in branch_chains)
            or any(text.strip() for text in auto_rules.values())
        )

        # --- NAT tables (one per address family) ---
        # nftables rejects an `ip6` payload match inside an `ip` table, so
        # IPv4 and IPv6 NAT rules go into separate `ip`/`ip6` tables that
        # share the filter table's name suffix.
        nat_hooks = ('prerouting', 'postrouting', 'output')
        nat_by_family = []
        for fam in ('ip', 'ip6'):
            fam_chains = nat_chains.get(fam, {})
            pre = ''.join(fam_chains.get('prerouting', []))
            post = ''.join(fam_chains.get('postrouting', []))
            outp = ''.join(fam_chains.get('output', []))
            # Everything else a NAT rule set claimed is a branch chain, and
            # it runs only where a rule with the Branch action jumps to it.
            nat_branches = {
                chain: ''.join(rules)
                for chain, rules in sorted(fam_chains.items())
                if chain not in nat_hooks
            }
            if (
                pre.strip()
                or post.strip()
                or outp.strip()
                or any(text.strip() for text in nat_branches.values())
            ):
                nat_by_family.append((fam, pre, post, outp, nat_branches))
        have_nat = bool(nat_by_family)

        # --- Mangle table ---
        # A rule that saves its packet mark to the connection needs the mark
        # restored again on the way in, which iptables writes as
        # `-A PREROUTING -j CONNMARK --restore-mark` and nftables as
        # `meta mark set ct mark` (netfilter
        # extensions/libxt_CONNMARK.txlate). It goes in front of everything
        # else in the chain, as in the iptables output.
        restore_mark = '        counter meta mark set ct mark\n'
        auto_mangle = {}
        if self.have_connmark:
            auto_mangle['prerouting'] = restore_mark
        if self.have_connmark_in_output:
            auto_mangle['output'] = restore_mark

        # Only the hooked chains that actually carry a rule are declared: an
        # empty chain at the mangle priority would hook every packet for
        # nothing.
        mangle_hooks = ('prerouting', 'input', 'forward', 'output', 'postrouting')
        mangle_by_chain = [
            (chain, auto_mangle.get(chain, '') + ''.join(mangle_chains.get(chain, [])))
            for chain in mangle_hooks
        ]
        mangle_by_chain = [(c, r) for c, r in mangle_by_chain if r.strip()]
        # Everything else a rule set claimed is a branch chain, declared
        # even when empty for the same reason as in the filter table.
        mangle_branch_chains = sorted(
            chain for chain in mangle_chains if chain not in mangle_hooks
        )
        have_mangle = bool(
            mangle_by_chain
            or any(
                ''.join(mangle_chains[chain]).strip() for chain in mangle_branch_chains
            )
        )

        # Atomically delete our tables before recreating them.
        # "create + delete" ensures deletion works even on first run
        # (plain "delete" fails if the table does not exist yet).
        # Remembered for the script: everything the machine holds that is
        # not in this list is removed *after* the load, so no packet ever
        # meets a machine with no table hooked at all.
        self.installed_tables = []
        if have_filter:
            out.write(f'table {family} {filter_table} {{}}\n')
            out.write(f'delete table {family} {filter_table}\n')
            self.installed_tables.append((family, filter_table))
        if have_mangle:
            out.write(f'table {family} {mangle_table} {{}}\n')
            out.write(f'delete table {family} {mangle_table}\n')
            self.installed_tables.append((family, mangle_table))
        for fam, *_ in nat_by_family:
            out.write(f'table {fam} {nat_table} {{}}\n')
            out.write(f'delete table {fam} {nat_table}\n')
            self.installed_tables.append((fam, nat_table))
        if have_filter or have_mangle or have_nat:
            out.write('\n')

        if have_mangle:
            out.write(f'table {family} {mangle_table} {{\n')
            out.write(_declare_counters(self.mangle_counters))
            out.write(_declare_limits(self.mangle_limits))
            out.write(_declare_dynamic_sets(self.mangle_dynamic_sets))
            out.write(_declare_address_tables(self.mangle_address_tables))
            for index, (chain, rules) in enumerate(mangle_by_chain):
                if index:
                    out.write('\n')
                chain_type = nft_mangle_chain_type(fw, family, chain)
                if (
                    chain == 'output'
                    and chain_type == 'filter'
                    and 'meta mark set' in rules
                ):
                    # Loading is all the filter chain can promise here: the
                    # rule marks the packet and the packet keeps its route.
                    self.warning(
                        'the firewall is set to nftables '
                        f'{get_nftables_version(fw)}, whose kernel has no '
                        'route chain for a table with IPv4 and IPv6: a rule '
                        'in the mangle output chain marks the packet, but '
                        'locally generated traffic is not routed again by '
                        'the mark'
                    )
                out.write(f'    chain {chain} {{\n')
                out.write(
                    f'        type {chain_type} hook {chain} '
                    f'priority {mangle_priority}; policy accept;\n'
                )
                out.write(rules)
                out.write('    }\n')
            # A branch rule set gets a regular chain here as well: no hook,
            # no policy, so it runs only where a rule jumps to it.
            for chain in mangle_branch_chains:
                out.write('\n')
                out.write(f'    chain {chain} {{\n')
                out.write(''.join(mangle_chains[chain]))
                out.write('    }\n')
            out.write('}\n')
            out.write('\n')

        if have_filter:
            out.write(f'table {family} {filter_table} {{\n')
            out.write(_declare_counters(self.filter_counters))
            out.write(
                ''.join(
                    self.filter_helper_objects[name]
                    for name in sorted(self.filter_helper_objects)
                )
            )
            if self.filter_helper_objects:
                out.write('\n')
            out.write(_declare_limits(self.filter_limits))
            out.write(_declare_dynamic_sets(self.filter_dynamic_sets))
            out.write(_declare_address_tables(self.filter_address_tables))

            # Reverse path filter for IPv6, which has no rp_filter sysctl.
            # A chain of its own on the prerouting hook, at the filter
            # priority: after the mangle table has set a mark, which the
            # lookup includes so that policy routing by mark passes, the
            # way firewalld builds it (src/firewall/core/nftables.py,
            # build_rpfilter_rules) and the ip6tables-translate of
            # `-m rpfilter --validmark --invert` reads
            # (extensions/libxt_rpfilter.txlate).  Neighbour solicitations
            # and router advertisements go first: duplicate address
            # detection sends from ::, which has no route back, and kernels
            # 4.16 and 4.17 got router advertisements wrong (RHBZ#1575431).
            # Verified in network namespaces on Rocky Linux 8 and 10 and Debian 12 and
            # 13, both platforms: strict drops a spoofed source whether or not the
            # firewall has a default route, loose only when it has no route back, and
            # without the rule the kernel lets both through.
            # A host OS option: a firewall naming a host OS fwf has no
            # defaults for (a legacy ipcop appliance) counts it as unset,
            # the way the kernel settings do (OSConfigurator_nft).
            try:
                rpfilter = str(fw.get_option('linux24_ipv6_rpfilter') or '')
            except (KeyError, ModuleNotFoundError):
                rpfilter = ''
            if have_ipv6 and rpfilter in ('1', '2'):
                lookup = 'saddr . mark . iif' if rpfilter == '1' else 'saddr . mark'
                out.write('    chain prerouting {\n')
                out.write(
                    f'        type filter hook prerouting '
                    f'priority {filter_priority}; policy accept;\n'
                )
                out.write(
                    '        meta nfproto ipv6 icmpv6 type '
                    '{ nd-neighbor-solicit, nd-router-advert } accept\n'
                )
                out.write(
                    f'        meta nfproto ipv6 fib {lookup} oif missing counter drop\n'
                )
                out.write('    }\n')
                out.write('\n')

            # Input chain
            out.write('    chain input {\n')
            out.write(
                f'        type filter hook input '
                f'priority {filter_priority}; policy {input_policy};\n'
            )
            if auto_rules['input']:
                out.write(auto_rules['input'])
            if input_rules.strip():
                out.write(input_rules)
            out.write('    }\n')
            out.write('\n')

            # Forward chain
            out.write('    chain forward {\n')
            out.write(
                f'        type filter hook forward '
                f'priority {filter_priority}; policy {forward_policy};\n'
            )
            # TCPMSS clamping on forwarded traffic — nft equivalent of
            # the iptables "-t mangle -A FORWARD -p tcp --tcp-flags
            # SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu" rule.  Guarded
            # by `clamp_mss_to_mtu` firewall option and by the
            # platform's IP-forwarding option (matching fwbuilder's
            # PolicyCompiler_PrintRule::_clampTcpToMssRule).
            #
            # It goes ahead of the automatic rules, because one of those
            # accepts everything the connection tracker already knows.  The
            # SYN of the client is new and would be clamped either way, but
            # the SYN/ACK coming back is "established": behind the accept it
            # never reaches the clamp, and the server keeps announcing an
            # MSS the path cannot carry.  iptables has no such ordering
            # question - it clamps in the mangle table, which the filter
            # hooks run after.
            #
            # Whether the firewall forwards is one question with one
            # reader, `forwarding_is_off`: only an explicit "off" means
            # off, an empty value is "no change" and leaves the kernel
            # setting alone.  A second truth table here would answer
            # differently for every spelling neither list happens to
            # name, and this one already did - it called `False` off
            # where the shared reader calls it on.  The two families are
            # asked separately and either one is enough, because the
            # filter table is one `inet` table on a dual-stack firewall
            # and its forward chain carries both.
            if self.firewall_option(fw, 'clamp_mss_to_mtu'):
                forwards = not forwarding_is_off(fw, False) or (
                    have_ipv6 and not forwarding_is_off(fw, True)
                )
                if forwards:
                    flags = nft_tcp_flags(fw, ['syn'], ['syn', 'rst'])
                    out.write(
                        f'        {flags} counter tcp option maxseg size set rt mtu\n'
                    )
            if auto_rules['forward']:
                out.write(auto_rules['forward'])
            if forward_rules.strip():
                out.write(forward_rules)
            out.write('    }\n')
            out.write('\n')

            # Output chain
            out.write('    chain output {\n')
            out.write(
                f'        type filter hook output '
                f'priority {filter_priority}; policy {output_policy};\n'
            )
            if auto_rules['output']:
                out.write(auto_rules['output'])
            if output_rules.strip():
                out.write(output_rules)
            out.write('    }\n')

            # A branch rule set gets a regular chain: no hook, no policy, so
            # it runs only where a rule jumps to it.  nftables needs the
            # chain declared before the jump, and a chain block may only be
            # written once, so they come last inside the same table.
            for chain in branch_chains:
                out.write('\n')
                out.write(f'    chain {chain} {{\n')
                out.write(''.join(filter_chains[chain]))
                out.write('    }\n')

            out.write('}\n')
            out.write('\n')

        for (
            fam,
            prerouting_rules,
            postrouting_rules,
            output_nat_rules,
            nat_branches,
        ) in nat_by_family:
            out.write(f'table {fam} {nat_table} {{\n')
            out.write(_declare_address_tables(self.nat_address_tables.get(fam, {})))

            # Prerouting chain (DNAT)
            out.write('    chain prerouting {\n')
            out.write(f'        type nat hook prerouting priority {dstnat_priority};\n')
            if prerouting_rules.strip():
                out.write(prerouting_rules)
            out.write('    }\n')

            # Output chain (local NAT — DNAT for locally-originated traffic)
            if output_nat_rules.strip():
                out.write('\n')
                out.write('    chain output {\n')
                out.write(
                    f'        type nat hook output priority {output_nat_priority};\n'
                )
                out.write(output_nat_rules)
                out.write('    }\n')

            out.write('\n')

            # Postrouting chain (SNAT/masquerade)
            out.write('    chain postrouting {\n')
            out.write(
                f'        type nat hook postrouting priority {srcnat_priority};\n'
            )
            if postrouting_rules.strip():
                out.write(postrouting_rules)
            out.write('    }\n')

            # A branch rule set gets a regular chain: no hook, no policy, so
            # it runs only where a rule jumps to it.  nftables needs the
            # chain declared before the jump, so they come last inside the
            # same table.
            for chain, rules in nat_branches.items():
                out.write('\n')
                out.write(f'    chain {chain} {{\n')
                out.write(rules)
                out.write('    }\n')

            # A translation to an address the firewall only learns while it
            # runs jumps into a chain of its own, declared empty here and
            # filled by the script once the ruleset is loaded.
            for chain in sorted(self.nat_runtime_chains.get(fam, {})):
                out.write('\n')
                out.write(f'    chain {chain} {{\n')
                out.write('    }\n')

            out.write('}\n')
            out.write('\n')

        return out.getvalue()

    def _assemble_shell_script(
        self,
        fw: Firewall,
        nft_rules_body: str,
        routing_output: str,
        oscnf=None,
    ) -> str:
        """Assemble the complete shell script using the Jinja2 template."""

        user_name = os.environ.get('USER', 'unknown')

        debug = self.firewall_option(fw, 'debug')
        shell_debug = 'set -x' if debug else ''

        prolog_script = self.firewall_option(fw, 'prolog_script')
        epilog_script = self.firewall_option(fw, 'epilog_script')
        prolog_place = self.firewall_option(fw, 'prolog_place') or 'top'

        # A bare name, so the PATH the script sets for itself decides -
        # which is what the iptables compiler writes for every tool
        # (`OSConfigurator_linux24.DEFAULT_TOOL_PATHS`).  A single absolute
        # path is right for one distribution and wrong for the next, and
        # the script's own `find_program` then stops the activation.
        # `linux24_path_nft` is the key the Linux host settings dialog
        # writes; `nft_path` is the nftables schema's own and has no
        # widget.  Same order as for ip below.  A firewall imported with
        # a host OS fwf has no schema for, such as ipcop, carries the ip
        # and logger keys in its data file but not this one, so the
        # lookup of its default has nothing to read, the way it is for
        # the IPv6 reverse path filter.
        try:
            nft_from_dialog = self.firewall_option(fw, 'linux24_path_nft')
        except (KeyError, ModuleNotFoundError):
            nft_from_dialog = ''
        nft_path = nft_from_dialog or self.firewall_option(fw, 'nft_path') or 'nft'

        # Build comment block
        comment_text = (fw.comment or '').rstrip('\n')
        comment = _prepend('#  ', comment_text) if comment_text else ''

        # Management access for block action. The GUI / .fwb store this
        # as the "mgmt_ssh" boolean plus "mgmt_addr" (same keys as the
        # iptables compiler and fwbuilder); the backup SSH rule is only
        # emitted when both are set.
        ssh_management_address = self.firewall_option(fw, 'mgmt_addr')
        mgmt_access = bool(self.firewall_option(fw, 'mgmt_ssh')) and bool(
            ssh_management_address
        )
        if mgmt_access and not is_valid_mgmt_address(ssh_management_address):
            self.all_errors.append(
                f'"{ssh_management_address}" cannot be the address of the '
                'backup ssh rule; the block action leaves no way in'
            )
            mgmt_access = False
        # The rule goes into an inet table, where an address match has to
        # name its family: `ip saddr` on an IPv6 address is a datatype
        # error, and it happens at the moment the block action has just set
        # every chain to drop, so the firewall stays shut.
        ssh_management_family = (
            'ip6' if mgmt_address_is_ipv6(ssh_management_address) else 'ip'
        )
        # The rule in the ruleset itself needs an address literal, and a
        # table that can hold it: without an IPv6 rule set the filter table
        # is `ip`, which refuses an `ip6` match, and a host name would be
        # resolved while `nft -f` parses the ruleset, which costs the whole
        # ruleset when it answers with more than one address.  Only the block
        # and stop actions keep the way in then, and those build their own
        # small `inet` table.
        mgmt_family = mgmt_address_family(ssh_management_address)
        mgmt_reason = ''
        if mgmt_access and not mgmt_family:
            mgmt_reason = 'is not an IP address'
        elif mgmt_access and mgmt_family == 'ip6' and not self._any_rs_ipv6:
            mgmt_reason = 'is IPv6 and this firewall has no IPv6 rule set'
        if mgmt_reason:
            self.all_warnings.append(
                f'The management workstation address "{ssh_management_address}" '
                f'{mgmt_reason}, so the rule permitting ssh from it is only in '
                'the block and stop actions, not in the ruleset'
            )

        # IP forwarding commands. Indent every line so multi-line output
        # (IPv4 plus IPv6) lines up inside the ip_forward() function body.
        ip_forward_commands = textwrap.indent(
            self._get_ip_forward_commands(fw),
            '    ',
        )

        # Kernel parameters (sysctl) and conntrack tuning. Backend-agnostic
        # /proc/sys writes; without these a firewall switched to nftables
        # would silently lose its kernel-hardening options.
        kernel_vars_commands = ''
        if oscnf is not None:
            raw_kernel_vars = oscnf.process_firewall_options(self._any_rs_ipv6).strip()
            if raw_kernel_vars:
                kernel_vars_commands = textwrap.indent(raw_kernel_vars, '    ')

        # Interface configuration
        configure_interfaces = self.firewall_option(fw, 'configure_interfaces')
        verify_interfaces_opt = self.firewall_option(fw, 'verify_interfaces')
        # `linux24_path_ip` is the key the Linux host settings dialog
        # writes, on either platform; `ip_path` is the nftables schema's
        # own and has no widget, so reading only that one threw the
        # admin's setting away.  Same order as the iptables side, which
        # asks `linux24_path_<tool>` first and falls back to a default
        # (OSConfigurator_linux24.print_path_for_all_tools).
        ip_path = (
            self.firewall_option(fw, 'linux24_path_ip')
            or self.firewall_option(fw, 'ip_path')
            or 'ip'
        )
        logger_path = self.firewall_option(fw, 'linux24_path_logger') or 'logger'

        shell_functions = ''
        configure_interfaces_code = ''
        verify_interfaces_code = ''

        if oscnf is not None:
            # Include shell functions when any interface feature is enabled
            manage_virtual_addr = bool(
                self.firewall_option(fw, 'manage_virtual_addr')
                and oscnf.virtual_addresses_for_nat
            )
            need_shell_functions = (
                configure_interfaces
                or verify_interfaces_opt
                or manage_virtual_addr
                or self.firewall_option(fw, 'configure_bridge_interfaces')
                or any(iface.is_dynamic() for iface in fw.interfaces)
            )
            if need_shell_functions:
                shell_functions = oscnf.print_shell_functions()

            buf = io.StringIO()
            # A bridge is created before the addresses of any interface are
            # configured, the order `CompilerDriver_ipt::run` writes the
            # block in (CompilerDriver_ipt_run.cpp:557-573).  The other way
            # round the address of the bridge itself is configured on an
            # interface that does not exist yet, and
            # `update_addresses_of_interface` answers that with "Interface
            # br0 does not exist" and `exit 1` - so the script stops before
            # it installs a single rule, on exactly the run that was to
            # create the bridge.
            #
            # "Configure bridge interfaces" is a question of its own, the way
            # the C++ driver and the iptables driver here ask it: a firewall
            # whose addresses come from somewhere else can still be the one
            # that builds its bridges.
            if self.firewall_option(fw, 'configure_bridge_interfaces'):
                buf.write(oscnf.print_bridge_interface_configuration_commands())

            if configure_interfaces:
                buf.write(oscnf.print_interface_configuration_commands())
                buf.write(oscnf.print_commands_to_clear_known_interfaces())
                buf.write(oscnf.print_dynamic_addresses_configuration_commands())
            elif manage_virtual_addr:
                # The addresses a NAT rule needs are added even when the
                # interfaces themselves are configured elsewhere; the firewall
                # has to carry them or it will not answer ARP for them and the
                # translated traffic never arrives.
                buf.write(oscnf.print_virtual_addresses_for_nat_commands())

            raw = textwrap.dedent(buf.getvalue()).strip()
            if raw:
                configure_interfaces_code = textwrap.indent(raw, '    ')

            if verify_interfaces_opt:
                raw = textwrap.dedent(oscnf.print_verify_interfaces_commands()).strip()
                verify_interfaces_code = textwrap.indent(raw, '    ')

        # Build errors/warnings block.  After the interface block, not
        # before it: the OS configurator reports while it writes that
        # block, and a message raised after it was collected never
        # reaches the script.
        self.collect_os_configurator_messages(oscnf)
        all_messages = self.all_errors + self.all_warnings
        errors_and_warnings = ''
        if all_messages:
            errors_and_warnings = '\n'.join(f'# {err}' for err in all_messages)

        # Build manifest line for installer
        fw_id_str = str(fw.id)
        local_name = Path(self.file_names.get(fw_id_str, '')).name
        manifest = f'# files: * {local_name}'
        remote = self.remote_file_names.get(fw_id_str, '')
        if remote:
            manifest += f' {remote}'

        # Named table support — only flush our own tables
        # The base name comes from the firewall object, so it goes
        # through the sanitiser before it names three nft tables.
        table_name = nft_object_name(self.firewall_option(fw, 'table_name') or 'fwf')
        filter_table = f'{table_name}_filter'
        nat_table = f'{table_name}_nat'
        mangle_table = f'{table_name}_mangle'

        # Determine filter family (must match _assemble_nft_rules_body)
        filter_family = 'inet' if self._any_rs_ipv6 else 'ip'

        # Which release of nftables the compiler read, the way
        # `get_nftables_version` reads it: a release written on a firewall
        # whose platform is iptables is an iptables release and this
        # compiler ignores it, so the header must not name it either.
        fw_version = (
            (fw.version or '(any version)')
            if fw.platform == 'nftables'
            else '(any version)'
        )

        context = {
            'version': __compiler_version__,
            'fw_version': fw_version,
            'user': user_name,
            'comment': comment,
            'errors_and_warnings': errors_and_warnings,
            'manifest': manifest,
            'shell_debug': shell_debug,
            'nft_path': nft_path,
            'prolog_script': prolog_script,
            'epilog_script': epilog_script,
            'prolog_place': prolog_place,
            'nft_rules_body': nft_rules_body,
            'routing_output': routing_output,
            'ip_forward_commands': ip_forward_commands,
            'kernel_vars_commands': kernel_vars_commands,
            'mgmt_access': mgmt_access,
            'ssh_management_address': ssh_management_address,
            'ssh_management_family': ssh_management_family,
            'shell_functions': shell_functions,
            'configure_interfaces_code': configure_interfaces_code,
            'verify_interfaces_code': verify_interfaces_code,
            'filter_family': filter_family,
            'filter_table': filter_table,
            'flush_ruleset': self.firewall_option(fw, 'flush_ruleset'),
            'own_tables': '\n'.join(
                f'table {fam} {name}' for fam, name in self.installed_tables
            ),
            'ip_path': ip_path,
            'logger_path': logger_path,
            'nat_table': nat_table,
            'mangle_table': mangle_table,
            'address_table_file_checks': self._address_table_file_checks(),
            'nat_helper_modules': (
                nat_helper_modules(self._helpers_used) if self._firewall_has_nat else ''
            ),
            'address_table_code': self._address_table_load_commands(
                filter_family, filter_table, mangle_table, nat_table
            ),
            'address_table_index': self._address_table_index(
                filter_family, filter_table, mangle_table, nat_table
            ),
            'runtime_nat_code': self._runtime_nat_load_commands(nat_table),
            # "try", "confirm" and "rollback", shared with iptables.
            'rollback_timer': Configlet('linux24', 'rollback_timer').expand(),
        }

        template = Jinja2Template('nftables', 'script.sh.j2')
        return template.render(context)

    def _runtime_nat_load_commands(self, nat_table: str) -> str:
        """Return one load command per NAT chain filled while the firewall runs.

        The chain is declared empty in the ruleset and the script writes one
        rule into it per address the interface turns out to carry, which is
        what the iptables script's loop over ``$i_<iface>_list`` does.
        """
        lines: list[str] = []
        for fam, chains in sorted(self.nat_runtime_chains.items()):
            for name, (source, ipv6, statement) in sorted(chains.items()):
                af = '-6' if ipv6 else '-4'
                lines.append(
                    f'    load_interface_nat_rule "{fam}" "{nat_table}" '
                    f'"{name}" "{source}" "{af}" "{statement}" '
                    f'|| fwf_nat_failures=1'
                )
        return '\n'.join(lines)

    def _address_table_load_commands(
        self,
        filter_family: str,
        filter_table: str,
        mangle_table: str,
        nat_table: str,
    ) -> str:
        """Return one load command per address table set in the ruleset.

        The set lives in the table its rules are in, so a table used by both
        the filter and the NAT rules is loaded once per table.

        Each command records its own failure rather than being left to the
        shell, because the function that holds them would otherwise answer
        with the status of whichever ran last.
        """
        lines: list[str] = []
        for table, tables in (
            (filter_table, self.filter_address_tables),
            (mangle_table, self.mangle_address_tables),
        ):
            for name, (source, ipv6, kind) in sorted(tables.items()):
                af = '-6' if ipv6 else '-4'
                loader = _SET_LOADERS[kind]
                lines.append(
                    f'    {loader} "{filter_family}" "{table}" '
                    f'"{name}" "{source}" "{af}" || fwf_set_failures=1'
                )
        for fam, tables in sorted(self.nat_address_tables.items()):
            for name, (source, ipv6, kind) in sorted(tables.items()):
                af = '-6' if ipv6 else '-4'
                loader = _SET_LOADERS[kind]
                lines.append(
                    f'    {loader} "{fam}" "{nat_table}" "{name}" '
                    f'"{source}" "{af}" || fwf_set_failures=1'
                )
        return '\n'.join(lines)

    def _address_table_index(
        self,
        filter_family: str,
        filter_table: str,
        mangle_table: str,
        nat_table: str,
    ) -> str:
        """Return where every run-time address table is kept, one set a line.

        The generated iptables script has offered ``reload_address_table``,
        ``add_to_address_table``, ``remove_from_address_table`` and
        ``test_address_table`` since Firewall Builder wrote them, so a block
        list can be kept up to date without recompiling the firewall.  On
        nftables the addresses live in a named set rather than in an ipset,
        and a command that maintains one has to find every set that stands
        for the table: a table used by both the filter and the NAT rules has
        a set in each, and one used by both address families has a set per
        family, because a set is typed.

        Only a table backed by a file is listed.  A DNS name is resolved and
        a dynamic interface is read from the running system, so there is
        nothing for an administrator to edit and nothing the next activation
        would not do again.
        """
        lines: list[str] = []
        for table, tables in (
            (filter_table, self.filter_address_tables),
            (mangle_table, self.mangle_address_tables),
        ):
            for name, (_source, _ipv6, kind) in sorted(tables.items()):
                if kind == 'file':
                    lines.append(f'{filter_family} {table} {name}')
        for fam, tables in sorted(self.nat_address_tables.items()):
            for name, (_source, _ipv6, kind) in sorted(tables.items()):
                if kind == 'file':
                    lines.append(f'{fam} {nat_table} {name}')
        return '\n'.join(lines)

    def _address_table_file_checks(self) -> str:
        """Return one readability check per address table data file.

        The elements of such a set come from a file on this machine, and a
        file that cannot be read leaves the set empty - which is a set no
        packet is in, so a Deny rule blocks nothing and an Accept rule lets
        nothing through.  The check belongs before the ruleset is installed:
        the iptables script has run it ahead of its flush since fwbuilder
        wrote it (configlet run_time_address_tables,
        check_run_time_address_table_files), and asking afterwards means the
        firewall is already running on the empty sets.

        Only a table backed by a file is checked; a DNS name is resolved and
        a dynamic interface is read from the running system.
        """
        seen: set[str] = set()
        lines: list[str] = []
        for tables in (
            self.filter_address_tables,
            self.mangle_address_tables,
            *self.nat_address_tables.values(),
        ):
            for name, (source, _ipv6, kind) in sorted(tables.items()):
                if kind != 'file' or source in seen:
                    continue
                seen.add(source)
                lines.append(f'    check_address_table_file "{name}" "{source}"')
        return '\n'.join(lines)

    def _get_ip_forward_commands(self, fw: Firewall) -> str:
        """Generate IP forwarding sysctl commands."""
        lines = []

        ipv4_fwd = str(self.firewall_option(fw, 'linux24_ip_forward') or '')
        if ipv4_fwd:
            val = 1 if ipv4_fwd in ('1', 'On', 'on') else 0
            lines.append(f'echo {val} > /proc/sys/net/ipv4/ip_forward')

        ipv6_fwd = str(self.firewall_option(fw, 'linux24_ipv6_forward') or '')
        if ipv6_fwd:
            val = 1 if ipv6_fwd in ('1', 'On', 'on') else 0
            lines.append(f'echo {val} > /proc/sys/net/ipv6/conf/all/forwarding')

        return '\n'.join(lines)

    # -- Utility methods --

    def _other_family_is_compiled(self, ruleset, policy_af: int) -> bool:
        """Whether *ruleset* is compiled for the other address family too.

        A rule the address-family filter empties leaves this pass either
        way; whether that is worth a word depends on whether the rule
        survives somewhere else.  Both halves have to be true: the driver
        has to run the other pass at all, and this rule set has to be
        compiled in it.
        """
        other_af = AF_INET if policy_af == AF_INET6 else AF_INET6
        other_runs = self.ipv6_run if other_af == AF_INET6 else self.ipv4_run
        return bool(other_runs) and self._matching_address_family(ruleset, other_af)

    def _matching_address_family(self, ruleset: RuleSet, policy_af: int) -> bool:
        """Check if a rule set matches the given address family."""
        if hasattr(ruleset, 'matching_address_family'):
            return ruleset.matching_address_family(policy_af)
        return True

    def info(self, msg: str) -> None:
        """Print informational message."""
        if self.verbose:
            print(msg)
