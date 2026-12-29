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

"""PrintRule: iptables command generation from compiled CompRules.

Corresponds to fwbuilder's iptlib/print_rule.py.
Generates iptables command strings (shell or iptables-restore format).
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, ClassVar, cast

from firewallfabrik.compiler._combined_address import CombinedAddress
from firewallfabrik.compiler._interval_helpers import (
    DOW_NAMES_SHORT,
    date_problem,
    is_any_interval,
    parse_interval_data,
    parse_interval_dates,
)
from firewallfabrik.compiler._rule_processor import PolicyRuleProcessor
from firewallfabrik.compiler.processors._service import icmp_type_and_code
from firewallfabrik.core._options import option_is_true
from firewallfabrik.core.objects import (
    Address,
    AddressRange,
    CustomService,
    Direction,
    DNSName,
    Host,
    ICMP6Service,
    ICMPService,
    Interface,
    IPService,
    Network,
    NetworkIPv6,
    PhysAddress,
    PolicyAction,
    TagService,
    TCPService,
    UDPService,
    UserService,
    get_address_table_source,
    is_run_time_address_table,
    is_valid_packet_mark,
    is_valid_user_id,
    max_prefix_length,
    netmask_prefix_length,
    normalize_mac_address,
    range_to_cidr,
)
from firewallfabrik.platforms.iptables._policy_compiler import (
    HELPER_CHAINS,
    STANDARD_CHAINS,
)
from firewallfabrik.platforms.iptables._utils import (
    MARK_MASK_FIRST_RELEASE,
    TARGET_FIRST_RELEASE,
    check_chain_name,
    check_interface_name_in_script,
    get_address_table_var_name,
    get_interface_var_name,
    get_iptables_version,
    get_wait_option,
    ipv4_options_match,
    match_available,
    normalize_set_name,
    tos_dscp_matches,
    version_compare,
)
from firewallfabrik.platforms.linux._conntrack_helpers import HELPERS
from firewallfabrik.platforms.linux._netfilter import (
    ANY_INTERFACE,
    bridge_port_match_needs_the_bridge,
    check_interface_name,
    custom_action_needs_raw_table,
    custom_action_statement,
    custom_service_code,
    get_log_copy_range,
    get_log_netlink_group,
    get_log_queue_threshold,
    get_tag_value,
    has_ip_options,
    is_valid_traffic_class,
    normalize_hashlimit_mode,
    normalize_rate_unit,
    reject_type_token,
    sanitize_log_prefix,
)

if TYPE_CHECKING:
    from firewallfabrik.compiler._comp_rule import CompRule
    from firewallfabrik.platforms.iptables._policy_compiler import PolicyCompiler_ipt


# A data-dict value may be a Python bool or the string a data file
# carries, on a line of its own if that is how the file was written.
_is_true = option_is_true


# Map symbolic syslog level names to numeric values.  Matches the order
# iptables expects for --log-level and the numeric form fwbuilder emits.
_LOG_LEVEL_MAP = {
    'alert': '1',
    'crit': '2',
    'debug': '7',
    'emerg': '0',
    'err': '3',
    'error': '3',
    'info': '6',
    'notice': '5',
    'panic': '0',
    'warn': '4',
    'warning': '4',
}


# The two names the two tools spell differently.  log_names[] in
# libxtables/xtoptions.c is compared with strcmp and holds `error` and
# `warning`; nftables' level_type (src/parser_bison.y) holds `err` and
# `warn` and neither of the long forms.  Both spellings therefore reach
# the compiler - from an imported .fwb, from a hand-edited file - and each
# platform has to write the one its own tool knows.  The nftables printer
# has the mirror of this table in _NFT_LOG_LEVELS.
_LOG_LEVEL_SPELLING = {
    'err': 'error',
    'warn': 'warning',
}


def _is_known_log_level(level) -> bool:
    """Report whether iptables takes *level* after ``--log-level``.

    XTTYPE_SYSLOGLEVEL takes one of the names above or a number from 0 to
    7 (netfilter libxtables/xtoptions.c, xtopt_parse_sysloglevel), and
    answers anything else with `log level "x" unknown`.
    """
    level = str(level).strip().lower()
    return level in _LOG_LEVEL_MAP or (level.isdigit() and 0 <= int(level) <= 7)


def iptables_log_level(level) -> str:
    """Return *level* spelled the way iptables spells it."""
    level = str(level).strip().lower()
    return _LOG_LEVEL_SPELLING.get(level, level)


def tcp_flags_match(srv) -> str:
    """Format TCP flags for iptables ``--tcp-flags MASK COMP``.

    Matches fwbuilder PolicyCompiler_PrintRule::_printTCPFlags(); the
    service decides which flags go into MASK and COMP.  Shared with the
    NAT print rule: a NAT rule whose service names a flag combination
    translates every TCP packet without it.
    """
    mask_names, comp_names = srv.tcp_flag_match()
    if not mask_names:
        return ''
    if len(mask_names) == len(srv.TCP_FLAG_ORDER):
        mask_str = 'ALL'
    else:
        mask_str = ','.join(f.upper() for f in mask_names)
    comp_str = ','.join(f.upper() for f in comp_names) if comp_names else 'NONE'
    return f'--tcp-flags {mask_str} {comp_str}'


# Targets that only write a log message and let the packet fall through to
# the next rule.
LOG_TARGETS = frozenset({'LOG', 'NFLOG', 'ULOG'})

# The limit match stores its rate as XT_LIMIT_SCALE * unit / rate in a
# 32-bit field, so a rate above XT_LIMIT_SCALE per unit rounds to zero and
# iptables refuses it with "Rate too fast" (netfilter
# extensions/libxt_limit.c: parse_rate, include/linux/netfilter/xt_limit.h).
# The burst is bounded by the option itself.  nftables counts tokens
# directly and has neither ceiling.
XT_LIMIT_SCALE = 10000
MAX_LIMIT_BURST = 10000

# The same two ceilings for the hashlimit match, which keeps its own
# constants and has two sets of them.  Revision 1 counts in
# XT_HASHLIMIT_SCALE and stops the burst at XT_HASHLIMIT_BURST_MAX_v1;
# revision 2 raised both by a hundred (XT_HASHLIMIT_SCALE_v2,
# XT_HASHLIMIT_BURST_MAX).  extensions/libxt_hashlimit.c picks between them
# on the revision alone (parse_rate, parse_burst), and revision 2 first
# shipped in iptables 1.6.1, so a firewall pinned below that gets the small
# pair - offering it the large one produces "Rate too fast" or "out of
# range (1-10000)" at activation time.
XT_HASHLIMIT_SCALE_V1 = 10000
XT_HASHLIMIT_SCALE_V2 = 1000000
MAX_HASHLIMIT_BURST_V1 = 10000
MAX_HASHLIMIT_BURST_V2 = 1000000
HASHLIMIT_REVISION_2_SINCE = '1.6.1'

# What the kernel can make a name out of: the hash table shows up as a
# file under /proc/net/ipt_hashlimit, and the name is spliced unquoted into
# the generated shell command, where a dollar sign, a backtick, a semicolon
# or a pipe is not part of a word but an instruction - and the command runs
# at activation time as root.  So the alphabet is the one an identifier is
# made of rather than "anything without a space or a slash"; the same
# reasoning as _MGMT_ADDRESS_RE in platforms/linux/_netfilter.py.
_HASHLIMIT_NAME_RE = re.compile(r'[0-9A-Za-z._-]+')

# How long that name may be.  The match carries it in a fixed field and
# `xtopt_parse_string` cuts anything longer without a word
# (netfilter libxtables/xtoptions.c: `if (z >= entry->size) z =
# entry->size - 1`), the same way it cuts a log prefix.  Revisions 0 and 1
# of the match declare `char name[IFNAMSIZ]` and revisions 2 and 3
# `char name[NAME_MAX]` (netfilter include/linux/netfilter/xt_hashlimit.h),
# and the "dstlimit" spelling of the match is revision 0 under its old name
# (`strncpy(r->name, optarg, sizeof(r->name))` on a `char name[IFNAMSIZ]`,
# netfilter extensions/libipt_dstlimit.c before its removal).  One byte of
# each field is the terminator.  The cut matters because the kernel looks a
# hash table up by name alone: two rules whose names differ only past it
# end up counting into one table at the rate of whichever came first.
MAX_HASHLIMIT_NAME_V1 = 15
MAX_HASHLIMIT_NAME_V2 = 254

# Reject types that the REJECT target only learnt along the way.  Everything
# else in reject_table dates from the first release that has the target at
# all, so only these three need a gate (netfilter iptables history):
#
#   icmp-admin-prohibited  extensions/libipt_REJECT.c, v1.2.9
#   icmp6-policy-fail      extensions/libip6t_REJECT.c, v1.6.0
#   icmp6-reject-route     extensions/libip6t_REJECT.c, v1.6.0
#
# The last two arrived together in "added missing icmpv6 codes in REJECT"
# (RFC 4443 codes 5 and 6).  An older binary answers "unknown reject type",
# which stops the activation script, so the rule keeps the target's default
# type and the change is reported.
#
# Every entry of reject_table has a primary name and an alias, and REJECT
# accepts either, so both spellings need the same gate.  An imported .fwb
# carries whichever one the administrator picked.
REJECT_TOKEN_FIRST_RELEASE = {
    'admin-prohib': '1.2.9',
    'icmp-admin-prohibited': '1.2.9',
    'icmp6-policy-fail': '1.6.0',
    'icmp6-reject-route': '1.6.0',
    'policy-fail': '1.6.0',
    'reject-route': '1.6.0',
}

# The dstlimit match is the older incarnation of hashlimit and left
# netfilter iptables in "Remove extensions for unmaintained/obsolete
# patchlets" (b1f56830); the first release without it is v1.3.8.  A rule
# ticking "use dstlimit" on anything newer names a module the tool cannot
# load, so it is emitted as written and the reason is reported.
DSTLIMIT_LAST_RELEASE = '1.3.7'

# The release in which a hashlimit rule may leave its key unnamed.  Up to
# and including 1.4.0 the only revision of the match is the one whose
# final check ends with "You have to specify --hashlimit-mode"; 1.4.1
# brought revision 1, whose check asks only for the rate and the name
# (netfilter extensions/libxt_hashlimit.c, hashlimit_check versus
# hashlimit_mt_check).
HASHLIMIT_MODE_OPTIONAL_SINCE = '1.4.1'
DSTLIMIT_NOTE = (
    'The "dstlimit" match left netfilter iptables after '
    f'{DSTLIMIT_LAST_RELEASE}; use the rate limit without the dstlimit '
    'option, which compiles to the "hashlimit" match that replaced it'
)

# The LOG target carries its prefix in a 30-byte field and the NFLOG one
# in a 64-byte field (netfilter linux/include/uapi/linux/netfilter/
# xt_LOG.h and xt_NFLOG.h), so one character of each is the terminator.
# iptables truncates a longer prefix without a word.  nftables has room
# for 127 and cuts at that, so both printers report the cut.
MAX_LOG_PREFIX = 29
MAX_NFLOG_PREFIX = 63
# How many seconds one rate unit stands for, keyed by the full name
# normalize_rate_unit answers with.  iptables takes any prefix of a unit
# (strncasecmp with the length of what the user wrote,
# extensions/libxt_limit.c and libxt_hashlimit.c), so a stored "/sec" is a
# valid rate there and a rate per second - but it is a syntax error to
# nftables, and reading it as an unknown unit here would compare the rate
# against the wrong ceiling.  Both printers therefore ask for the full
# name and write that out, so one policy says the same thing on both
# platforms.
LIMIT_UNIT_SECONDS = {
    'day': 24 * 60 * 60,
    'hour': 60 * 60,
    'minute': 60,
    'second': 1,
}


class PrintRule(PolicyRuleProcessor):
    """Generates iptables shell commands from compiled policy rules.

    This is the final processor in the pipeline that converts the
    internal CompRule representation to iptables command strings.
    """

    def __init__(self, name: str = 'generate iptables shell script') -> None:
        super().__init__(name)
        self.minus_n_tracker_initialized: bool = False
        self.current_rule_label: str = ''
        self.version: str = ''
        self.reported_long_chains: set[str] = set()
        self.reported_long_ifaces: set[str] = set()
        self.reported_unsafe_ifaces: set[str] = set()

    def initialize(self) -> None:
        """Initialize after compiler context is set."""
        self.version = get_iptables_version(self.compiler.fw)

    def process_next(self) -> bool:
        rule = self.get_next()
        if rule is None:
            return False

        chain = rule.ipt_chain
        ipt_comp = cast('PolicyCompiler_ipt', self.compiler)
        self.tmp_queue.append(rule)

        if ipt_comp.chain_usage_counter.get(chain, 0) <= 0:
            return True

        if rule.helper_assign:
            self.compiler.output.write(self._print_helper_assignment(rule))
            return True

        # Build the command first: a rule the compiler cannot express yields
        # an empty one, and then not even its label belongs in the script.
        cmd = self._build_rule_command(rule)
        if not cmd:
            return True

        self.compiler.output.write(self._print_rule_label(rule))
        self.compiler.output.write(self._create_chain(rule.ipt_chain))

        target = rule.ipt_target
        if target and not target.startswith('.'):
            self.compiler.output.write(self._create_chain(target))

        self.compiler.output.write(self._wrap_run_time(rule, cmd))

        return True

    HELPER_CHAINS: ClassVar[dict[str, str]] = HELPER_CHAINS
    # The chain a data connection in the other direction passes through.
    _REVERSE_CHAIN: ClassVar[dict[str, str]] = {
        'INPUT': 'OUTPUT',
        'OUTPUT': 'INPUT',
        'FORWARD': 'FORWARD',
    }

    def _print_helper_assignment(self, rule: CompRule) -> str:
        """Write what a ``SplitHelperAssignment`` copy asks for.

        Two things: the assignment in the raw table - the only table the CT
        target works in, ahead of connection tracking - and the accept of
        the RELATED connections the helper expects, between the rule's
        source and destination in either direction, in the chain the
        automatic rules send those connections through.  A data connection
        can run either way: passive FTP from the client, active FTP and
        TFTP from the server.

        The raw table sees a packet before NAT, so on a firewall with NAT
        rules the assignment leaves the destination out: after a DNAT the
        rule names the translated address, which the packet does not carry
        yet.  PREROUTING knows no outgoing interface and OUTPUT no incoming
        one, so an interface match of the other kind is left out as well;
        the accept below still names both ends.
        """
        name = rule.helper_assign
        helper = HELPERS.get(name)
        ipt_comp = cast('PolicyCompiler_ipt', self.compiler)
        ipv6 = bool(ipt_comp.ipv6_policy)
        if helper is None:
            self.compiler.warning(
                rule,
                f'The service asks for the connection tracking helper "{name}", '
                'which the kernel does not have; the rule accepts the service '
                'without it',
            )
            return ''
        if not (helper.ipv6 if ipv6 else helper.ipv4):
            self.compiler.warning(
                rule,
                f'The {name} connection tracking helper exists for IPv4 only; '
                'the IPv6 rule accepts the service without it',
            )
            return ''
        if not self._chain_names_usable(rule):
            return ''

        raw_chain = 'OUTPUT' if rule.ipt_chain == 'OUTPUT' else 'PREROUTING'
        iface = self._print_direction_and_interface(rule) or ''
        wrong_direction = ' -o ' if raw_chain == 'PREROUTING' else ' -i '
        if wrong_direction in f' {iface} ' or 'physdev' in iface:
            iface = ''
        srv = self._get_first_srv(rule)
        protocol = self._print_protocol(srv) if srv else ''
        ports = (
            self._print_multiport(rule)
            + self._print_src_service_from_rule(rule)
            + self._print_dst_service_from_rule(rule)
        )
        src = self._print_src_addr_from_rule(rule)
        dst = self._print_dst_addr_from_rule(rule)
        if src is None or dst is None:
            return ''
        raw_dst = dst
        if raw_chain == 'PREROUTING' and getattr(ipt_comp, 'firewall_has_nat', False):
            raw_dst = ''
        body = ' '.join(
            f'{self._apply_chain_prefix(raw_chain)} {iface} {protocol} {src} '
            f'{raw_dst} {ports} -j CT --helper {name}'.split()
        )
        result = ''
        if ('raw', body) not in ipt_comp.helper_related_lines:
            ipt_comp.helper_related_lines.add(('raw', body))
            result = self._raw_rule_line(body)

        if not ipt_comp.uses_helper_chain():
            return result

        reverse = rule.clone()
        reverse.src, reverse.dst = rule.dst, rule.src
        reverse.src_single_object_negation = rule.dst_single_object_negation
        reverse.dst_single_object_negation = rule.src_single_object_negation
        rsrc = self._print_src_addr_from_rule(reverse)
        rdst = self._print_dst_addr_from_rule(reverse)
        builtin = rule.ipt_chain if rule.ipt_chain in self.HELPER_CHAINS else 'FORWARD'
        seen = ipt_comp.helper_related_lines
        for chain_of_packet, a, b in (
            (builtin, src, dst),
            (self._REVERSE_CHAIN[builtin], rsrc or '', rdst or ''),
        ):
            chain = self._apply_chain_prefix(self.HELPER_CHAINS[chain_of_packet])
            match = ' '.join(f'-m helper --helper {name} {a} {b}'.split())
            key = (chain, match)
            if key in seen:
                continue
            seen.add(key)
            result += (
                f'{self._start_rule_line()}{chain} {match} -j ACCEPT'
                f'{self._end_rule_line()}'
            )
        return result

    def _raw_rule_line(self, body: str) -> str:
        """Return the raw table command for *body*, the part after ``-A``."""
        ipt_comp = cast('PolicyCompiler_ipt', self.compiler)
        tool = '$IP6TABLES' if ipt_comp.ipv6_policy else '$IPTABLES'
        wait = get_wait_option(self.version)
        wait = f'{wait} ' if wait else ''
        return f'{tool} {wait}-t raw -A {body}\n'

    def _wrap_run_time(self, rule: CompRule, cmd: str) -> str:
        """Let the OS configurator add the run-time shell wrappers."""
        oscnf = getattr(self.compiler, 'oscnf', None)
        if oscnf is None or not hasattr(oscnf, 'print_run_time_wrappers'):
            return cmd
        ipv6 = bool(getattr(self.compiler, 'ipv6_policy', False))
        return oscnf.print_run_time_wrappers(
            cmd, ipv6, rule.get_option('address_table_file', '')
        )

    def policy_rule_to_string(self, rule: CompRule) -> str:
        """Generate rule string for dedup (used by Optimize3)."""
        return self._build_rule_command(rule)

    def _chain_names_usable(self, rule: CompRule) -> bool:
        """Whether this rule's chain and target can be written into the script.

        A chain name goes into the ``-N`` that creates it and into every
        ``-j`` that points at it, so it is not something a rule can be
        emitted without.  Only the standard chains and the targets the
        compiler picks itself are exempt: those are not names anybody chose.
        """
        names = [self._apply_chain_prefix(rule.ipt_chain or 'UNKNOWN')]
        target = rule.ipt_target or ''
        if target and not target.startswith('.') and target not in STANDARD_CHAINS:
            names.append(self._apply_chain_prefix(target))
        # Both names are asked before the answer is folded: a generator
        # would stop at the first bad one and lose the other's message.
        answers = [
            check_chain_name(self.compiler, name, self.reported_long_chains)
            for name in names
        ]
        return all(answers)

    def _build_rule_command(self, rule: CompRule) -> str:
        """Build the actual iptables command line."""
        command_line = ''

        if not self._chain_names_usable(rule):
            return ''

        command_line += self._start_rule_line()
        command_line += self._print_chain(rule)
        iface_match = self._print_direction_and_interface(rule)
        if iface_match is None:
            # The reason was reported; without the interface match the rule
            # would apply to every interface.
            return ''
        command_line += iface_match

        srv = self._get_first_srv(rule)
        if srv:
            command_line += self._print_protocol(srv)

        command_line += self._print_multiport(rule)

        src_addr = self._print_src_addr_from_rule(rule)
        dst_addr = self._print_dst_addr_from_rule(rule)
        if src_addr is None or dst_addr is None:
            # The reason was reported already. Emitting the rule without the
            # match would apply it to every address, the opposite of what it
            # says, so leave it out.
            if not self._keeps_the_ruleset_tighter(rule):
                return ''
            src_addr = src_addr or ''
            dst_addr = dst_addr or ''
        command_line += src_addr
        command_line += dst_addr

        command_line += self._print_src_service_from_rule(rule)
        command_line += self._print_dst_service_from_rule(rule)

        if srv:
            ip_options = self._print_ip_service_options(rule, srv)
            if ip_options is None:
                if not self._keeps_the_ruleset_tighter(rule):
                    return ''
                ip_options = ''
            command_line += ip_options
            custom_srv = self._print_custom_services(rule, srv)
            if custom_srv is None:
                if not self._keeps_the_ruleset_tighter(rule):
                    return ''
                custom_srv = ''
            command_line += custom_srv

        modules = self._print_modules(rule, command_line)
        if modules is None:
            # The reason was reported; a rule without its state match would
            # apply to every packet, not only to a new connection.
            return ''
        command_line += modules
        time_interval = self._print_time_interval(rule)
        if time_interval is None:
            # Without the time match the rule would apply around the clock,
            # which is wider than what it says. The reason was reported.
            return ''
        command_line += time_interval
        limit = self._print_limit(rule)
        if limit is None:
            # A rate limit is a condition, and a rule that keeps its action
            # but loses the condition does the opposite of what it says.
            # The reason was reported.
            return ''
        command_line += limit
        connlimit = self._print_connlimit(rule)
        if connlimit is None:
            # The release has no such match and the reason was reported.
            # Without it an Accept rule would let through more connections
            # than the rule allows, and a Deny rule would stop all of them.
            return ''
        command_line += connlimit
        hashlimit = self._print_hashlimit(rule)
        if hashlimit is None:
            # The release has no such match and the reason was reported.
            return ''
        command_line += hashlimit
        target_part = self._print_target(rule)
        if target_part is None:
            # The target does not exist on this release, which was reported.
            # A rule that only marks or classifies has nothing left to do.
            return ''
        command_line += target_part

        target = rule.ipt_target
        if target in ('LOG', 'ULOG', 'NFLOG'):
            log_params = self._print_log_parameters(rule)
            if log_params:
                command_line += '  ' + log_params

        command_line += self._end_rule_line()
        return command_line

    @staticmethod
    def _keeps_the_ruleset_tighter(rule: CompRule) -> bool:
        """Is a rule that lost its address match better kept than dropped?

        A rule the compiler could not restrict matches everything, so leaving
        it out is what keeps the generated ruleset closest to the intent -
        except when it only sends the packet back to the calling chain.  The
        negation expansion builds such a chain out of a RETURN rule that
        excludes the negated addresses and an action rule behind it; drop the
        RETURN and the action applies to all traffic instead of none.
        Keeping it makes the whole chain return, so the rule does nothing,
        which is the right answer for a rule that cannot be compiled.
        """
        target = rule.ipt_target or ''
        return target == 'RETURN' or target.startswith('.')

    @classmethod
    def _fate_without_address(cls, rule: CompRule) -> str:
        """How a message about an address that cannot be written ends.

        A rule reaches the printer with one object per element, so what is
        left out is the copy of the rule for this object.  The RETURN rule
        of a negation chain stays, without its match, and the rule it
        belongs to then does nothing (`_keeps_the_ruleset_tighter`).
        """
        if cls._keeps_the_ruleset_tighter(rule):
            return '; the rule has no effect'
        return '; the rule is not written for this address'

    def _get_first_srv(self, rule: CompRule):
        """Get the first service object from the rule."""
        if rule.is_srv_any():
            return None
        return rule.srv[0] if rule.srv else None

    # -- Negation helpers --

    def _print_single_object_negation(self, rule: CompRule, slot: str) -> str:
        if getattr(rule, f'{slot}_single_object_negation'):
            return '! '
        return ''

    def _print_single_option_with_negation(
        self, option: str, rule: CompRule, slot: str, arg: str
    ) -> str:
        """Print --option with the negation the rule element carries."""
        return self._negated_option(
            option, arg, bool(getattr(rule, f'{slot}_single_object_negation'))
        )

    def _negated_option(self, option: str, arg: str, negated: bool) -> str:
        """Print ``--option arg``, negated in the spelling this release takes.

        The two spellings do not overlap: iptables 1.4.3 both taught the
        parser the leading ``!`` and turned the deprecation of the old
        ``--option ! value`` into an error (netfilter iptables
        ``0f16c725`` and ``e0390bee``, both first in v1.4.3), so a release
        takes one of them and refuses the other.  Every option the compiler
        can negate goes through here, including the ones fwbuilder writes
        with a fixed leading ``!``.
        """
        neg = '! ' if negated else ''
        if version_compare(self.version, '1.4.3') >= 0:
            return f'{neg}{option} {arg} '
        return f'{option} {neg}{arg} '

    # -- Chain management --

    def initialize_minus_n_tracker(self) -> None:
        """Mark standard chains as already existing."""
        ipt_comp = cast('PolicyCompiler_ipt', self.compiler)
        if (
            hasattr(ipt_comp, 'minus_n_commands')
            and ipt_comp.minus_n_commands is not None
        ):
            for chain in ipt_comp.get_standard_chains():
                ipt_comp.minus_n_commands[chain] = True
                # In coexistence mode, the prefixed standard chains
                # are created by setup_fwf_jumps, so mark them too.
                prefixed = self._apply_chain_prefix(chain)
                if prefixed != chain:
                    ipt_comp.minus_n_commands[prefixed] = True
        self.minus_n_tracker_initialized = True

    def _create_chain(self, chain: str, apply_prefix: bool = True) -> str:
        """Generate chain creation command if needed.

        The name is checked only once the chain turns out to need creating.
        This method is also handed the target of a rule, and a target that
        shares its name with a standard chain is filtered out below, not
        here - it is a target, not a name anybody chose for a chain.
        """
        if not chain:
            return ''
        if apply_prefix:
            chain = self._apply_chain_prefix(chain)

        ipt_comp = cast('PolicyCompiler_ipt', self.compiler)

        if not self.minus_n_tracker_initialized:
            self.initialize_minus_n_tracker()

        if (
            hasattr(ipt_comp, 'minus_n_commands')
            and ipt_comp.minus_n_commands is not None
            and chain not in ipt_comp.minus_n_commands
        ):
            check_chain_name(self.compiler, chain, self.reported_long_chains)
            result = self._chain_declaration(chain)
            ipt_comp.minus_n_commands[chain] = True
            return result

        return ''

    def _chain_declaration(self, chain: str) -> str:
        """Return the line that brings *chain* into existence.

        Only the wording differs between the output formats; which name is
        declared, whether it needs declaring at all and whether iptables
        would accept it are decided once, in :meth:`_create_chain`.  The
        restore formats used to answer all four questions again and got the
        first one wrong, declaring the unprefixed name while the rules
        referred to the prefixed one.
        """
        ipt_comp = cast('PolicyCompiler_ipt', self.compiler)
        iptables_cmd = '$IP6TABLES' if ipt_comp.ipv6_policy else '$IPTABLES'
        opt_wait = get_wait_option(self.version)
        if opt_wait:
            opt_wait += ' '
        my_table = getattr(ipt_comp, 'my_table', 'filter')
        table_opt = f' -t {my_table}' if my_table != 'filter' else ''
        return f'{iptables_cmd} {opt_wait}-N {chain}{table_opt} 2>/dev/null\n'

    # -- Rule components --

    def _print_progress_lines(self, label: str) -> list[str]:
        """The line the activation script prints while it installs this rule.

        It is the shell form's only output that is not a command, which is
        why the restore formats have to answer with nothing: their lines go
        into the stream ``iptables-restore`` reads, and it has no idea what
        to do with one.
        """
        return ['# ', f'echo "Rule {label}"', '# ']

    def _print_rule_label(self, rule: CompRule) -> str:
        """Print the rule banner, its comment and anything reported about it.

        fwbuilder writes the same three parts in every output format
        (`Compiler::printComment`, Compiler.cpp:1763).  The comment is what
        the administrator wrote about the rule and the message is why the
        rule looks the way it does, so neither may be dropped for the sake
        of the format.
        """
        label = rule.label
        if not label or label == self.current_rule_label:
            self.current_rule_label = label if label else ''
            return ''

        res = []
        if not self.compiler.single_rule_compile_mode:
            res.append('# ')
            res.append(f'# Rule {label}')
            res.extend(self._print_progress_lines(label))

        comment = rule.comment
        if comment:
            for line in comment.split('\n'):
                if line:
                    res.append(f'# {line}')

        if rule.compiler_message:
            res.append(rule.compiler_message)

        self.current_rule_label = label
        if res:
            return '\n'.join(res) + '\n'
        return ''

    def _apply_chain_prefix(self, chain: str) -> str:
        """Apply the coexistence chain prefix if one is configured."""
        prefix = getattr(self.compiler, 'chain_prefix', '')
        if prefix and chain:
            return f'{prefix}_{chain}'
        return chain

    def _prefix_chain(self, chain: str) -> str:
        """Return the chain a rule is written to, reporting a name iptables
        would refuse.

        The bookkeeping of which chains exist goes through
        :meth:`_apply_chain_prefix` instead: it seeds itself with the
        standard chains, which carry the names of the targets the compiler
        emits, and those are not chain names the administrator chose.
        """
        chain = self._apply_chain_prefix(chain)
        check_chain_name(self.compiler, chain, self.reported_long_chains)
        return chain

    def _print_chain(self, rule: CompRule) -> str:
        chain = rule.ipt_chain
        if not chain:
            chain = 'UNKNOWN'
        return self._prefix_chain(chain) + ' '

    def _print_direction_and_interface(self, rule: CompRule) -> str | None:
        """Print -i/-o interface matching, None when the rule cannot carry it."""
        if rule.iface_label == 'nil':
            return ''

        direction = rule.direction
        if direction not in (Direction.Inbound, Direction.Outbound):
            return ''

        inbound = direction == Direction.Inbound

        if rule.is_itf_any():
            return ''

        iface_obj = rule.itf[0] if rule.itf else None
        if iface_obj is ANY_INTERFACE:
            # "Every interface of this firewall", which is what a rule with
            # a direction and no interface of its own names.  `-i +` matches
            # every packet that has an incoming device and no packet that
            # has none, which is the direction the rule asks for.
            # ``OptimizeForMinusIOPlus`` has already taken it out of the
            # INPUT and OUTPUT chains, where the chain says it.
            return '-i + ' if inbound else '-o + '
        if not isinstance(iface_obj, Interface):
            return ''

        iface_name = iface_obj.name
        if not iface_name:
            return ''
        if not check_interface_name(
            self.compiler, iface_name, self.reported_long_ifaces
        ):
            return None

        # iptables spells a trailing wildcard '+', fwbuilder stores '*'.
        if iface_name.endswith('*'):
            iface_name = iface_name[:-1] + '+'

        # The name is a bare word in a shell command from here on, and
        # iptables takes every character the kernel allows in an interface
        # name.  A wildcard in the middle would be a glob, and a `$` or a
        # backtick something worse.
        if not check_interface_name_in_script(
            self.compiler, iface_name, self.reported_unsafe_ifaces
        ):
            return None

        if iface_obj.is_bridge_port() and (
            not self.version or version_compare(self.version, '1.3.0') >= 0
        ):
            return self._print_bridge_port(rule, iface_obj, iface_name, inbound)

        option = '-i' if inbound else '-o'
        return (
            self._print_single_option_with_negation(option, rule, 'itf', iface_name)
            + ' '
        )

    def _print_bridge_port(
        self, rule: CompRule, iface_obj, iface_name: str, inbound: bool
    ) -> str:
        """Print the interface match of a rule that names a bridge port.

        In the filter and mangle tables a bridged packet carries the bridge
        device as its in/out device, not the port it came in on
        (``nf_bridge_get_physindev`` in the netfilter ``xt_physdev`` module
        is what holds the port), so ``-i <port>`` never matches.  The port
        is matched with ``-m physdev`` instead.

        ``--physdev-out`` alone stopped matching non-bridged traffic in
        iptables 1.2.9, so the outbound form adds ``--physdev-is-bridged``.
        And because several bridges can share one wildcard port name
        (``vnet+`` on both br0 and br1), the parent bridge is named as well
        once the firewall has more than one bridge, so the rule still tells
        the two apart.  Same as C++
        ``PolicyCompiler_ipt::PrintRule::_printDirectionAndInterface``.

        A negated interface element negates the port match, not the bridge
        it hangs on: "everything except what comes in on vnet0" still only
        concerns that bridge.  Both physdev options carry XTOPT_INVERT
        (netfilter extensions/libxt_physdev.c), so the ``!`` goes where the
        non-bridge branch puts it.  Without it the rule loads and matches
        the exact opposite set of packets, and nothing reports that.
        """
        ipt_comp = cast('PolicyCompiler_ipt', self.compiler)
        parent = getattr(iface_obj, 'parent_interface', None)
        parent_name = parent.name if parent is not None else ''

        parts = []
        name_the_bridge = bridge_port_match_needs_the_bridge(
            iface_obj, ipt_comp.bridge_count
        )
        if inbound:
            if name_the_bridge:
                parts.append(f'-i {parent_name}')
            option = self._print_single_option_with_negation(
                '--physdev-in', rule, 'itf', iface_name
            )
            parts.append(f'-m physdev {option.rstrip()}')
        else:
            if name_the_bridge:
                parts.append(f'-o {parent_name}')
            option = self._print_single_option_with_negation(
                '--physdev-out', rule, 'itf', iface_name
            )
            parts.append(f'-m physdev --physdev-is-bridged {option.rstrip()}')
        return ' '.join(parts) + ' '

    def _print_protocol(self, srv) -> str:
        """Print protocol matching.

        CustomService: check if the platform code already contains
        ``-p`` to avoid duplicating the protocol flag.
        TagService/UserService: skip protocol output (they are
        protocol-independent).
        """
        if isinstance(srv, CustomService):
            ipt_comp = cast('PolicyCompiler_ipt', self.compiler)
            code = custom_service_code(srv, ipt_comp.my_platform_name())
            if '-p ' in code:
                return ''
            proto = srv.get_protocol_name()
            if not proto or proto == 'any':
                return ''
            # The code fragment of a custom service may use a match that
            # needs the protocol declared first, "-m tcp --tcp-flags" for
            # example.  The service carries the protocol, so emit it.
            res = f'-p {proto} '
            if proto in ('tcp', 'udp'):
                res += f'-m {proto} '
            return res
        if isinstance(srv, (TagService, UserService)):
            return ''
        if isinstance(srv, TCPService):
            return '-p tcp -m tcp '
        elif isinstance(srv, UDPService):
            return '-p udp -m udp '
        elif isinstance(srv, (ICMPService, ICMP6Service)):
            if self.compiler.ipv6_policy:
                # fwbuilder asymmetry: for ip6tables it only adds
                # ``-m icmp6`` when a concrete icmpv6-type is set.
                # A bare ``any`` ICMP6 service stays as ``-p ipv6-icmp``.
                icmp_type, _icmp_code = icmp_type_and_code(srv)
                if icmp_type < 0:
                    return '-p ipv6-icmp '
                return '-p ipv6-icmp -m icmp6 '
            return '-p icmp  -m icmp '
        elif isinstance(srv, IPService):
            # `IPService::getProtocolName` answers with a name for the four
            # protocols Firewall Builder knows one for, and `_printProtocol`
            # turns "ip" into "all" and appends the tcp/udp match the way it
            # does for a TCP or UDP service object.  "all" is left out of an
            # ip6tables command, where it matches everything and used to be
            # answered with "Warning: never matched protocol: all".
            proto = srv.get_protocol_name()
            if not proto:
                return ''
            if proto == 'ip':
                proto = 'all'
            if proto == 'all' and self.compiler.ipv6_policy:
                return ''
            res = f'-p {proto} '
            if proto in ('tcp', 'udp'):
                res += f'-m {proto} '
            return res
        return ''

    def _print_multiport(self, rule: CompRule) -> str:
        """Print -m multiport if rule has multiple services."""
        if len(rule.srv) > 1 and rule.ipt_multiport:
            return ' -m multiport '
        return ''

    def _print_address_table(self, obj, rule: CompRule, slot: str) -> str | None:
        """Print the match for an address table that is read on the firewall.

        With the ipset module the table is a named set and the match reads
        it directly.  Without it the address comes from a shell variable
        that the wrapper around the command assigns per line of the file
        (fwbuilder ``_printIpSetMatch`` / ``_printAddr``).

        Returns ``None`` when the pinned iptables has no ``set`` match, so
        the caller can leave the rule out.
        """
        ipt_comp = cast('PolicyCompiler_ipt', self.compiler)
        source = get_address_table_source(obj, self.compiler.fw)
        oscnf = getattr(ipt_comp, 'oscnf', None)
        ipv6 = bool(getattr(ipt_comp, 'ipv6_policy', False))
        if oscnf is not None:
            oscnf.register_multi_address_object(obj.name, source, ipv6)

        if getattr(ipt_comp, 'using_ipset', False):
            # MATCH_FIRST_RELEASE carries the row for exactly this, but
            # nothing asked it: `libxt_set.c` first shipped in v1.4.9 and
            # there never was a `libip6t_set.c`, so an older ip6tables
            # answers "Couldn't load match `set'" and the activation script
            # stops with the built-in policies already at DROP.
            if not self._match_available(rule, 'set'):
                return None
            # `--set` was renamed in iptables 1.4.4 and only kept as a
            # deprecated alias since (netfilter extensions/libxt_set.c).
            option = (
                '--match-set'
                if version_compare(self.version, '1.4.4') >= 0
                else '--set'
            )
            suffix = 'src' if slot == 'src' else 'dst'
            match = f'{option} {normalize_set_name(obj.name, ipv6)} {suffix}'
            return f'-m set {self._print_single_option_with_negation("", rule, slot, match)}'

        rule.set_option('address_table_file', source)
        var = get_address_table_var_name(obj)
        flag = ' -s' if slot == 'src' else ' -d'
        return self._print_single_option_with_negation(flag, rule, slot, f'${var}')

    def _print_src_addr_from_rule(self, rule: CompRule) -> str | None:
        """Print the source match, None when the object could not be rendered."""
        if rule.is_src_any():
            return ''
        obj = rule.src[0] if rule.src else None
        if obj is None:
            return ''
        if isinstance(obj, PhysAddress):
            return self._print_mac_source(obj, rule)
        if isinstance(obj, AddressRange):
            return self._print_address_range(obj, rule, 'src')
        if is_run_time_address_table(obj):
            return self._print_address_table(obj, rule, 'src')
        addr = self._print_addr(obj)
        if addr:
            return self._print_single_option_with_negation(' -s', rule, 'src', addr)
        self.compiler.error(
            rule,
            f'Could not resolve a source address for "{obj.name}"'
            f'{self._fate_without_address(rule)}',
        )
        return None

    def _print_dst_addr_from_rule(self, rule: CompRule) -> str | None:
        """Print the destination match, None when it could not be rendered."""
        if rule.is_dst_any():
            return ''
        obj = rule.dst[0] if rule.dst else None
        if obj is None:
            return ''
        if isinstance(obj, PhysAddress):
            # The mac module only matches the source address; iptables has
            # no destination equivalent.
            self.compiler.error(
                rule,
                f'MAC address "{obj.get_address()}" cannot be used as a '
                'destination, iptables can only match the source MAC'
                '. The rule is not written for this address',
            )
            return None
        if isinstance(obj, AddressRange):
            return self._print_address_range(obj, rule, 'dst')
        if is_run_time_address_table(obj):
            return self._print_address_table(obj, rule, 'dst')
        addr = self._print_addr(obj)
        if addr:
            return self._print_single_option_with_negation(' -d', rule, 'dst', addr)
        self.compiler.error(
            rule,
            f'Could not resolve a destination address for "{obj.name}"'
            f'{self._fate_without_address(rule)}',
        )
        return None

    def _print_mac_source(self, obj: PhysAddress, rule: CompRule) -> str | None:
        """Print a MAC address match, None when the object carries no MAC.

        iptables cannot match a MAC with ``-s``, it needs the mac module
        (fwbuilder does the same in PolicyCompiler_PrintRule.cpp).  An object
        with an empty MAC used to become ``--mac-source 00:00:00:00:00:00``,
        a rule no packet can ever match; fwbuilder leaves such an object out
        of the ruleset instead, and so does this.
        """
        mac = normalize_mac_address(obj.get_address())
        if not mac:
            self.compiler.warning(
                rule,
                f'"{obj.name}" has no MAC address, so the rule is left out',
            )
            return None
        # The `!` of the extrapositioned form goes between `-m mac` and
        # `--mac-source`: `--mac-source` carries XTOPT_INVERT (netfilter
        # extensions/libxt_mac.c), while `-m mac!` is not a module iptables
        # knows and a `!` in front of the `-m` is a parse error of its own,
        # "unexpected ! flag before --match" (iptables xshared.c,
        # command_match).
        neg = self._print_single_option_with_negation('--mac-source', rule, 'src', mac)
        return f' -m mac {neg}'

    def _print_address_range(self, obj: AddressRange, rule: CompRule, slot: str) -> str:
        """Print AddressRange with ``-m iprange``.

        Corresponds to fwbuilder's AddressRange handling in
        ``_printSrcAddrFromRule`` / ``_printDstAddrFromRule``.  When
        start and end align with an exact CIDR block the shorter
        ``-s <cidr>`` / ``-d <cidr>`` form is emitted (matching
        fwbuilder and avoiding the ``xt_iprange`` kernel module).
        Otherwise ``-m iprange --src-range``/``--dst-range`` is used;
        a single address falls back to plain ``-s``/``-d``.
        """
        start = obj.get_start_address()
        end = obj.get_end_address()
        if not start:
            return ''
        flag = '-s' if slot == 'src' else '-d'
        if end and start != end:
            cidr = range_to_cidr(start, end)
            if cidr:
                return self._print_single_option_with_negation(flag, rule, slot, cidr)
            range_flag = '--src-range' if slot == 'src' else '--dst-range'
            option = self._print_single_option_with_negation(
                range_flag, rule, slot, f'{start}-{end}'
            )
            return f'-m iprange {option}'
        return self._print_single_option_with_negation(flag, rule, slot, start)

    def _print_addr(self, obj) -> str:
        """Print an address object in iptables format."""
        if isinstance(obj, CombinedAddress):
            addr = self._print_addr_basic(obj.address)
            mac = normalize_mac_address(obj.get_phys_address())
            if mac:
                return f'{addr} -m mac --mac-source {mac}'
            return addr

        if isinstance(obj, Interface):
            if obj.is_dynamic():
                ipv6 = self.compiler.ipv6_policy
                suffix = 'v6' if ipv6 else ''
                var = get_interface_var_name(obj, suffix=suffix)
                return f'${var} '
            addr = self._select_af_address(getattr(obj, 'addresses', []))
            if addr is not None:
                return self._print_addr_basic(addr)
            return ''

        return self._print_addr_basic(obj)

    def _select_af_address(self, addresses):
        """Pick the address matching the active family from a list.

        A dual-stack Interface / Host holds both an IPv4 and an IPv6
        address; rendering the first one blindly emits the wrong family in
        one of the two passes. Prefer the address of the compile target's
        family and only fall back to the first entry when none matches (so
        single-stack objects that survived the address-family filter still
        render).
        """
        # A MAC address is not an IP address of either family and must
        # never be picked as one; it is matched separately.
        addresses = [a for a in addresses if not isinstance(a, PhysAddress)]
        if not addresses:
            return None
        want_v6 = self.compiler.ipv6_policy
        for addr in addresses:
            if want_v6 and addr.is_v6():
                return addr
            if not want_v6 and addr.is_v4():
                return addr
        return addresses[0]

    def _print_addr_basic(self, obj) -> str:
        """Print basic address in CIDR notation."""
        if isinstance(obj, Host):
            # Resolve Host/Firewall to its non-loopback address matching the
            # active family (dual-stack hosts carry both).
            host_addrs = [
                addr
                for iface in getattr(obj, 'interfaces', [])
                if not iface.is_loopback()
                for addr in getattr(iface, 'addresses', [])
                if addr.get_address()
            ]
            addr = self._select_af_address(host_addrs)
            if addr is not None:
                return f'{addr.get_address()} '
            return ''

        if isinstance(obj, DNSName):
            # Runtime DNSName — use the DNS record directly as address
            return f'{(obj.data or {}).get("dnsrec", obj.name)} '

        if not isinstance(obj, Address):
            return ''

        addr_str = obj.get_address()
        if not addr_str:
            return ''

        if obj.is_any():
            # Address and netmask are both zero, which is the one case
            # `PolicyCompiler_ipt::PrintRule::_printAddr` answers before it
            # looks at the class of the object: it writes `0/0`.  The object
            # says "any", and writing the bare address instead would narrow
            # the rule to the single address 0.0.0.0 - a Deny written
            # against the whole internet then stops one packet in four
            # billion.  `CheckForZeroAddr` reports the object with those
            # very words, so the two have to agree.
            return '0/0 '

        if isinstance(obj, (Network, NetworkIPv6)):
            mask_str = obj.get_netmask()
            if mask_str:
                # netmask_prefix_length() is the reader, not ip_network():
                # it takes every spelling a netmask reaches here in, and
                # ip_network() answers two of the three with a raise.  This
                # used to swallow that raise and print the address alone,
                # so a rule about a network came out as a rule about one
                # host, in a script that loads without a word.
                length = netmask_prefix_length(addr_str, mask_str)
                # A host mask says nothing and is left out, the way
                # fwbuilder's InetAddr::isHostMask() decides it: what
                # counts as one depends on the address family.  Testing
                # against 32 alone would strip the prefix off an IPv6
                # /32 -- the size of a provider allocation -- and turn
                # the match into a single host.
                if length is not None and length != max_prefix_length(addr_str):
                    return f'{addr_str}/{length} '

        return f'{addr_str} '

    def _print_src_service_from_rule(self, rule: CompRule) -> str:
        srv = self._get_first_srv(rule)
        if srv is None:
            return ''
        return self._print_src_ports(srv)

    def _print_dst_service_from_rule(self, rule: CompRule) -> str:
        if rule.is_srv_any():
            return ''

        srv = self._get_first_srv(rule)
        if srv is None:
            return ''

        if len(rule.srv) == 1:
            return self._print_dst_ports(srv)

        # Multiple services — use multiport (requires ipt_multiport flag)
        if rule.ipt_multiport and isinstance(srv, (TCPService, UDPService)):
            port_strs = []
            for s in rule.srv:
                p = self._print_dst_ports_value(s)
                if p:
                    port_strs.append(p)
            if port_strs:
                return f' --dports {",".join(port_strs)} '

        # Fallback: print first service only (should not happen if pipeline
        # is correct, but avoids generating --dports without -m multiport)
        return self._print_dst_ports(srv)

    def _print_src_ports(self, srv) -> str:
        if not isinstance(srv, (TCPService, UDPService)):
            return ''
        start = srv.src_range_start or 0
        end = srv.src_range_end or 0
        return self._print_ports(' --sport', start, end)

    def _print_dst_ports(self, srv) -> str:
        if isinstance(srv, (ICMPService, ICMP6Service)):
            return self._print_icmp(srv)
        if not isinstance(srv, (TCPService, UDPService)):
            return ''
        start = srv.dst_range_start or 0
        end = srv.dst_range_end or 0
        return self._print_ports(' --dport', start, end)

    def _print_dst_ports_value(self, srv) -> str:
        if not isinstance(srv, (TCPService, UDPService)):
            return ''
        start = srv.dst_range_start or 0
        end = srv.dst_range_end or 0
        if start <= 0 and end <= 0:
            return ''
        if start == end or end <= 0:
            return str(start)
        return f'{start}:{end}'

    def _print_ports(self, flag: str, start: int, end: int) -> str:
        if start <= 0 and end <= 0:
            return ''
        if start == end or end <= 0:
            return f'{flag} {start} '
        return f'{flag} {start}:{end} '

    def _print_icmp(self, srv) -> str:
        icmp_type, icmp_code = icmp_type_and_code(srv)

        flag = '--icmpv6-type' if self.compiler.ipv6_policy else '--icmp-type'
        if icmp_type < 0:
            # fwbuilder: ``--icmp-type any`` for IPv4, omit for IPv6.
            if self.compiler.ipv6_policy:
                return ''
            return f' {flag} any '
        if icmp_code < 0:
            return f' {flag} {icmp_type} '
        return f' {flag} {icmp_type}/{icmp_code}  '

    def _match_available(self, rule: CompRule, match: str) -> bool:
        return match_available(self.compiler, rule, self.version, match)

    def _print_ip_service_options(self, rule: CompRule, srv) -> str | None:
        """Print IPService options (fragments, TOS/DSCP, IP options, TCP flags).

        Matches fwbuilder PolicyCompiler_PrintRule::_printIP().

        Returns ``None`` when the pinned iptables cannot carry one of the
        options, so the caller can leave the rule out; emitting it without
        the option would apply it to traffic the rule does not name.
        """
        if srv is None:
            return ''
        parts = []
        if isinstance(srv, IPService):
            data = srv.data or {}
            # Fragments
            if _is_true(data.get('fragm')) or _is_true(data.get('short_fragm')):
                if self.compiler.ipv6_policy:
                    if not self._match_available(rule, 'frag'):
                        return None
                    parts.append('-m frag --fragmore')
                else:
                    parts.append('-f')
            # TOS / DSCP
            tos_parts = tos_dscp_matches(self.compiler, rule, self.version, data)
            if tos_parts is None:
                return None
            parts.extend(tos_parts)
            # IP options (IPv4 only)
            if not self.compiler.ipv6_policy:
                ip_opts, problem = ipv4_options_match(data, self.version)
                if problem:
                    self.compiler.warning(rule, problem)
                if ip_opts:
                    parts.append(ip_opts)
                elif problem:
                    # The match cannot be written; without it the rule would
                    # apply to every packet, options or not.
                    return None
            elif has_ip_options(data):
                self.compiler.error(
                    rule,
                    'IP service matching an IPv4 header option cannot be '
                    'compiled for IPv6, which has no such field; the rule is '
                    'left out of the IPv6 ruleset',
                )
                return None
        if isinstance(srv, TCPService):
            flags = self._print_tcp_flags(srv)
            if flags:
                parts.append(flags)
        if not parts:
            return ''
        # Every fragment of the command line ends with a space, otherwise the
        # next one (`-m time`, `-m limit`) is glued to the last argument here
        # and iptables reads them as one token.
        return ' '.join(parts) + ' '

    def _print_custom_services(self, rule: CompRule, srv) -> str | None:
        """Print CustomService, TagService and UserService matching.

        Corresponds to the CustomService/TagService/UserService blocks
        inside fwbuilder's PolicyCompiler_PrintRule::_printDstService().

        Returns ``None`` when the object carries nothing to match on, so the
        caller can leave the rule out.  Emitting it without the match would
        apply it to every protocol and port instead of the one service the
        rule names.
        """
        ipt_comp = cast('PolicyCompiler_ipt', self.compiler)
        neg = self._print_single_object_negation(rule, 'srv')

        if isinstance(srv, CustomService):
            code = custom_service_code(srv, ipt_comp.my_platform_name())
            if not code:
                # VerifyCustomServices already reported the missing code.
                return None
            return f'{neg}{code} '

        if isinstance(srv, TagService):
            tag_code = srv.get_code()
            if not tag_code:
                self.compiler.error(
                    rule,
                    f'Tag service "{srv.name}" carries no tag to match on'
                    '. The rule is not written for this service',
                )
                return None
            if not is_valid_packet_mark(tag_code):
                self.compiler.error(
                    rule,
                    f'Tag service "{srv.name}" carries "{tag_code}", which is '
                    'not a packet mark; it takes a number up to 4294967295, '
                    'optionally followed by a slash and a mask. The rule is '
                    'left out',
                )
                return None
            option = self._print_single_option_with_negation(
                '--mark', rule, 'srv', tag_code
            )
            return f'-m mark {option}'

        if isinstance(srv, UserService):
            uid = srv.userid or ''
            if not uid:
                self.compiler.error(
                    rule,
                    f'User service "{srv.name}" names no user to match on'
                    '. The rule is not written for this service',
                )
                return None
            if not is_valid_user_id(uid):
                self.compiler.error(
                    rule,
                    f'User service "{srv.name}" names "{uid}", which is not a '
                    'user name or id; letters, digits, a dot, a dash and an '
                    'underscore are. The rule is left out',
                )
                return None
            option = self._print_single_option_with_negation(
                '--uid-owner', rule, 'srv', uid
            )
            return f'-m owner {option}'

        return ''

    def _print_tcp_flags(self, srv) -> str:
        """Format TCP flags for iptables ``--tcp-flags MASK COMP``."""
        return tcp_flags_match(srv)

    def _print_modules(self, rule: CompRule, command_line: str = '') -> str | None:
        """Print module matching (state, conntrack, etc.).

        Returns ``None`` when the rule needs a connection state match the
        pinned binary has not got, so the caller can leave the rule out.
        ip6tables learnt to match on state in 1.3.5, the release
        libip6t_state.c first shipped in; an older one answers "Couldn't
        load match", which stops the activation script with the built-in
        policies already at DROP.  Writing the rule without the match would
        widen it to every packet, which is not what it says.
        """
        stateless = rule.get_option('stateless', False)
        force_state = rule.force_state_check
        if not stateless or force_state:
            if self.compiler.ipv6_policy and version_compare(self.version, '1.3.5') < 0:
                self.compiler.error(
                    rule,
                    'ip6tables before 1.3.5 cannot match on the connection '
                    'state; the rule is left out',
                )
                return None
            if version_compare(self.version, '1.4.4') >= 0:
                state_module_option = 'conntrack --ctstate'
            else:
                state_module_option = 'state --state'

            if f'-m {state_module_option}' not in command_line:
                return f' -m {state_module_option} NEW '

        return ''

    def _print_time_interval(self, rule: CompRule) -> str | None:
        """Print ``-m time`` matching for time/weekday constraints.

        Ports fwbuilder's ``PolicyCompiler_ipt::PrintRule::_printTimeInterval``
        (PolicyCompiler_PrintRule.cpp:1387).

        The option names depend on the iptables version. The time module was
        rewritten in 1.4.0: the weekday list is ``--days`` before that and
        ``--weekdays`` since (netfilter extensions/libxt_time.c), the
        calendar window arrived with the same rewrite, and ``--kerneltz``
        only exists from 1.4.11 on.  That rewrite is also when the match
        reached ip6tables at all, so an older ip6tables gets no time match;
        returns ``None`` then, so the caller can leave the rule out instead
        of running it around the clock.
        """
        if not rule.when:
            return ''

        interval = rule.when[0]
        data = interval.data or {}

        if is_any_interval(data):
            return ''

        if not self._match_available(rule, 'time'):
            return None

        start_h, start_m, end_h, end_m, days = parse_interval_data(data)
        have_dates = version_compare(self.version, '1.4.0') >= 0

        parts = ['-m time']
        dates = self._print_time_dates(rule, data, interval)
        if dates is None:
            return None
        if dates:
            # A calendar window carries its own start and stop time, and
            # the C++ drops the daily window as soon as either date is
            # there (`use_timestart_timestop = false`).  Writing both would
            # narrow the rule to the hours of the last day.
            parts.extend(dates)
        else:
            parts.append(f'--timestart {start_h:02d}:{start_m:02d}')
            parts.append(f'--timestop {end_h:02d}:{end_m:02d}')
            if not have_dates and parse_interval_dates(data) != (None, None):
                # The 1.2.x time match has no date options at all, so the
                # window silently becomes "every day, for good".
                self.compiler.warning(
                    rule,
                    f'iptables before 1.4.0 cannot limit a rule to the dates '
                    f'"{interval.name}" names; only its time of day and its '
                    'weekdays are matched',
                )

        if sorted(days) != list(range(7)):
            day_names = ','.join(DOW_NAMES_SHORT[d] for d in days)
            weekdays_opt = (
                '--weekdays'
                if version_compare(self.version, '1.4.0') >= 0
                else '--days'
            )
            parts.append(f'{weekdays_opt} {day_names}')

        if self.compiler.fw.get_option('use_kerneltz'):
            if version_compare(self.version, '1.4.11') >= 0:
                parts.append('--kerneltz')
            else:
                # Without the option the match compares against UTC
                # (net/netfilter/xt_time.c only subtracts the kernel's
                # offset for XT_TIME_LOCAL_TZ), so the rule fires at
                # different hours than the editor shows and nothing says
                # so.  Firewall Builder never meets the case because its
                # editor greys the checkbox out below 1.4.11
                # (iptAdvancedDialog.cpp); a data file written elsewhere
                # carries whatever it carries.
                self.compiler.warning(
                    rule,
                    'iptables before 1.4.11 has no "--kerneltz", so the rule '
                    'matches the time of day in UTC and not in the timezone '
                    'the firewall is set to',
                )

        return ' '.join(parts) + ' '

    def _print_time_dates(
        self, rule: CompRule, data: dict, interval
    ) -> list[str] | None:
        """Return the ``--datestart`` / ``--datestop`` options, if any.

        An empty list means the Interval pins no date, or the pinned
        iptables has no options for one.  ``None`` means a date the tool
        refuses, which would stop the activation script with every chain
        already set to drop, so the caller leaves the rule out.
        """
        if version_compare(self.version, '1.4.0') < 0:
            return []

        start, stop = parse_interval_dates(data)
        parts = []
        for date, option in ((start, '--datestart'), (stop, '--datestop')):
            if date is None:
                continue
            problem = date_problem(date)
            if problem:
                self.compiler.error(
                    rule,
                    f'Time object "{interval.name}" names a date iptables '
                    f'refuses: {problem}. The rule is left out',
                )
                return None
            parts.append(f'{option} {date.iso()}')
        return parts

    def _print_connlimit(self, rule: CompRule) -> str | None:
        """Print ``-m connlimit``, the limit on concurrent connections.

        Ports ``PolicyCompiler_PrintRule.cpp:301``.  The option counts the
        connections of one source address, or of the ``/mask`` block it sits
        in, and the rule matches while that count is *above* the limit; the
        editor's "not" turns it into "up to", which the match expresses with
        its own ``!`` (``--connlimit-above`` carries XTOPT_INVERT, netfilter
        extensions/libxt_connlimit.c).

        Returns ``None`` when the pinned iptables has no such match, so the
        caller can leave the rule out: a rule that silently loses its limit
        accepts every connection or drops every one, depending on its
        action, instead of the ones over the limit.
        """
        try:
            limit = int(rule.get_option('connlimit_value', 0) or 0)
        except (TypeError, ValueError):
            return ''
        if limit <= 0:
            return ''
        if not self._match_available(rule, 'connlimit'):
            return None

        # The negation is spelled differently before and after 1.4.3, and
        # connlimit reaches back to 1.2.9, so it goes through the same
        # helper as every other negatable option rather than carrying a
        # fixed leading `!`.  Up to 1.4.2 the module reads an
        # intrapositional one (`check_inverse` in its parse callback,
        # netfilter extensions/libxt_connlimit.c).
        result = (
            ' -m connlimit '
            + self._negated_option(
                '--connlimit-above',
                str(limit),
                bool(rule.get_option('connlimit_above_not', False)),
            ).rstrip()
        )
        try:
            masklen = int(rule.get_option('connlimit_masklen', 0) or 0)
        except (TypeError, ValueError):
            masklen = 0
        if masklen > 0:
            widest = 128 if self.compiler.ipv6_policy else 32
            if masklen > widest:
                # xtopt_parse_plen reads the value as a prefix length of the
                # rule's own family and falls back to reading it as a dotted
                # mask (netfilter libxtables/xtoptions.c).  ip6tables then
                # says "neither a valid network mask nor valid CIDR", which
                # stops the activation script; iptables takes "64" as the
                # mask 0.0.0.64 and groups by four bits of the last octet,
                # which is nothing anybody asked for.
                self.compiler.error(
                    rule,
                    f'a connection limit groups by at most {widest} bits '
                    f'here, not {masklen}; the rule is left out',
                )
                return None
            result += f' --connlimit-mask {masklen}'
        return result + ' '

    #: The four things a hashlimit can key its buckets on, in the order
    #: iptables prints them (PolicyCompiler_PrintRule.cpp:334).
    _HASHLIMIT_MODES = ('srcip', 'dstip', 'srcport', 'dstport')

    def _hashlimit_mode(self, rule: CompRule) -> str:
        """Return the ``--hashlimit-mode`` list the rule asks for.

        Firewall Builder stored one string in v2.1 and four booleans from
        v3 on, and an imported file can carry either, so both are read.
        The GUI writes the booleans without the ``mode_`` infix, which is a
        third spelling of the same four.
        """
        stored = str(rule.get_option('hashlimit_mode', '') or '').strip()
        if stored:
            return ','.join(
                normalize_hashlimit_mode(piece)
                for piece in stored.split(',')
                if piece.strip()
            )
        modes = [
            mode
            for mode in self._HASHLIMIT_MODES
            if rule.get_option(f'hashlimit_mode_{mode}', False)
            or rule.get_option(f'hashlimit_{mode}', False)
        ]
        return ','.join(modes)

    #: What the dstlimit module, the older incarnation of hashlimit, calls
    #: the key combinations it can express.  It takes one fixed word, never
    #: a comma list, and it knows no source port and no key that leaves the
    #: destination address out (netfilter extensions/libipt_dstlimit.c, the
    #: `--dstlimit-mode` branch of its parse function).
    _DSTLIMIT_MODES: ClassVar[dict[tuple[str, ...], str]] = {
        ('dstip',): 'dstip',
        ('dstip', 'dstport'): 'dstip-dstport',
        ('srcip', 'dstip'): 'srcip-dstip',
        ('srcip', 'dstip', 'dstport'): 'srcip-dstip-dstport',
    }

    def _dstlimit_mode(self, rule: CompRule, mode: str) -> str | None:
        """Return the ``--dstlimit-mode`` word, or ``None`` if there is none.

        The option is mandatory for dstlimit, so a rule whose key it cannot
        express has to be left out rather than written without it.
        """
        wanted = tuple(
            part
            for part in self._HASHLIMIT_MODES
            if part in {piece.strip() for piece in mode.split(',') if piece.strip()}
        )
        word = self._DSTLIMIT_MODES.get(wanted)
        if word is None:
            self.compiler.error(
                rule,
                'the "dstlimit" variant of the rate limit cannot keep its '
                'counts per '
                + (', '.join(wanted) if wanted else 'rule')
                + '; it knows only dstip, dstip-dstport, srcip-dstip and '
                'srcip-dstip-dstport. The rule is left out',
            )
        return word

    def _print_hashlimit(self, rule: CompRule) -> str | None:
        """Print ``-m hashlimit``, the rate limit kept per source or port.

        Ports ``PolicyCompiler_PrintRule.cpp:312``.  Every option of the
        match is spelled with the module's own name, and the module is
        called ``dstlimit`` in its older incarnation, which is why the name
        is a variable rather than a literal.

        Returns ``None`` when the pinned iptables has no such match, so the
        caller can leave the rule out rather than let a rule meant to cap a
        rate through unconditionally.
        """
        try:
            limit = int(rule.get_option('hashlimit_value', 0) or 0)
        except (TypeError, ValueError):
            return ''
        if limit <= 0:
            return ''
        if not self._match_available(rule, 'hashlimit'):
            return None

        module = (
            'dstlimit'
            if rule.get_option('hashlimit_dstlimit', False)
            else ('hashlimit')
        )
        if module == 'dstlimit':
            if self.compiler.ipv6_policy:
                # dstlimit never had a libip6t_ file, so ip6tables answers
                # "Couldn't load match" no matter which release it is.
                self.compiler.error(
                    rule,
                    'ip6tables has no "dstlimit" match; the rule is left out',
                )
                return None
            if version_compare(self.version, DSTLIMIT_LAST_RELEASE) > 0:
                # Same class as the ipv4options match: the option is
                # honoured, because an administrator who ticked it means it,
                # but the module it names has not been in iptables since
                # 1.3.8 and the command answers "Couldn't load match", which
                # stops the activation script.
                self.compiler.warning(rule, DSTLIMIT_NOTE)
        suffix = str(rule.get_option('hashlimit_suffix', '') or '')
        unit_name = normalize_rate_unit(suffix)
        if unit_name is None:
            self.compiler.error(
                rule,
                f'"{suffix.strip()}" is not a unit a rate can be given in; '
                f'the rule is left out',
            )
            return None
        # An empty suffix means the default, and iptables' default is per
        # second (extensions/libxt_hashlimit.c, parse_rate), so the rate
        # goes out bare the way Firewall Builder writes it.
        parts = [
            f'-m {module}',
            f'--{module} {limit}{f"/{unit_name}" if suffix.strip() else ""}',
        ]

        def number(key: str) -> int:
            try:
                return int(rule.get_option(key, 0) or 0)
            except (TypeError, ValueError):
                return 0

        unit = LIMIT_UNIT_SECONDS[unit_name]
        revision_2 = (
            module == 'hashlimit'
            and version_compare(self.version, HASHLIMIT_REVISION_2_SINCE) >= 0
        )
        scale = XT_HASHLIMIT_SCALE_V2 if revision_2 else XT_HASHLIMIT_SCALE_V1
        max_burst = MAX_HASHLIMIT_BURST_V2 if revision_2 else MAX_HASHLIMIT_BURST_V1
        if limit > scale * unit:
            # parse_rate stores scale * unit / rate, so a rate above the
            # scale rounds to zero and the tool answers "Rate too fast"
            # (netfilter extensions/libxt_hashlimit.c).
            self.compiler.error(
                rule,
                f'a rate limit of {limit} per {unit} second(s) is faster than '
                f'this iptables can express; the rule is left out',
            )
            return None

        burst = number('hashlimit_burst')
        if burst > max_burst:
            # .max on the option, checked again by the module
            # (netfilter extensions/libxt_hashlimit.c, burst_error).
            self.compiler.error(
                rule,
                f'a rate limit burst of {burst} is out of range '
                f'(1-{max_burst}); the rule is left out',
            )
            return None
        if burst > 0:
            parts.append(f'--{module}-burst {burst}')

        mode = self._hashlimit_mode(rule)
        if module == 'dstlimit':
            word = self._dstlimit_mode(rule, mode)
            if word is None:
                return None
            parts.append(f'--dstlimit-mode {word}')
        elif mode:
            parts.append(f'--{module}-mode {mode}')
        elif version_compare(self.version, HASHLIMIT_MODE_OPTIONAL_SINCE) < 0:
            self.compiler.error(
                rule,
                f'iptables before {HASHLIMIT_MODE_OPTIONAL_SINCE} needs the '
                'rate limit to say what it keeps its counts per; the rule is '
                'left out',
            )
            return None

        # The name is what the module files its hash table under, and it is
        # mandatory (XTOPT_MAND, netfilter extensions/libxt_hashlimit.c), so
        # a rule that names none gets one derived from its position, the way
        # fwbuilder does it (PolicyCompiler_PrintRule.cpp:361).
        #
        # That spelling only says which rule it belongs to as long as there
        # is one rule set: every rule set numbers its rules from zero, so a
        # branch rule set with a rate-limited rule at the same position as
        # one in the top rule set asks the kernel for the same table -- and
        # gets handed the *first* one's key and rate without a word.
        # `hashlimit_mt_check_common` calls `htable_find_get(net, name,
        # family)` and only creates a table when none of that name exists
        # (net/netfilter/xt_hashlimit.c), so both rules are accepted and
        # `iptables -S` prints back what each of them asked for while one of
        # the two limits something else entirely.  A branch rule set
        # therefore carries its name here, the way an nftables meter always
        # does; the top one keeps the short spelling, because the name has
        # to survive `_truncate_hashlimit_name` and the 15 bytes revisions 0
        # and 1 give it, and a truncated name says even less than an
        # ambiguous one.  Neither adds the address family: iptables looks a
        # hash table up per family already, where an nftables meter is a
        # typed set and has to.
        #
        # A name the compiler derives is the compiler's to keep usable, so a
        # rule set spelled with something outside the alphabet below - a
        # colon, as in "Policy:ipv4" - is folded rather than reported.  The
        # report underneath is for the name an administrator typed.
        name = str(rule.get_option('hashlimit_name', '') or '').strip()
        if not name:
            if self.compiler.rule_set_chain:
                rule_set = re.sub(
                    r'[^0-9A-Za-z._-]', '_', self.compiler.get_rule_set_name()
                )
                name = f'htable_{rule_set}_{rule.position}'
            else:
                name = f'htable_rule_{rule.position}'
        if not _HASHLIMIT_NAME_RE.fullmatch(name):
            # The name becomes a file under /proc/net/ipt_hashlimit
            # (net/netfilter/xt_hashlimit.c calls proc_create_seq_data with
            # it), so a slash makes the kernel refuse the rule with
            # "RULE_APPEND failed (Invalid argument)"; and the name goes
            # unquoted into a shell command that runs as root, where a
            # space ends the argument and a dollar sign, a backtick or a
            # semicolon starts something else entirely.
            self.compiler.error(
                rule,
                f'the rate limit table name "{name}" holds a character that '
                'is not part of a name; letters, digits, a dot, a dash and '
                'an underscore are; the rule is left out',
            )
            return None
        name = self._truncate_hashlimit_name(rule, name, module, revision_2)
        parts.append(f'--{module}-name {name}')
        self._check_hashlimit_table(rule, name, limit, mode, suffix)

        for key, option in (
            ('hashlimit_size', 'htable-size'),
            ('hashlimit_max', 'htable-max'),
            ('hashlimit_expire', 'htable-expire'),
            ('hashlimit_gcinterval', 'htable-gcinterval'),
        ):
            value = number(key)
            if value > 0:
                parts.append(f'--{module}-{option} {value}')

        return ' ' + ' '.join(parts) + ' '

    def _truncate_hashlimit_name(
        self, rule: CompRule, name: str, module: str, revision_2: bool
    ) -> str:
        """Cut the hash table name to what the match can carry, and say so.

        Same shape as ``_truncate_log_prefix``: iptables takes the longer
        name and stores the first bytes of it without a word.  Here the
        silence costs more than a shortened log line, because the kernel
        finds a hash table by its name (net/netfilter/xt_hashlimit.c,
        ``htable_find_get``) and hands the existing one back with its own
        rate and key - so two rules whose names agree up to the cut stop
        limiting what they say they limit.  Returning the cut name is also
        what lets ``_check_hashlimit_table`` see that collision at all.
        """
        limit_length = (
            MAX_HASHLIMIT_NAME_V2
            if module == 'hashlimit' and revision_2
            else MAX_HASHLIMIT_NAME_V1
        )
        if len(name) <= limit_length:
            return name
        cut = name[:limit_length]
        self.compiler.warning(
            rule,
            f'Rate limit table name "{name}" is longer than the '
            f'{limit_length} characters this iptables can carry and has been '
            f'truncated to "{cut}"',
        )
        return cut

    def _check_hashlimit_table(
        self, rule: CompRule, name: str, limit: int, mode: str, suffix: str
    ) -> None:
        """Warn when a second rule asks the same hash table for something else.

        The kernel looks a hash table up by its name and family alone
        (net/netfilter/xt_hashlimit.c, htable_find_get) and hands the
        existing one back, configuration and all.  So the rate and the mode
        of the second rule are never applied: it counts into the first
        rule's buckets at the first rule's rate, which is not what the
        editor shows and what nothing at activation time says a word about.
        """
        if getattr(self.compiler, 'muted_now', False):
            # Optimize3 renders every rule a second time to compare the
            # command; registering the table there would report the rule
            # against itself.
            return
        tables = self.compiler.hashlimit_tables
        shape = (limit, suffix, mode)
        first = tables.setdefault(name, shape)
        if first != shape:
            self.compiler.warning(
                rule,
                f'the rate limit table "{name}" is already in use by another '
                'rule with a different rate or a different key; the kernel '
                'keeps the settings of the first one for both',
            )

    def _print_limit(self, rule: CompRule) -> str | None:
        """Print the rule's rate limit, or None when it cannot be written.

        fwbuilder applies the limit configured in the firewall settings to
        log rules and the limit configured on the rule itself to every
        other rule (PolicyCompiler_PrintRule.cpp:271).

        The rule's own limit is one rate for the whole rule, the way the
        editor shows it, so it is written as ``-m hashlimit`` without a mode:
        a hash table with a single bucket, which every line the rule is
        written as names (``htable_find_get`` hands the table of that name
        to each of them, net/netfilter/xt_hashlimit.c).  ``-m limit`` is a
        bucket per line instead, and a rule naming two sources admitted its
        rate twice - but only where no temporary chain collected the lines
        first, which the administrator cannot see from the editor.
        Firewall Builder writes ``-m limit``; see *Intentional deviations*
        in the developer guide.

        ``None`` means the caller has to leave the rule out.  A rate limit
        is a condition like any other: a rule that keeps its action but
        loses the condition does the opposite of what it says - "drop above
        20 per second" becomes "drop", "accept up to 20 per second" becomes
        "accept everything".  The connlimit and hashlimit blocks next door
        have answered it that way since they were written.
        """
        negated = False
        log_limit = rule.ipt_target in LOG_TARGETS
        if log_limit:
            limit_val = self.compiler.fw.get_option('limit_value')
            limit_suffix = self.compiler.fw.get_option('limit_suffix')
            burst = 0
        else:
            limit_val = rule.get_option('limit_value', -1)
            limit_suffix = rule.get_option('limit_suffix', '')
            burst = rule.get_option('limit_burst', 0)
            negated = bool(rule.get_option('limit_value_not', False))

        try:
            limit_val = int(limit_val)
        except (ValueError, TypeError):
            limit_val = -1
        if limit_val <= 0:
            return ''

        unit_name = normalize_rate_unit(str(limit_suffix or ''))
        if unit_name is None:
            self.compiler.error(
                rule,
                f'"{str(limit_suffix).strip()}" is not a unit a rate can be '
                f'given in; the rule is left out',
            )
            return None
        limit_suffix = f'/{unit_name}'
        try:
            burst = int(burst)
        except (ValueError, TypeError):
            burst = 0

        # Revision 1 of the hashlimit match is the first that takes a table
        # without a key and the first with --hashlimit-upto and
        # --hashlimit-above (netfilter "Add support for xt_hashlimit match
        # revision 1", v1.4.1).
        if not log_limit and (
            version_compare(self.version, HASHLIMIT_MODE_OPTIONAL_SINCE) >= 0
        ):
            return self._print_rule_rate(rule, limit_val, unit_name, burst, negated)

        if negated:
            # The limit match has no inverted form: --limit carries no
            # XTOPT_INVERT (netfilter extensions/libxt_limit.c), and
            # xtables_option_parse() answers a leading "!" with
            # 'option "--limit" cannot be inverted'
            # (netfilter libxtables/xtoptions.c).  Emitting the rule with a
            # plain --limit would turn "only above this rate" into "only
            # below it", so the condition is reported instead.
            self.compiler.error(
                rule,
                'Rate limit is negated, which the iptables limit match cannot '
                'express; the rule is left out',
            )
            return None

        max_rate = XT_LIMIT_SCALE * LIMIT_UNIT_SECONDS[unit_name]
        if limit_val > max_rate:
            self.compiler.error(
                rule,
                f'Rate limit {limit_val}{limit_suffix} is faster than iptables '
                f'can express; the limit match tops out at {max_rate}'
                f'{limit_suffix}; the rule is left out',
            )
            return None
        if burst > MAX_LIMIT_BURST:
            self.compiler.error(
                rule,
                f'Rate limit burst {burst} is out of range; iptables accepts '
                f'0 to {MAX_LIMIT_BURST}; the rule is left out',
            )
            return None
        if not log_limit:
            self.compiler.warning(
                rule,
                f'iptables before {HASHLIMIT_MODE_OPTIONAL_SINCE} has no rate '
                'limit several lines can share; every line this rule is '
                'written as admits the rate on its own',
            )

        result = f'-m limit --limit {limit_val}{limit_suffix}'
        if burst > 0:
            result += f' --limit-burst {burst}'
        return result

    def _print_rule_rate(
        self, rule: CompRule, rate: int, unit_name: str, burst: int, above: bool
    ) -> str | None:
        """Print the rule's rate limit as a hash table of one bucket.

        The table is named after the rule, the way a rate limit kept per
        key is when the editor leaves its name empty, and a line that sees
        the same packets as another line of the rule gets a table of its
        own (``CompRule.limit_instance``).  The mangle table is a pass of
        its own that the same packet crosses as well, so it gets its own
        names too; nftables has the two in separate tables anyway.
        """
        revision_2 = version_compare(self.version, HASHLIMIT_REVISION_2_SINCE) >= 0
        scale = XT_HASHLIMIT_SCALE_V2 if revision_2 else XT_HASHLIMIT_SCALE_V1
        max_burst = MAX_HASHLIMIT_BURST_V2 if revision_2 else MAX_HASHLIMIT_BURST_V1
        if rate > scale * LIMIT_UNIT_SECONDS[unit_name]:
            # parse_rate stores scale * unit / rate, so a rate above the
            # scale rounds to zero and the tool answers "Rate too fast"
            # (netfilter extensions/libxt_hashlimit.c).
            self.compiler.error(
                rule,
                f'Rate limit {rate}/{unit_name} is faster than this iptables '
                'can express; the rule is left out',
            )
            return None
        if burst > max_burst:
            self.compiler.error(
                rule,
                f'Rate limit burst {burst} is out of range (1-{max_burst}); '
                'the rule is left out',
            )
            return None

        if self.compiler.rule_set_chain:
            rule_set = re.sub(
                r'[^0-9A-Za-z._-]', '_', self.compiler.get_rule_set_name()
            )
            name = f'limit_{rule_set}_{rule.position}'
        else:
            name = f'limit_rule_{rule.position}'
        if getattr(self.compiler, 'my_table', 'filter') == 'mangle':
            name = 'm' + name
        if rule.limit_instance:
            name += f'_{rule.limit_instance}'
        if rule.classify_half:
            name += '_cl'
        name = self._truncate_hashlimit_name(rule, name, 'hashlimit', revision_2)
        self._check_hashlimit_table(rule, name, rate, '', unit_name)

        match = 'above' if above else 'upto'
        parts = [f'-m hashlimit --hashlimit-{match} {rate}/{unit_name}']
        if burst > 0:
            parts.append(f'--hashlimit-burst {burst}')
        parts.append(f'--hashlimit-name {name}')
        return ' '.join(parts)

    # Standard iptables targets that must never be prefixed.
    _BUILTIN_TARGETS = frozenset(
        {
            'ACCEPT',
            'DROP',
            'LOG',
            'MARK',
            'NFLOG',
            'QUEUE',
            'REDIRECT',
            'REJECT',
            'RETURN',
            'CLASSIFY',
            'CONNMARK',
            'DNAT',
            'MASQUERADE',
            'NETMAP',
            'NOTRACK',
            'ROUTE',
            'SNAT',
            'TCPMSS',
            'ULOG',
        }
    )

    def _mark_mask_available(self, rule: CompRule) -> bool:
        """Whether the pinned iptables takes ``--set-mark value/mask``.

        The MARK target itself is older than anything Firewall Builder can
        pin, but this spelling of its argument is not: revisions 0 and 1
        read the argument as a plain number and answer a ``/`` with "Bad
        MARK value", which stops the activation script with every built-in
        policy already set to DROP.  The rule is left out instead - writing
        the value without its mask would clear bits the rule was written to
        keep.
        """
        first = MARK_MASK_FIRST_RELEASE[bool(self.compiler.ipv6_policy)]
        if version_compare(self.version, first) >= 0:
            return True
        tool = 'ip6tables' if self.compiler.ipv6_policy else 'iptables'
        self.compiler.error(
            rule,
            f'{tool} before {first} cannot set a mark with a mask; the rule '
            f'is left out. Give the Tag Service a plain value instead of '
            f'"value/mask"',
        )
        return False

    def _target_available(self, rule: CompRule, target: str) -> bool:
        """Whether the pinned iptables knows a target, for this family.

        Reports the reason once per rule and leaves the answer to the
        caller, which drops the rule: a classifying or marking rule exists
        only for its target, so emitting it without one would install a
        rule that counts packets and does nothing.  The alternative is
        worse - ip6tables answers "Couldn't load target" and stops the
        activation script with every built-in policy already set to DROP.
        """
        first = TARGET_FIRST_RELEASE[target][bool(self.compiler.ipv6_policy)]
        if version_compare(self.version, first) >= 0:
            return True
        tool = 'ip6tables' if self.compiler.ipv6_policy else 'iptables'
        self.compiler.error(
            rule,
            f'{tool} before {first} has no "{target}" target; the rule is left out',
        )
        return False

    def _print_target(self, rule: CompRule) -> str | None:
        """Print the ``-j`` part, or ``None`` when the rule cannot be built.

        An empty string is a target of its own: ``.CONTINUE`` means the rule
        deliberately carries no ``-j``.  A branch that cannot build its
        target therefore has to answer ``None``, or the rule goes out with
        every one of its matches and no target at all - which iptables
        accepts as a packet counter, so the activation script does not stop
        and nothing says the action was lost.
        """
        # Tagging and classification pick their own target and carry the
        # value with it, so they come before the generic target mapping
        # (fwbuilder PolicyCompiler_PrintRule::_printTarget).
        if rule.get_option('tagging', False):
            tag_value = get_tag_value(self.compiler, rule)
            if not tag_value:
                self.compiler.error(
                    rule,
                    'tagging rule has no Tag Service to take the mark from; '
                    'the rule is left out',
                )
                return None
            if not is_valid_packet_mark(tag_value):
                # The mark is free text from the Tag Service editor and
                # reaches the command as a bare shell word.
                self.compiler.error(
                    rule,
                    f'"{tag_value}" is not a packet mark; it takes a number '
                    'up to 4294967295, optionally followed by a slash and a '
                    'mask. The rule is left out',
                )
                return None
            if '/' in tag_value and not self._mark_mask_available(rule):
                return None
            return f' -j MARK --set-mark {tag_value}'

        if rule.get_option('classification', False):
            classify_str = rule.get_option('classify_str', '')
            if not classify_str:
                self.compiler.error(
                    rule,
                    'classification rule has no traffic class to set; '
                    'the rule is left out',
                )
                return None
            if not is_valid_traffic_class(classify_str):
                # The target reads the class with sscanf("%x:%x") and
                # answers anything else with `Bad class value`, which stops
                # the activation script (netfilter
                # extensions/libxt_CLASSIFY.c).
                self.compiler.error(
                    rule,
                    f'"{classify_str}" is not a traffic class; it takes two '
                    'hexadecimal numbers separated by a colon, such as 1:11. '
                    'The rule is left out',
                )
                return None
            if not self._target_available(rule, 'CLASSIFY'):
                return None
            return f' -j CLASSIFY --set-class {classify_str}'

        target = rule.ipt_target
        if target:
            if target == '.CUSTOM':
                # The rule carries the target verbatim, e.g. `-j TCPMSS
                # --clamp-mss-to-pmtu`.  Which of the rule's two statements
                # that is, `custom_action_statement` answers: the iptables
                # one, or the platform-less field a data file written by
                # Firewall Builder carries when it holds an iptables
                # target.
                custom_str = custom_action_statement(rule, 'iptables')
                if not custom_str:
                    legacy = str(rule.get_option('custom_str', '') or '')
                    if legacy.strip():
                        # An nftables statement in the platform-less field
                        # is a firewall that was switched over without the
                        # action being rewritten.  iptables answers it with
                        # "unknown option" and the activation stops with
                        # every policy already at DROP.
                        self.compiler.error(
                            rule,
                            f'the custom action "{legacy}" is not an iptables '
                            'target; an iptables target starts with "-", as '
                            'in "-j TCPMSS --set-mss 1400". Write it under '
                            '"iptables" in the action panel. The rule is '
                            'left out',
                        )
                    else:
                        self.compiler.error(
                            rule,
                            'rule with a custom action has no target to run; '
                            'the rule is left out',
                        )
                    return None
                if custom_action_needs_raw_table(custom_str):
                    self.compiler.error(
                        rule,
                        f'the custom action "{custom_str}" works in the raw '
                        'table only, and a policy rule is written to the '
                        'filter or the mangle table, where iptables refuses '
                        'it. The rule is left out',
                    )
                    return None
                return f' {custom_str}'
            if target.startswith('.'):
                return ''
            if target == 'REJECT':
                reject_opt = self._print_action_on_reject(rule)
                if reject_opt:
                    return f' -j REJECT {reject_opt}'
            if target == 'CONNMARK':
                # A bare `-j CONNMARK` is refused by iptables ("No operation
                # specified"); the operation is set by SplitIfTagAndConnmark.
                # Falling through to the generic `-j <target>` below would
                # write exactly that bare form, and would skip the release
                # gate on the way, so a rule that got here without an
                # operation is reported instead.
                if not self._target_available(rule, 'CONNMARK'):
                    return None
                connmark_arg = rule.get_option('CONNMARK_arg', '')
                if not connmark_arg:
                    self.compiler.error(
                        rule,
                        'a rule marking the connection says nothing about what '
                        'to do with the mark; the rule is left out',
                    )
                    return None
                return f' -j CONNMARK {connmark_arg}'
            # Prefix user-chain targets, but not built-in targets.
            if target not in self._BUILTIN_TARGETS:
                target = self._prefix_chain(target)
            return f' -j {target}'

        action_map = {
            PolicyAction.Accept: 'ACCEPT',
            PolicyAction.Deny: 'DROP',
            PolicyAction.Reject: 'REJECT',
            PolicyAction.Return: 'RETURN',
            PolicyAction.Continue: '',
        }

        action = rule.action
        target_name = (
            action_map.get(action, '') if isinstance(action, PolicyAction) else ''
        )
        if not target_name:
            return ''

        if rule.action == PolicyAction.Reject:
            reject_opt = self._print_action_on_reject(rule)
            if reject_opt:
                return f' -j REJECT {reject_opt}'

        return f' -j {target_name}'

    def _print_action_on_reject(self, rule: CompRule) -> str:
        """Print ``--reject-with`` for the reject type the rule names.

        The value is normalised by the shared helper, so the nftables
        compiler picks the same ICMP message for the same rule.  Only the
        version gate below is specific to iptables.
        """
        reject_with = rule.get_option('action_on_reject', '')
        if not reject_with:
            return ''

        is_ipv6 = getattr(self.compiler, 'ipv6_policy', False)
        token = reject_type_token(reject_with, is_ipv6)

        if not token:
            # fwbuilder's own placeholders for "no reject type here" arrive
            # here too (PolicyCompiler_ipt::resetActionOnReject); anything
            # else is a value iptables would stop the activation script on.
            if reject_with not in ('NOP', 'none'):
                self.compiler.warning(
                    rule,
                    f'Reject type "{reject_with}" is not one this platform '
                    'accepts; rejecting with the default type instead',
                )
            return ''

        first = REJECT_TOKEN_FIRST_RELEASE.get(token)
        if first and version_compare(self.version, first) < 0:
            tool = 'ip6tables' if is_ipv6 else 'iptables'
            self.compiler.warning(
                rule,
                f'{tool} before {first} does not know the reject type '
                f'"{token}"; rejecting with the default type instead',
            )
            return ''

        return f'--reject-with {token}'

    def _print_log_parameters(self, rule: CompRule) -> str:
        """Print logging parameters for LOG or NFLOG target."""
        target = rule.ipt_target
        if target == 'NFLOG':
            return self._print_nflog_parameters(rule)
        return self._print_log_parameters_standard(rule)

    def _print_log_parameters_standard(self, rule: CompRule) -> str:
        """Print standard LOG target parameters."""
        parts = []

        log_level = rule.get_option('log_level', '')
        if not log_level:
            log_level = self.compiler.fw.get_option('log_level')
        if log_level and not _is_known_log_level(log_level):
            # `--log-level` takes one of the syslog names or a number from 0
            # to 7 (XTTYPE_SYSLOGLEVEL, netfilter libxtables/xtoptions.c);
            # anything else is answered with `log level "x" unknown`, which
            # stops the activation script with the built-in policies already
            # at DROP.  Logging at the target's default beats that.
            self.compiler.warning(
                rule,
                f'iptables has no log level "{log_level}"; the rule logs at '
                'the default level instead',
            )
            log_level = ''
        if log_level:
            # fwbuilder emits either the symbolic name (e.g. `info`) or the
            # numeric syslog level (e.g. `6`), controlled by the firewall-level
            # option `use_numeric_log_levels`.  Match that behaviour exactly so
            # recompiling the same `.fwb` / `.fwf` produces the expected form.
            use_numeric = bool(self.compiler.fw.get_option('use_numeric_log_levels'))
            if use_numeric:
                log_level = _LOG_LEVEL_MAP.get(str(log_level), log_level)
            else:
                # `err` and `warn` are what nftables calls these two levels;
                # iptables compares the name with strcmp against log_names[]
                # and answers either of them with `log level "err" unknown`,
                # which stops the activation script.
                log_level = iptables_log_level(log_level)
            parts.append(f'--log-level {log_level}')

        log_prefix = self._log_prefix(rule, MAX_LOG_PREFIX)
        if log_prefix:
            parts.append(f'--log-prefix {self._quote(log_prefix)}')

        # Per-rule option overrides firewall-level default (matching fwbuilder).
        fw_opt = self.compiler.fw.get_option
        if rule.get_option('log_tcp_seq', False) or fw_opt('log_tcp_seq'):
            parts.append('--log-tcp-sequence')
        if rule.get_option('log_tcp_opt', False) or fw_opt('log_tcp_opt'):
            parts.append('--log-tcp-options')
        if rule.get_option('log_ip_opt', False) or fw_opt('log_ip_opt'):
            parts.append('--log-ip-options')

        return ' '.join(parts)

    def _print_nflog_parameters(self, rule: CompRule) -> str:
        """Print NFLOG target parameters.

        NFLOG sends packets via netlink to a userspace logging daemon.
        Parameters:
        - --nflog-group N: netlink multicast group (default 1)
        - --nflog-prefix "...": log prefix string
        - --nflog-size N: bytes of packet to copy (0 = entire packet)
        - --nflog-threshold N: packets to queue before sending to userspace
        """
        parts = []

        try:
            nlgroup = int(get_log_netlink_group(self.compiler, rule))
        except (TypeError, ValueError):
            nlgroup = 1
        parts.append(f'--nflog-group {nlgroup}')

        log_prefix = self._log_prefix(rule, MAX_NFLOG_PREFIX)
        if log_prefix:
            parts.append(f'--nflog-prefix {self._quote(log_prefix)}')

        cprange = get_log_copy_range(self.compiler, rule)
        if cprange > 0:
            # --nflog-range sets the length but not XT_NFLOG_F_COPY_LEN, so
            # the kernel ignores it (netfilter iptables commit 7070b1f3,
            # "nflog-range does not truncate packets").  --nflog-size, which
            # does set the flag, arrived in iptables 1.6.1; an older target
            # has no way to say this at all.
            if version_compare(self.version, '1.6.1') >= 0:
                parts.append(f'--nflog-size {cprange}')
            else:
                self.compiler.warning(
                    rule,
                    'iptables before 1.6.1 cannot limit how much of a packet '
                    'NFLOG copies to userspace; the "Copy range" setting is '
                    'left out and the whole packet is copied',
                )

        qthreshold = get_log_queue_threshold(self.compiler, rule)
        if qthreshold > 1:
            parts.append(f'--nflog-threshold {qthreshold}')

        return ' '.join(parts)

    def _log_prefix(self, rule: CompRule, limit: int) -> str:
        """Return the log prefix to emit, empty when there is none left.

        The emptiness test has to come *after* the expansion: a macro can
        expand to nothing, and `sanitize_log_prefix` drops the characters
        the shell would treat as expansion or substitution, so a prefix
        made only of those ends up empty here.  Emitting it anyway gives
        `--log-prefix ""`, and both targets declare their prefix with
        `.min = 1` (netfilter extensions/libxt_LOG.c and libxt_NFLOG.c),
        which `xtopt_parse_string` (libxtables/xtoptions.c) answers with
        "Argument must have a minimum length of 1 characters" - the
        activation script stops there with the policies already at DROP.
        """
        prefix = rule.get_option('log_prefix', '')
        if not prefix:
            prefix = self.compiler.fw.get_option('log_prefix')
        if not prefix:
            return ''
        prefix = self._expand_log_prefix(rule, str(prefix))
        if not prefix:
            self.compiler.warning(
                rule,
                'Nothing is left of the log prefix once the characters the '
                'generated script cannot pass on are removed; the rule logs '
                'without one',
            )
            return ''
        return self._truncate_log_prefix(rule, prefix, limit)

    def _truncate_log_prefix(self, rule: CompRule, prefix: str, limit: int) -> str:
        """Cut *prefix* to what the target can carry, and say so.

        Ports the warning of fwbuilder's
        ``PolicyCompiler_ipt::PrintRule::_printLogPrefix``.  Silently
        cutting the prefix is how a log parser starts missing the fields
        behind it.  The nftables printer cuts at its own, longer limit and
        says so as well, so the same policy writes differently shaped log
        lines on the two platforms and both of them name the reason.
        """
        if len(prefix) <= limit:
            return prefix
        self.compiler.warning(
            rule,
            f'Log prefix "{prefix}" is longer than the {limit} characters '
            'iptables can carry and has been truncated',
        )
        return prefix[:limit]

    def _expand_log_prefix(self, rule: CompRule, prefix: str) -> str:
        """Expand log prefix macros (%N, %A, %I, %C, %R)."""
        action = (rule.stored_action or '').upper()

        # %N is the rule's position.  fwbuilder meant it to become
        # "<parent>/<position>" inside a branch, but the Branching
        # processor that would have set the parent is declared in
        # PolicyCompiler_ipt.h and never implemented or wired, so the macro
        # has always expanded to the bare position on both compilers.
        rule_num = str(rule.position)

        chain = rule.ipt_chain or ''

        iface_name = ''
        if rule.itf:
            obj = rule.itf[0]
            if isinstance(obj, Interface):
                iface_name = obj.name
        if not iface_name or iface_name == 'Any':
            iface_name = 'global'

        ruleset_name = 'Policy'
        if self.compiler.source_ruleset:
            ruleset_name = self.compiler.source_ruleset.name

        result = prefix.replace('%N', rule_num)
        result = result.replace('%A', action)
        result = result.replace('%I', iface_name)
        result = result.replace('%C', chain)
        result = result.replace('%R', ruleset_name)

        cleaned = sanitize_log_prefix(result)
        if cleaned != result:
            self.compiler.warning(
                rule,
                f'Log prefix "{result}" holds a character the generated script '
                f'cannot pass on and was written as "{cleaned}"',
            )
        return cleaned

    def _start_rule_line(self) -> str:
        """Generate rule line prefix: $IPTABLES [-w] [-t table] -A"""
        ipt_comp = cast('PolicyCompiler_ipt', self.compiler)

        ipv6 = ipt_comp.ipv6_policy
        res = '$IP6TABLES ' if ipv6 else '$IPTABLES '

        opt_wait = get_wait_option(self.version)
        if opt_wait:
            res += f'{opt_wait} '

        my_table = getattr(ipt_comp, 'my_table', 'filter')
        if my_table != 'filter':
            res += f'-t {my_table} '

        res += '-A '
        return res

    def _end_rule_line(self) -> str:
        return '\n'

    def _quote(self, s: str) -> str:
        """Quote an argument that may contain spaces, such as a log prefix.

        Ports fwbuilder's virtual ``PolicyCompiler_ipt::PrintRule::_quote``:
        every output format needs its own quoting, so the subclasses below
        override this.
        """
        return f'"{s}"'


class PrintRuleIptRstEcho(PrintRule):
    """Generates iptables-restore input with echo commands.

    The generated script builds the restore stream with ``echo`` so that a
    rule can carry a shell variable - a run-time address table, a dynamic
    interface address - which a plain restore file cannot.  fwbuilder has a
    second, non-echo variant for the case where no rule needs one; this
    port never selected it, and the class had drifted into emitting shell
    `echo` lines next to bare `-A` lines, which is valid as neither form.
    """

    def __init__(
        self, name: str = 'generate code for iptables-restore using echo'
    ) -> None:
        super().__init__(name)

    def _print_progress_lines(self, label: str) -> list[str]:
        # The shell form ends its banner with `echo "Rule N"`.  Here that
        # line would land in the restore stream itself, where
        # iptables-restore has no idea what to do with it, so the banner
        # stops after the label - the same shape the reference output has
        # (`firewall35.fw.orig:317`).
        return []

    def _raw_rule_line(self, body: str) -> str:
        # A restore stream is one table after the other, and this one is
        # the filter table's; the driver writes the raw table's section.
        cast('PolicyCompiler_ipt', self.compiler).helper_raw_rules.append(body)
        return ''

    def _chain_declaration(self, chain: str) -> str:
        # This format builds the restore stream with `echo`, so the
        # declaration is echoed like every rule line.  The quotes are
        # load-bearing: an unquoted `[0:0]` is a bracket glob, and a file
        # named `0` in the directory the script runs from would rewrite the
        # line, whereupon iptables-restore stops at the first chain.
        return f'echo ":{chain} - [0:0]"\n'

    def _start_rule_line(self) -> str:
        # fwbuilder PolicyCompiler_PrintRuleIptRstEcho::_startRuleLine
        return 'echo "-A '

    def _end_rule_line(self) -> str:
        # fwbuilder PolicyCompiler_PrintRuleIptRstEcho::_endRuleLine
        return '"\n'

    def _quote(self, s: str) -> str:
        # The whole rule is wrapped in `echo "..."`, so an inner quote has
        # to be escaped for the shell. Without the backslashes the shell
        # closes the echo argument early and the prefix loses its trailing
        # space (fwbuilder PolicyCompiler_PrintRuleIptRstEcho::_quote).
        return f'\\"{s}\\"'
