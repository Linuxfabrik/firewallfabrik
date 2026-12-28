# Migrating from Firewall Builder

## Overview

FirewallFabrik is a modernized port of [Firewall Builder](http://sourceforge.net/projects/fwbuilder) (fwbuilder). If you already have Firewall Builder `.fwb` files, you can import them directly into FirewallFabrik and continue working with your existing firewall configurations.

This chapter explains the import process, what to expect, and where FirewallFabrik differs from Firewall Builder.

## Importing a .fwb File

1.  Open FirewallFabrik and select **File \> Open** (or press `Ctrl+O`).
2.  In the file dialog, select **Firewall Builder files (\*.fwb)** from the file type filter and choose your `.fwb` file.
3.  FirewallFabrik parses the XML, converts all objects and rule sets, and loads them into the editor.
4.  You can now work with your firewalls, objects, and policies exactly as before.

> [!NOTE]
> When you save, the file is always written in the FirewallFabrik YAML format (`.fwf`). The original `.fwb` file is not modified.
>
> If a `.fwf` file with the same base name already exists, FirewallFabrik will warn you before overwriting it.

## Converting a .fwb File Without the GUI

If you only need the converted `.fwf` file (for scripting, batch conversion, or a CI/CD pipeline), use the `fwf-upgrade` command instead of opening the GUI:

```bash
fwf-upgrade firewall.fwb
```

This reads `firewall.fwb` and writes `firewall.fwf` next to it. If `firewall.fwf` already exists, the command refuses to overwrite it (it may be your migrated working copy); pass `--output` to write to a different path instead:

```bash
fwf-upgrade firewall.fwb --output /path/to/converted.fwf
```

The same command also upgrades an existing `.fwf` file to the current format: loading applies the current defaults and schema, so re-saving migrates a `.fwf` written by an older FirewallFabrik version.

To process many files at once, pass a directory. `fwf-upgrade` then scans it recursively, upgrading every `.fwf` in place and converting every `.fwb` that does not already have a `.fwf` sibling. Start with `--dry-run` to preview which files would be changed, without writing anything, then drop it to perform the upgrade:

```bash
fwf-upgrade /path/to/configs --dry-run
fwf-upgrade /path/to/configs
```

See the [Batch-Upgrading .fwf Files](14%20-%20FirewallFabrik%20Cookbook.md#batch-upgrading-fwf-files-to-the-current-format) recipe in the cookbook for details.

The operation is deterministic: processing the same file twice produces byte-identical `.fwf` output. This makes it safe to convert a whole Git history of `.fwb` files, for example with `git filter-repo`, and get clean diffs that reflect real configuration changes rather than reshuffled identifiers.

## Post-Import Checklist

After importing a `.fwb` file, verify the following:

**Compiler paths**  
Firewall Builder stored paths to its own compilers (`fwb_ipt`, `fwb_nft`) in each firewall object. FirewallFabrik detects these legacy paths and offers to clear them so that the built-in compiler is used instead. Accept this dialog unless you have a specific reason not to.

**Platform settings**  
Review each firewall's platform and host OS settings (right-click the firewall \> Edit). FirewallFabrik provides sensible defaults for all options via its YAML-based defaults system, but you should verify that the imported values match your environment.

**Compile and compare**  
Compile each firewall and compare the generated `.fw` script to the output from Firewall Builder (iptables only, since Firewall Builder never had an nftables compiler). For standalone firewalls, the FirewallFabrik iptables compiler produces functionally equivalent scripts. Minor formatting differences (e.g. whitespace) are expected but do not affect functionality. Note that FirewallFabrik no longer embeds a generation timestamp in the script header (see [Key Differences from Firewall Builder](#key-differences-from-firewall-builder)).

**Save as .fwf**  
Once you are satisfied, save the file (`Ctrl+S`). This creates the `.fwf` file that you will use going forward.

## What Gets Imported

FirewallFabrik imports all objects, rule sets, and settings from a `.fwb` file:

- Firewalls, hosts, interfaces, and addresses
- Policy, NAT, and routing rule sets with all rule elements
- Object groups, service groups, and dynamic groups
- Address tables, DNS names, and address ranges
- Time intervals and custom services
- Clusters and cluster groups
- Libraries and their folder structure
- Object comments and tags
- Platform and host OS settings

## What Does Not Get Imported

- **Revision history (RCS)** -- Firewall Builder had optional RCS integration. FirewallFabrik does not support RCS; use Git for version control instead.
- **Deleted Objects library** -- Firewall Builder soft-deleted objects into a special library. FirewallFabrik uses permanent deletion. See the [developer guide](../developer-guide/design-decisions.md) for the rationale.
- **Unsupported platform settings** -- If your `.fwb` file contains firewalls configured for platforms that FirewallFabrik does not support (e.g. Cisco PIX, PF), the objects are imported but cannot be compiled. See [Platform Compatibility](#platform-compatibility) below.

## Platform Compatibility

Firewall Builder supported compilation to ten firewall platforms (with PIX and ASA sharing one compiler backend). FirewallFabrik ships with an **iptables** backend covering standalone firewalls, plus a new **nftables** backend that Firewall Builder never had.

### Discontinued Platforms

These platforms are not supported:

| Platform | Supported by FwBuilder | Today (2026) | Why dropped |
|----|----|----|----|
| Cisco FWSM | FWSM 2.3, 3.2, 4.x | End-of-support since 2015 ([Cisco EoL notice](https://www.cisco.com/c/en/us/products/collateral/interfaces-modules/services-modules/end_of_life_notice_c51-458222.html)) | Hardware retired; no remaining production install base. |
| Cisco PIX | PIX 6.1, 6.2, 6.3 | End-of-support since 2013, replaced by Cisco ASA ([Wikipedia](https://en.wikipedia.org/wiki/Cisco_PIX)) | Superseded by ASA; no remaining production install base. |
| HP ProCurve ACL | ProCurve K.13 | Brand retired in 2010, consolidated under HPE Aruba after the 2015 Aruba acquisition ([Wikipedia](https://en.wikipedia.org/wiki/ProCurve)) | Brand discontinued; Firewall Builder only ever supported a single K.13 release. |

### Platforms Not Yet Supported

These platforms are still in use but no compiler backend has been implemented yet. Firewall objects for these platforms are imported but cannot be compiled.

| Platform | Supported by FwBuilder | Today (2026) | Why deferred |
|----|----|----|----|
| Cisco ASA | ASA 7.0, 8.0, 8.2, 8.3 | ASA 9.x; Cisco migrating customers to Firepower Threat Defense (FTD) ([Wikipedia](https://en.wikipedia.org/wiki/Cisco_ASA)) | Large version gap; ASA 9.x diverged enough to need a substantially new compiler. |
| Cisco IOS ACL | IOS 12.1, 12.2, 12.3, 12.4 | IOS-XE 17.x LTS, year-based 26.x releases starting 2026 ([Cisco IOS XE 26 release bulletin](https://www.cisco.com/c/en/us/products/collateral/ios-nx-os-software/ios-xe-26/bulletin-c25-2378701.html)) | Classic IOS 12.x is two generations behind IOS-XE; ACL syntax has evolved. |
| Cisco NX-OS ACL | NX-OS 4.2, 5.0--5.2, 6.0--6.1 | NX-OS 10.x ([Cisco Nexus 9000 release notes](https://www.cisco.com/c/en/us/support/switches/nexus-9000-series-switches/products-release-notes-list.html)) | Four major versions behind; the compiler would need substantial rework. |
| ipfilter (ipf) | Solaris, FreeBSD | In FreeBSD base and illumos; removed from Oracle Solaris 11.4 ([Wikipedia](https://en.wikipedia.org/wiki/IPFilter)) | BSD/illumos-only since Solaris dropped it; outside FirewallFabrik's initial focus on Linux host firewalls. |
| ipfw | FreeBSD, macOS | In FreeBSD base; removed from macOS in 10.10 Yosemite (2014) ([Wikipedia](https://en.wikipedia.org/wiki/Ipfirewall)) | BSD-only since Apple dropped it from macOS; outside FirewallFabrik's initial focus on Linux host firewalls. |
| Juniper JunOS | JunOS 11.2 | Junos OS 25.x ([Wikipedia](https://en.wikipedia.org/wiki/Junos_OS)) | Very large version gap; the configuration model has evolved substantially. |
| PF | OpenBSD, FreeBSD | Used by pfSense and OPNsense ([Wikipedia](https://en.wikipedia.org/wiki/PfSense)) | Among the unsupported platforms, the most natural candidate for a future backend. |

### Added in FirewallFabrik

| Platform | Target | Today (2026) | Why added |
|----|----|----|----|
| nftables | Linux (kernel 3.13+) | Default firewall framework on all major Linux distributions ([Linux 3.13 release notes](https://kernelnewbies.org/Linux_3.13)) | Successor to iptables; Firewall Builder never supported it. |

## Key Differences from Firewall Builder

File format  
FirewallFabrik uses YAML (`.fwf`) instead of XML (`.fwb`). The YAML format is human-readable, diff-friendly, and works well with Git.

No RCS  
Version control is handled externally (Git recommended) instead of built-in RCS.

No deleted objects library  
Objects are permanently deleted. Use Git to recover accidentally deleted objects.

No SNMP discovery  
The SNMP-based network discovery feature has been removed. Create objects manually or import from a `.fwb` file.

Policy import of iptables and nftables  
Firewall Builder could parse the output of `iptables-save` and create firewall objects and rule sets from it, with an ANTLR grammar. FirewallFabrik reads `iptables-save`, `ip6tables-save` and `nft -j list ruleset`, from files or over SSH, and maps the rules the way Firewall Builder did (File \> Import Firewall...). The import of Cisco and PF configurations is not available. See [06 - Network Discovery](06%20-%20Network%20Discovery.md#importing-an-existing-firewall-configuration).

ULOG removed, NFLOG supported  
The ULOG logging target was removed from the Linux kernel in 3.17, replaced by NFLOG ([Linux 3.17 release notes](https://kernelnewbies.org/Linux_3.17)). The `use_ULOG` firewall option is no longer part of the FirewallFabrik schema; if your `.fwb` file had it enabled, it is silently migrated to the standard LOG target during import. Both compilers fully support NFLOG: the iptables compiler generates `-j NFLOG` rules with `--nflog-group`, `--nflog-prefix`, `--nflog-range`, and `--nflog-threshold` parameters; the nftables compiler generates `log group N` statements. Enable NFLOG via the "Use NFLOG" option in the firewall settings dialog.

Numeric syslog levels  
The `use_numeric_log_levels` firewall option is honoured by the iptables compiler: when enabled, LOG rules are emitted with `--log-level 5` instead of `--log-level notice`, matching the form every iptables version understands out of the box. The option has no effect on nftables: the nft grammar accepts only the nine level keywords `emerg`, `alert`, `crit`, `err`, `warn`, `notice`, `info`, `debug` and `audit`, so a numeric level is a parse error. Its checkbox is therefore greyed out in the nftables firewall settings dialog.

Legacy and iptables-only options  
The iptables firewall settings dialog exposes advanced options such as logging TCP sequence numbers, logging TCP/IP options, unconditional rule logging, and bridge interface configuration. These are implemented by the iptables compiler. One option, the management SSH rule in the block/stop action (`add_mgmt_ssh_rule_when_stoped`), is not implemented, and its checkbox is disabled. The nftables firewall settings dialog does not show the options that describe an iptables implementation detail with no nftables counterpart at all: loading netfilter kernel modules (`load_modules`), the ipset module toggle (`use_m_set`), and `iptables-restore` activation (`use_iptables_restore`). nft loads the required modules on demand, provides named sets as a native replacement for ipset, and always loads the ruleset in one atomic transaction. Options that do apply to nftables but that the compiler does not use are shown greyed out, with a tooltip stating the reason. A value your `.fwb` file had stored for one of the three hidden options is kept as it is, so switching the firewall back to iptables restores it.

Negated interfaces  
A policy rule that excludes several interfaces matches on every other network device, including the loopback and devices the firewall object does not list. Firewall Builder wrote such a rule for the other interfaces of the firewall object only. Check Deny rules of this kind: they now apply to loopback traffic as well.

Desktop integration  
FirewallFabrik registers `.fwf` and `.fwb` MIME types for file manager integration. See [02 - Installing FirewallFabrik](02%20-%20Installing%20FirewallFabrik.md) for setup instructions.

Compiler parity  
The iptables compiler implements all ~130 rule processors from Firewall Builder, including negation via temporary chains, mangle table support (MARK/CLASSIFY/ROUTE/CONNMARK), address range handling, bridging firewall mode, accounting chains, load balancing (NAT), multiport optimization, and comprehensive validation. The nftables compiler provides equivalent functionality using native nftables features (sets instead of multiport, inline negation, etc.). For standalone firewalls, generated scripts are functionally identical to Firewall Builder output.

nftables support  
FirewallFabrik adds native nftables compilation, which Firewall Builder never had.

Parallel compilation  
FirewallFabrik compiles multiple firewalls concurrently (up to the number of CPU cores). Firewall Builder compiled firewalls one at a time. The CLI compilers (`fwf-ipt`, `fwf-nft`) also accept multiple firewall names and an `--all` flag, loading the database only once.

DiffServ default  
Firewall Builder defaulted to "Use TOS" in the IPService dialog when neither TOS nor DSCP was set. FirewallFabrik defaults to neither selected — the DSCP/TOS code field is disabled until the user explicitly chooses DSCP or TOS, making it clear that the setting has no effect without a code value. When a selection is needed, DSCP is recommended as the modern standard.

IPv4 packet forwarding default  
Firewall Builder defaulted to enabling IPv4 packet forwarding. FirewallFabrik defaults to "No change" (does not modify the kernel setting).

nftables-aware reset  
On RHEL 8+ and modern distributions, `iptables` uses the nftables backend (`iptables-nft`). FirewallFabrik's generated scripts run `nft flush ruleset` before the iptables reset to clear any pre-existing nftables rules that `iptables -F` alone would not remove. This is conditional — on systems where `nft` is not installed, the command is skipped.

No generation timestamp  
Firewall Builder embedded a generation timestamp in every compiled script, which meant that recompiling an unchanged policy always produced a different output file. This broke deterministic builds: checksums changed on every run, `diff` always showed at least one modified line, and CI/CD pipelines could not reliably detect whether the policy had actually changed. FirewallFabrik deliberately omits the generation timestamp so that the same `.fwf` input always produces byte-identical output. If you need to record when a script was deployed, handle this in your deployment process (e.g. Ansible, CI/CD pipeline, or a wrapper script that writes a timestamp to `/etc/fw/deployed-at` on the target host).
