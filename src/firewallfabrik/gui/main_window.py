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

"""Main application window — equivalent to FWWindow in the C++ codebase."""

import contextlib
import importlib.resources
import logging
import os.path
import shutil

# subprocess is only invoked with an absolute pyside6-rcc path resolved
# via shutil.which() or sys.prefix/bin. No user input reaches the call.
import subprocess  # nosec B404
import sys
import traceback
import uuid
from pathlib import Path

import sqlalchemy
import sqlalchemy.exc
from PySide6.QtCore import (
    QByteArray,
    QResource,
    QSettings,
    Qt,
    QTimer,
    QUrl,
    Slot,
)
from PySide6.QtGui import (
    QAction,
    QColor,
    QCursor,
    QDesktopServices,
    QGuiApplication,
    QIcon,
    QKeySequence,
    QPixmap,
)
from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QFileDialog,
    QLabel,
    QMainWindow,
    QMenu,
    QMenuBar,
    QMessageBox,
    QSplitter,
    QToolBar,
    QTreeWidgetItem,
    QVBoxLayout,
)

from firewallfabrik import __version__
from firewallfabrik.core import DatabaseManager, duplicate_object_name
from firewallfabrik.core._util import escape_obj_name
from firewallfabrik.core.objects import (
    Address,
    Firewall,
    FWObjectDatabase,
    Group,
    Host,
    Interface,
    Interval,
    Library,
    Rule,
    RuleSet,
    Service,
    group_membership,
    rule_elements,
)
from firewallfabrik.gui.about_dialog import AboutDialog
from firewallfabrik.gui.clipboard_router import ClipboardRouter
from firewallfabrik.gui.debug_dialog import DebugDialog
from firewallfabrik.gui.editor_manager import EditorManager, EditorManagerUI
from firewallfabrik.gui.file_properties_dialog import FilePropertiesDialog
from firewallfabrik.gui.find_panel import FindPanel
from firewallfabrik.gui.find_where_used_panel import (
    FindWhereUsedPanel,
    find_group_references,
    find_rule_references,
)
from firewallfabrik.gui.inspect_dialog import InspectDialog
from firewallfabrik.gui.library_export import export_libraries, import_library
from firewallfabrik.gui.object_tree import (
    ICON_MAP,
    ObjectTree,
    create_library_folder_structure,
)
from firewallfabrik.gui.object_tree_data import (
    LOCKABLE_TYPES,
    SYSTEM_GROUP_PATHS,
    find_group_by_path,
)
from firewallfabrik.gui.policy_view_bridge import PolicyViewBridge
from firewallfabrik.gui.preferences_dialog import PreferencesDialog
from firewallfabrik.gui.rule_set_window_manager import RuleSetWindowManager
from firewallfabrik.gui.ui_loader import FWFUiLoader
from firewallfabrik.gui.update_library_preview_dialog import (
    UpdateLibraryPreviewDialog,
)
from firewallfabrik.gui.window_registry import WindowRegistry

logger = logging.getLogger(__name__)

_DEFAULT_WIDTH = 1024
_DEFAULT_HEIGHT = 768

# Menu entries for the "New Object" popup (toolbar / Object menu / Ctrl+N).
# Order matches fwbuilder's buildNewObjectMenu() exactly:
#   1. Library
#   2. getObjectTypes()  — devices first, then addresses, then groups
#   3. getServiceTypes() — individual services, then ServiceGroup last
#   4. Interval
_NEW_OBJECT_MENU_ENTRIES = (
    ('Library', 'New Library'),
    None,  # separator
    # -- getObjectTypes() --
    ('Firewall', 'New Firewall'),
    ('Cluster', 'New Cluster'),
    ('Host', 'New Host'),
    ('Network', 'New Network'),
    ('NetworkIPv6', 'New Network IPv6'),
    ('IPv4', 'New Address'),
    ('IPv6', 'New Address IPv6'),
    ('DNSName', 'New DNS Name'),
    ('AddressTable', 'New Address Table'),
    ('AddressRange', 'New Address Range'),
    ('ObjectGroup', 'New Object Group'),
    ('DynamicGroup', 'New Dynamic Group'),
    None,  # separator
    # -- getServiceTypes() --
    ('CustomService', 'New Custom Service'),
    ('IPService', 'New IP Service'),
    ('ICMPService', 'New ICMP Service'),
    ('ICMP6Service', 'New ICMP6 Service'),
    ('TCPService', 'New TCP Service'),
    ('UDPService', 'New UDP Service'),
    ('TagService', 'New TagService'),
    ('UserService', 'New User Service'),
    ('ServiceGroup', 'New Service Group'),
    None,  # separator
    ('Interval', 'New Time Interval'),
)


FILE_FILTERS = 'FirewallFabrik Files *.fwf (*.fwf);;Firewall Builder Files *.fwb (*.fwb);;All Files (*)'
_MAX_RECENT_FILES = 20


def _compute_recent_display_paths(files: list[str]) -> list[str]:
    """Strip the common parent-path prefix from a list of recent file paths.

    Returns a list parallel to *files*. With a single (or no) entry only
    the basename is shown. The full path stays available in each menu
    entry's tooltip.
    """
    if not files:
        return []
    if len(files) == 1:
        return [Path(files[0]).name]
    try:
        common = os.path.commonpath(files)
    except ValueError:
        # Mixed absolute/relative roots, fall back to full paths.
        return list(files)
    if not common or common == os.sep:
        # Stripping just "/" would leave a misleading relative-looking
        # path; show the full path instead.
        return list(files)
    return [f[len(common) + 1 :] for f in files]


def _build_library_path_map(session, library):
    """Build a ``{tree_path: UUID}`` map for every object in *library*.

    The paths use the same format as the YAML reader's ``ref_index`` so
    that old UUIDs can be matched to new ones by path after a re-import.
    """
    lib_path = f'Library:{escape_obj_name(library.name)}'
    path_map = {}

    # 1. Groups (hierarchical via parent_group_id).
    all_groups = (
        session.scalars(
            sqlalchemy.select(Group).where(Group.library_id == library.id),
        )
        .unique()
        .all()
    )
    group_by_id = {g.id: g for g in all_groups}
    group_paths = {}

    def _group_path(g):
        if g.id in group_paths:
            return group_paths[g.id]
        if g.parent_group_id is None or g.parent_group_id not in group_by_id:
            p = f'{lib_path}/{g.type}:{escape_obj_name(g.name)}'
        else:
            parent_p = _group_path(group_by_id[g.parent_group_id])
            p = f'{parent_p}/{g.type}:{escape_obj_name(g.name)}'
        group_paths[g.id] = p
        path_map[p] = g.id
        return p

    for g in all_groups:
        _group_path(g)

    # 2. Services.
    for svc in session.scalars(
        sqlalchemy.select(Service).where(Service.library_id == library.id),
    ).all():
        parent = group_paths.get(svc.group_id, lib_path)
        path_map[f'{parent}/{svc.type}:{escape_obj_name(svc.name)}'] = svc.id

    # 3. Addresses (library-owned; interface-owned handled under devices).
    for addr in session.scalars(
        sqlalchemy.select(Address).where(Address.library_id == library.id),
    ).all():
        parent = group_paths.get(addr.group_id, lib_path)
        path_map[f'{parent}/{addr.type}:{escape_obj_name(addr.name)}'] = addr.id

    # 4. Intervals.
    for itv in session.scalars(
        sqlalchemy.select(Interval).where(Interval.library_id == library.id),
    ).all():
        parent = group_paths.get(itv.group_id, lib_path)
        path_map[f'{parent}/Interval:{escape_obj_name(itv.name)}'] = itv.id

    # 5. Devices + interfaces + interface addresses.
    for dev in (
        session.scalars(
            sqlalchemy.select(Host).where(Host.library_id == library.id),
        )
        .unique()
        .all()
    ):
        parent = group_paths.get(dev.group_id, lib_path)
        dev_path = f'{parent}/{dev.type}:{escape_obj_name(dev.name)}'
        path_map[dev_path] = dev.id

        def _walk_ifaces(ifaces, parent_iface_path):
            for iface in ifaces:
                iface_path = (
                    f'{parent_iface_path}/Interface:{escape_obj_name(iface.name)}'
                )
                path_map[iface_path] = iface.id
                for addr in iface.addresses:
                    path_map[
                        f'{iface_path}/{addr.type}:{escape_obj_name(addr.name)}'
                    ] = addr.id
                _walk_ifaces(iface.sub_interfaces, iface_path)

        _walk_ifaces(dev.interfaces, dev_path)

    # 6. Interfaces filed in the library itself, such as the Standard
    # library's "Dummy" interface.  Without a path the update deletes it and
    # inserts it again under a new id, and a rule naming it loses it.
    for iface in session.scalars(
        sqlalchemy.select(Interface).where(
            Interface.library_id == library.id,
            Interface.device_id.is_(None),
            Interface.parent_interface_id.is_(None),
        ),
    ).all():
        path_map[f'{lib_path}/Interface:{escape_obj_name(iface.name)}'] = iface.id

    return path_map


def _identity_key(obj):
    """Return a hashable identity key for *obj* based on its semantic content.

    Two objects with the same identity key represent "the same thing"
    even if they have different names.  Returns *None* when no
    meaningful key can be derived (Groups, Interfaces, …).
    """
    obj_type = getattr(obj, 'type', None)

    # TCP / UDP: type + destination port range + source port range
    if obj_type in ('TCPService', 'UDPService'):
        return (
            obj_type,
            getattr(obj, 'dst_range_start', None),
            getattr(obj, 'dst_range_end', None),
            getattr(obj, 'src_range_start', None),
            getattr(obj, 'src_range_end', None),
        )

    # ICMP / ICMP6: type + codes
    if obj_type in ('ICMPService', 'ICMP6Service'):
        codes = getattr(obj, 'codes', None)
        return (obj_type, repr(codes) if codes else None)

    # IP protocol service: type + protocol number/name
    if obj_type == 'IPService':
        return (obj_type, getattr(obj, 'protocol', None))

    # IPv4 / IPv6 / Network / NetworkIPv6: type + address + netmask
    if obj_type in ('IPv4', 'IPv6', 'Network', 'NetworkIPv6'):
        mask = getattr(obj, 'inet_addr_mask', None) or {}
        return (obj_type, mask.get('address'), mask.get('netmask'))

    # AddressRange: type + start + end
    if obj_type == 'AddressRange':
        start = getattr(obj, 'start_address', None) or {}
        end = getattr(obj, 'end_address', None) or {}
        return (obj_type, start.get('address'), end.get('address'))

    # CustomService: type + code_*  (platform-specific)
    if obj_type == 'CustomService':
        data = getattr(obj, 'data', None) or {}
        return (obj_type, repr(sorted(data.items())))

    # TagService: type + tagcode
    if obj_type == 'TagService':
        data = getattr(obj, 'data', None) or {}
        return (obj_type, data.get('tagcode'))

    # No meaningful content key for groups, devices, intervals, etc.
    return None


def _levenshtein(a, b):
    """Return the Levenshtein edit distance between strings *a* and *b*.

    Uses the standard dynamic-programming algorithm with O(min(m, n))
    space.  Both strings are compared case-insensitively.
    """
    a = a.lower()
    b = b.lower()
    if len(a) < len(b):
        a, b = b, a  # ensure a is the longer one
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1] + [0] * len(b)
        for j, cb in enumerate(b):
            cost = 0 if ca == cb else 1
            curr[j + 1] = min(
                curr[j] + 1,  # insert
                prev[j + 1] + 1,  # delete
                prev[j] + cost,  # substitute
            )
        prev = curr
    return prev[-1]


def _best_name_match(ref_name, candidates):
    """Return the candidate whose name is most similar to *ref_name*.

    *candidates* is a list of objects (each having a ``.name`` attribute).
    Uses Levenshtein distance; ties are broken alphabetically.
    """
    best = None
    best_dist = None
    for cand in candidates:
        dist = _levenshtein(ref_name, cand.name)
        if (
            best_dist is None
            or dist < best_dist
            or (dist == best_dist and cand.name < best.name)
        ):
            best = cand
            best_dist = dist
    return best


def _build_new_obj_map(new_std):
    """Build ``{UUID: transient_object}`` for every object in *new_std*.

    Walks the transient Library object graph produced by the YAML reader
    (groups, services, addresses, intervals, devices + interfaces).
    """
    obj_map = {}
    for grp in new_std.groups:
        obj_map[grp.id] = grp
    for svc in new_std.services:
        obj_map[svc.id] = svc
    for addr in new_std.addresses:
        obj_map[addr.id] = addr
    for itv in new_std.intervals:
        obj_map[itv.id] = itv
    for dev in new_std.devices:
        obj_map[dev.id] = dev
        for iface in dev.interfaces:
            obj_map[iface.id] = iface
            for sub_addr in iface.addresses:
                obj_map[sub_addr.id] = sub_addr
    return obj_map


# Columns to compare per model class.  Skip structural FKs (library_id,
# group_id, id) — they always differ between old and new.
_DIFF_COLUMNS = {
    Address: [
        'name',
        'comment',
        'inet_addr_mask',
        'start_address',
        'end_address',
    ],
    Group: ['name', 'comment'],
    Host: ['name', 'comment', 'options', 'management'],
    Interface: ['name', 'comment', 'data', 'options'],
    Interval: ['name', 'comment', 'data'],
    Service: [
        'name',
        'comment',
        'src_range_start',
        'src_range_end',
        'dst_range_start',
        'dst_range_end',
        'protocol',
        'tcp_flags',
        'tcp_flags_masks',
        'codes',
    ],
}


def _diff_objects(old_obj, new_obj):
    """Return a list of human-readable change descriptions.

    Compares the interesting columns of *old_obj* (a DB-bound instance)
    with *new_obj* (a transient instance from the YAML reader).
    Returns an empty list when the objects are identical.
    """
    diffs = []
    # Determine which column set to use based on old_obj's class.
    cols = None
    for cls, col_list in _DIFF_COLUMNS.items():
        if isinstance(old_obj, cls):
            cols = col_list
            break
    if cols is None:
        return diffs
    for col in cols:
        old_val = getattr(old_obj, col, None)
        new_val = getattr(new_obj, col, None)
        if old_val != new_val:
            diffs.append(f'{col}: {old_val!r} \u2192 {new_val!r}')
    return diffs


def _get_object(session, obj_id):
    """Return the ORM instance for *obj_id*, or *None*."""
    for cls in (Address, Service, Interval, Host, Interface, Group):
        obj = session.get(cls, obj_id)
        if obj is not None:
            return obj
    return None


def _resolve_object_info(session, obj_id):
    """Return ``(name, type)`` for *obj_id* by probing all object tables.

    Returns ``(None, None)`` when the UUID is not found.
    """
    obj = _get_object(session, obj_id)
    if obj is None:
        return None, None
    obj_type = getattr(obj, 'type', None)
    if obj_type is None:
        # Interface and Interval have no polymorphic 'type' column.
        if isinstance(obj, Interface):
            obj_type = 'Interface'
        elif isinstance(obj, Interval):
            obj_type = 'Interval'
    return obj.name, obj_type


def _collect_references(session, obj_id):
    """Collect human-readable reference descriptions for *obj_id*.

    Returns a list of ``(fw_or_group_name, detail_string)`` tuples
    covering both rule-element and group-membership references whose
    *owning* object lives outside the Standard Library.
    """
    refs = []

    for (
        _rule_id,
        slot,
        _rule_set_id,
        rs_type,
        rs_name,
        fw_name,
        _fw_type,
        position,
    ) in find_rule_references(session, obj_id):
        detail = f"{rs_type} '{rs_name}' / Rule #{position} / {slot}"
        refs.append((fw_name, detail))

    for _grp_id, grp_name, grp_type in find_group_references(session, obj_id):
        refs.append((grp_name, grp_type))

    return refs


def _has_user_references(session, obj_id, old_std_ids):
    """Return *True* if *obj_id* is referenced outside the Standard Library.

    A "user reference" is any row in ``rule_elements`` or
    ``group_membership`` that points to *obj_id* from a rule or group
    whose own ID is **not** in *old_std_ids*.
    """
    # Check rule_elements.
    rule_ref = session.execute(
        sqlalchemy.select(rule_elements.c.rule_id)
        .where(rule_elements.c.target_id == obj_id)
        .limit(1),
    ).first()
    if rule_ref is not None:
        return True

    # Check group_membership where the *group* is not itself a
    # Standard Library group.
    grp_rows = session.execute(
        sqlalchemy.select(group_membership.c.group_id).where(
            group_membership.c.member_id == obj_id,
        ),
    ).all()
    return any(grp_id not in old_std_ids for (grp_id,) in grp_rows)


class FWWindow(QMainWindow):
    """Main application window, equivalent to FWWindow in the C++ codebase."""

    def __init__(self):
        super().__init__()

        ui_path = Path(__file__).resolve().parent / 'ui'
        self._register_resources(ui_path)

        ui_path = ui_path / 'FWBMainWindow_q.ui'
        loader = FWFUiLoader(self)
        loader.load(str(ui_path))

        # PySide6 does not hold strong Python references to QObjects
        # created by QUiLoader.  Opening a menu or tool bar can drop the
        # existing wrappers and destroy the underlying C++ objects, even
        # though Python attributes (e.g. ``self.ruleColorMenu``) still
        # point at them - subsequent access then raises "Internal C++
        # object already deleted", which PySide6 silently swallows in
        # ``@Slot`` handlers.  Pinning the wrappers once here keeps them
        # alive for the lifetime of the window.
        self._pinned_ui_menus = self.findChildren(QMenu)
        self._pinned_ui_menubars = self.findChildren(QMenuBar)
        self._pinned_ui_toolbars = self.findChildren(QToolBar)
        self._pinned_ui_actions = self.findChildren(QAction)

        self._closing = False
        self._current_file = None
        self._display_file = None
        self._db_manager = DatabaseManager()

        self.setWindowTitle(f'FirewallFabrik {__version__}')
        self.newObjectAction.setEnabled(False)

        # Attach a menu to the "New Object" action so the toolbar button
        # shows a dropdown arrow (matching fwbuilder).  The menu is
        # populated dynamically via aboutToShow.
        self._new_object_menu = QMenu(self)
        self._new_object_menu.aboutToShow.connect(self._populate_new_object_menu)
        self.newObjectAction.setMenu(self._new_object_menu)

        # Shared clipboard for tree and policy views (shared across windows).
        self._clipboard_store = WindowRegistry.instance().shared_clipboard

        # Object tree + splitter layout
        self._object_tree = ObjectTree(clipboard_store=self._clipboard_store)
        self._splitter = QSplitter(Qt.Orientation.Horizontal)
        self.gridLayout_4.removeWidget(self.m_space)
        self._splitter.addWidget(self._object_tree)
        self._splitter.addWidget(self.m_space)
        self._splitter.setSizes([250, 800])
        self.gridLayout_4.addWidget(self._splitter, 0, 0)

        # Bridge for PolicyView → main window calls.
        self._policy_view_bridge = PolicyViewBridge(
            compile_single_rule=self.compile_single_rule,
            open_action_editor=self.open_action_editor,
            open_comment_editor=self.open_comment_editor,
            open_direction_editor=self.open_direction_editor,
            open_metric_editor=self.open_metric_editor,
            open_object_editor=self._open_object_editor,
            open_rule_options=self.open_rule_options,
            reveal_in_tree=self._object_tree.select_object,
            show_any_editor=self.show_any_editor,
            show_where_used=self.show_where_used,
        )

        # Create RuleSetWindowManager — handles MDI sub-window lifecycle.
        self._rs_mgr = RuleSetWindowManager(
            self._db_manager,
            self.m_space,
            self._object_tree,
            self.menuWindow,
            clipboard_store=self._clipboard_store,
            policy_view_bridge=self._policy_view_bridge,
            parent=self,
        )
        self._rs_mgr.firewall_modified.connect(self._on_firewall_modified)
        self._object_tree.rule_set_activated.connect(self._rs_mgr.open_rule_set)
        self._object_tree.object_activated.connect(self._open_object_editor)
        # Use a queued connection so tree_changed.emit() returns
        # immediately without calling _on_tree_changed synchronously.
        # This lets the emitting handler finish and release all local
        # QTreeWidgetItem references before populate() → clear()
        # destroys the items (avoiding a Shiboken setParent segfault).
        self._object_tree.tree_changed.connect(
            self._on_tree_changed, Qt.ConnectionType.QueuedConnection
        )
        # Rules pasted from another file bring the objects they name along.
        self._rs_mgr.objects_added.connect(
            self._on_tree_changed, Qt.ConnectionType.QueuedConnection
        )
        self._object_tree.find_requested.connect(self._on_find_from_tree)
        self._object_tree.where_used_requested.connect(self._on_where_used_from_tree)
        self._object_tree.compile_requested.connect(self.compile)
        self._object_tree.install_requested.connect(self.install)
        self._object_tree._tree.itemSelectionChanged.connect(
            self._update_lock_actions,
        )
        self._object_tree.set_db_manager(self._db_manager)

        # Clipboard routing (copy/cut/paste/delete based on focus).
        self._clipboard = ClipboardRouter(
            self._object_tree,
            self._rs_mgr.active_policy_view,
            parent_window=self,
        )
        QApplication.instance().focusChanged.connect(self._clipboard.on_focus_changed)

        editor_map = {
            'AddressRange': self.w_AddressRangeDialog,
            'AddressTable': self.w_AddressTableDialog,
            'AttachedNetworks': self.w_AttachedNetworksDialog,
            'Cluster': self.w_ClusterDialog,
            'CustomService': self.w_CustomServiceDialog,
            'DNSName': self.w_DNSNameDialog,
            'DynamicGroup': self.w_DynamicGroupDialog,
            'FailoverClusterGroup': self.w_FailoverClusterGroupDialog,
            'Firewall': self.w_FirewallDialog,
            'Host': self.w_HostDialog,
            'ICMP6Service': self.w_ICMP6ServiceDialog,
            'ICMPService': self.w_ICMPServiceDialog,
            'IPService': self.w_IPServiceDialog,
            'IPv4': self.w_IPv4Dialog,
            'IPv6': self.w_IPv6Dialog,
            'Interface': self.w_InterfaceDialog,
            'Interval': self.w_TimeDialog,
            'IntervalGroup': self.w_IntervalGroupDialog,
            'Library': self.w_LibraryDialog,
            'NAT': self.w_NATDialog,
            'Network': self.w_NetworkDialog,
            'NetworkIPv6': self.w_NetworkDialogIPv6,
            'ObjectGroup': self.w_ObjectGroupDialog,
            'PhysAddress': self.w_PhysicalAddressDialog,
            'Policy': self.w_PolicyDialog,
            'Routing': self.w_RoutingDialog,
            'ServiceGroup': self.w_ServiceGroupDialog,
            'StateSyncClusterGroup': self.w_StateSyncClusterGroupDialog,
            'TCPService': self.w_TCPServiceDialog,
            'TagService': self.w_TagServiceDialog,
            'UDPService': self.w_UDPServiceDialog,
            'UserService': self.w_UserDialog,
        }

        # Blank-dialog label for "Any" object messages.
        blank_label = QLabel(self.w_BlankDialog)
        blank_label.setWordWrap(True)
        blank_label.setAlignment(
            Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignLeft,
        )
        blank_label.setContentsMargins(10, 10, 10, 10)
        QVBoxLayout(self.w_BlankDialog).addWidget(blank_label)

        # Create EditorManager — handles editor open/save/close lifecycle.
        ui_refs = EditorManagerUI(
            actions_dialog=self.w_ActionsDialog,
            blank_dialog=self.w_BlankDialog,
            comment_panel=self.w_CommentEditorPanel,
            dock=self.editorDockWidget,
            editor_action=self.actionEditor_panel,
            get_display_file=lambda: (
                getattr(self, '_display_file', None) or self._current_file
            ),
            icon=self.objectTypeIcon,
            metric_editor=self.w_MetricEditorPanel,
            nat_rule_options=self.w_NATRuleOptionsDialog,
            routing_rule_options=self.w_RoutingRuleOptionsDialog,
            rule_options=self.w_RuleOptionsDialog,
            stack=self.objectEditorStack,
            tab_widget=self.editorPanelTabWidget,
        )
        self._editor_mgr = EditorManager(
            self._db_manager,
            editor_map,
            ui_refs,
            blank_label,
            parent=self,
        )
        self._editor_mgr.connect_dialogs()
        self._editor_mgr.membership_saved.connect(self._object_tree.update_item)
        self._editor_mgr.membership_saved.connect(self._rs_mgr.refresh_group_tooltips)
        self._editor_mgr.tree_item_changed.connect(self._object_tree.update_item)
        self._editor_mgr.object_saved.connect(self._on_editor_object_saved)
        self._editor_mgr.mdi_titles_changed.connect(self._rs_mgr.update_titles)
        self._editor_mgr.editor_opened.connect(
            lambda obj, t: self._rs_mgr.ensure_parent_rule_set_open(obj, t),
        )

        # Connect "Create new object and add to group" from group dialogs.
        from firewallfabrik.gui.dynamic_group_dialog import DynamicGroupDialog
        from firewallfabrik.gui.group_dialog import GroupObjectDialog

        for widget in set(editor_map.values()):
            if isinstance(widget, DynamicGroupDialog):
                widget.navigate_to_object.connect(self._open_object_editor)
            if isinstance(widget, GroupObjectDialog):
                widget.member_create_requested.connect(self._on_create_group_member)

        # Find panel — embedded in the "Find" tab of the editor dock.
        self._find_panel = FindPanel()
        self._find_panel.set_tree(self._object_tree._tree)
        self._find_panel.set_db_manager(self._db_manager)
        self._find_panel.set_reload_callback(self._rs_mgr.reload_views)
        self._find_panel.set_open_rule_set_ids_callback(
            self._rs_mgr.get_active_firewall_rule_set_ids
        )
        self.find_panel.layout().addWidget(self._find_panel)
        self._find_panel.object_found.connect(self._open_object_editor)
        self._find_panel.navigate_to_rule.connect(self._rs_mgr.navigate_to_rule_match)
        self.findAction.triggered.connect(self._show_find_panel)
        # Drop cached tree-item references before every tree rebuild, so no
        # panel holds a wrapper that outlives clear() and double-frees it.
        self._object_tree.about_to_repopulate.connect(self._find_panel.reset)

        # Where Used panel — embedded in the "Where Used" tab.
        self._where_used_panel = FindWhereUsedPanel()
        self._where_used_panel.set_tree(self._object_tree._tree)
        self._where_used_panel.set_db_manager(self._db_manager)
        self.where_used_panel.layout().addWidget(self._where_used_panel)
        self._where_used_panel.object_found.connect(self._open_object_editor)
        self._where_used_panel.navigate_to_rule.connect(
            self._rs_mgr.navigate_to_rule_match
        )

        # Undo / redo actions in the Edit menu.
        self._undo_action = QAction('&Undo', self)
        self._undo_action.setShortcut(QKeySequence('Ctrl+Z'))
        self._undo_action.setEnabled(False)
        self._undo_action.triggered.connect(self._do_undo)
        self._redo_action = QAction('&Redo', self)
        self._redo_action.setShortcut(QKeySequence('Ctrl+Y'))
        self._redo_action.setEnabled(False)
        self._redo_action.triggered.connect(self._do_redo)
        first_action = self.editMenu.actions()[0] if self.editMenu.actions() else None
        self.editMenu.insertAction(first_action, self._undo_action)
        self.editMenu.insertAction(first_action, self._redo_action)
        # Register on the main window so shortcuts work regardless of focus.
        self.addAction(self._undo_action)
        self.addAction(self._redo_action)

        self._apply_theme_icons()

        # Clipboard and delete actions — route based on focus.
        # NOTE: editCopyAction, editCutAction, editPasteAction, and
        # editDeleteAction are already connected to their slots via the
        # .ui file's <connections> section.  Do NOT add .connect() calls
        # here — that would fire each slot twice per keypress.
        self.editDeleteAction.setShortcut(QKeySequence.StandardKey.Delete)

        # Output pane: custom context menu with visible Ctrl+C shortcut.
        self.output_box.setContextMenuPolicy(
            Qt.ContextMenuPolicy.CustomContextMenu,
        )
        self.output_box.customContextMenuRequested.connect(
            self._show_output_context_menu,
        )

        # History list and callback.
        self.undoView.currentRowChanged.connect(self._on_undo_list_clicked)
        self._db_manager.on_history_changed = self._on_history_changed

        self._prepare_recent_menu()
        self.menuWindow.aboutToShow.connect(self._rs_mgr.prepare_windows_menu)
        self._restore_view_state()
        self._start_maximized = False
        self._restore_geometry()

        # Connect *after* restoring state so that restoreState() toggling
        # dock visibility during init doesn't overwrite saved settings.
        self.editorDockWidget.visibilityChanged.connect(
            self._on_editor_visibility_changed
        )
        self.undoDockWidget.visibilityChanged.connect(self._on_undo_visibility_changed)

        # Hide panels until a file is loaded — block signals so the
        # visibility-changed slots don't overwrite saved QSettings.
        self.editorDockWidget.blockSignals(True)
        self.undoDockWidget.blockSignals(True)
        self._apply_no_file_state()
        self.editorDockWidget.blockSignals(False)
        self.undoDockWidget.blockSignals(False)

        WindowRegistry.instance().register(self)

        # Apply saved appearance preferences (fonts, toolbar style).
        self._apply_appearance_settings()

    def showEvent(self, event):
        super().showEvent(event)
        if self._start_maximized:
            self._start_maximized = False
            # Defer maximize so Wayland has finished mapping the window.
            QTimer.singleShot(0, self.showMaximized)

    def closeEvent(self, event):
        if not self._save_if_modified():
            event.ignore()
            return
        # Save tree state for the current file before closing.
        display = getattr(self, '_display_file', None)
        if display:
            self._object_tree.save_tree_state(str(display))
            self._rs_mgr.save_state()
        self._closing = True

        # Disconnect this window's clipboard router from the global
        # focusChanged signal so it doesn't fire after destruction.
        with contextlib.suppress(RuntimeError):
            QApplication.instance().focusChanged.disconnect(
                self._clipboard.on_focus_changed,
            )

        WindowRegistry.instance().unregister(self)

        settings = QSettings()
        # Capture dock visibility *before* saveState() / destruction can
        # change it.  These explicit keys are what _restore_view_state()
        # reads after restoreState().  Only save when a file was loaded;
        # otherwise the hidden-by-default state would overwrite the
        # user's saved preferences.
        if self._current_file is not None:
            settings.setValue('View/EditorPanel', self.editorDockWidget.isVisible())
            settings.setValue('View/UndoStack', self.undoDockWidget.isVisible())
        # Save normal (non-maximized) geometry so restore works both ways.
        if not self.isMaximized():
            settings.setValue('Window/geometry', self.saveGeometry())
        settings.setValue('Window/maximized', self.isMaximized())
        settings.setValue('Window/state', self.saveState())
        settings.setValue('Window/splitter', self._splitter.saveState())
        super().closeEvent(event)

    def _restore_geometry(self):
        """Restore saved window geometry, falling back to centered default."""
        settings = QSettings()
        geometry = settings.value('Window/geometry', type=QByteArray)
        if geometry and self.restoreGeometry(geometry):
            # Verify the restored rect overlaps at least one screen.
            rect = self.geometry()
            for screen in QGuiApplication.screens():
                if screen.availableGeometry().intersects(rect):
                    self._start_maximized = settings.value(
                        'Window/maximized',
                        False,
                        type=bool,
                    )
                    return
        self.resize(_DEFAULT_WIDTH, _DEFAULT_HEIGHT)
        screen = QGuiApplication.primaryScreen()
        if screen:
            center = screen.availableGeometry().center()
            frame = self.frameGeometry()
            frame.moveCenter(center)
            self.move(frame.topLeft())
        self._start_maximized = settings.value('Window/maximized', False, type=bool)

    @staticmethod
    def _find_pyside6_rcc():
        """Locate the pyside6-rcc binary.

        Checks PATH first, then falls back to the bin/ directory next to the
        running Python interpreter (covers ``uv tool install`` and other
        isolated virtual-environment setups where entry-point scripts are not
        exposed to the user's PATH).
        """
        path = shutil.which('pyside6-rcc')
        if path:
            return path
        candidate = Path(sys.prefix) / 'bin' / 'pyside6-rcc'
        if candidate.is_file():
            return str(candidate)
        return None

    @staticmethod
    def _register_resources(ui_path):
        """Compile MainRes.qrc to a binary .rcc (if needed) and register it."""
        qrc = ui_path / 'MainRes.qrc'
        rcc = ui_path / 'MainRes.rcc'
        if not rcc.exists() or rcc.stat().st_mtime < qrc.stat().st_mtime:
            rcc_bin = FWWindow._find_pyside6_rcc()
            if rcc_bin is None:
                QMessageBox.critical(
                    None,
                    'FirewallFabrik',
                    QMainWindow.tr(
                        'pyside6-rcc was not found.\n\n'
                        'Install the PySide6 tools package and try again.'
                    ),
                )
                raise SystemExit(1) from None
            try:
                # rcc_bin is resolved via shutil.which() or sys.prefix/bin,
                # qrc/rcc are internal package paths. No user input reaches
                # the subprocess call, shell=False is explicit and correct.
                result = subprocess.run(  # nosec B603
                    [rcc_bin, '--binary', str(qrc), '-o', str(rcc)],
                    capture_output=True,
                    text=True,
                )
            except FileNotFoundError:
                QMessageBox.critical(
                    None,
                    'FirewallFabrik',
                    QMainWindow.tr(
                        'pyside6-rcc was not found.\n\n'
                        'Install the PySide6 tools package and try again.'
                    ),
                )
                raise SystemExit(1) from None
            if result.returncode != 0:
                QMessageBox.critical(
                    None,
                    'FirewallFabrik',
                    QMainWindow.tr('Failed to compile Qt resources.\n\n')
                    + result.stderr.strip(),
                )
                raise SystemExit(1) from None
        QResource.registerResource(str(rcc))

    def _restore_view_state(self):
        """Restore panel visibility and layout from QSettings."""
        settings = QSettings()

        # Restore dock widget / toolbar layout (sizes & positions).
        state = settings.value('Window/state', type=QByteArray)
        if state:
            self.restoreState(state)

        # Restore splitter proportions (object tree vs. MDI area).
        splitter_state = settings.value('Window/splitter', type=QByteArray)
        if splitter_state:
            self._splitter.restoreState(splitter_state)

        tree_visible = settings.value('View/ObjectTree', True, type=bool)
        self._object_tree.setVisible(tree_visible)
        self.actionObject_Tree.setChecked(tree_visible)

        editor_visible = settings.value('View/EditorPanel', True, type=bool)
        self.editorDockWidget.setVisible(editor_visible)
        self.actionEditor_panel.setChecked(editor_visible)

        undo_visible = settings.value('View/UndoStack', False, type=bool)
        self.undoDockWidget.setVisible(undo_visible)
        self.actionUndo_view.setChecked(undo_visible)

    def _apply_no_file_state(self):
        """Hide panels and disable file-dependent actions when no database file is loaded."""
        self._object_tree.setVisible(False)
        self.editorDockWidget.setVisible(False)
        self.undoDockWidget.setVisible(False)
        self.compileAction.setEnabled(False)
        self.editCopyAction.setEnabled(False)
        self.editCutAction.setEnabled(False)
        self.editDeleteAction.setEnabled(False)
        self.editPasteAction.setEnabled(False)
        self.fileCloseAction.setEnabled(False)
        self.filePropAction.setEnabled(False)
        self.fileReloadAction.setEnabled(False)
        self.fileSaveAction.setEnabled(False)
        self.fileSaveAsAction.setEnabled(False)
        self.findAction.setEnabled(False)
        self.ImportAddressesFromFileAction.setEnabled(False)
        self.inspectAction.setEnabled(False)
        self.installAction.setEnabled(False)
        self.libImportAction.setEnabled(False)
        self.LookupVersionsAction.setEnabled(False)
        self.libExportAction.setEnabled(False)
        self.policyImportAction.setEnabled(False)
        self.ruleColorMenu.setEnabled(False)
        self.toolbarFileSave.setEnabled(False)
        self.UpdateStandardLibraryAction.setEnabled(False)

    _RULE_ACTIONS = (
        'ruleInsertAboveAction',
        'ruleInsertBelowAction',
        'ruleMoveUpAction',
        'ruleMoveDownAction',
        'ruleCopyAction',
        'ruleCutAction',
        'rulePasteAboveAction',
        'rulePasteBelowAction',
        'ruleRemoveAction',
        'ruleDisableAction',
        'ruleEnableAction',
        'ruleNewGroupAction',
    )

    def _populate_color_menu(self):
        """Populate the Rules > Change Color submenu from label settings."""
        from firewallfabrik.gui.label_settings import (
            LABEL_KEYS,
            get_label_color,
            get_label_text,
        )

        self.ruleColorMenu.clear()
        self.ruleColorMenu.addAction('No Color', lambda: self._set_rule_color(''))
        self.ruleColorMenu.addSeparator()
        for key in LABEL_KEYS:
            hex_color = get_label_color(key)
            text = get_label_text(key)
            pixmap = QPixmap(16, 16)
            pixmap.fill(QColor(hex_color))
            self.ruleColorMenu.addAction(
                QIcon(pixmap), text, lambda c=hex_color: self._set_rule_color(c)
            )

    def _set_rule_color(self, hex_color):
        """Set the color label on the selected rule(s)."""
        ctx = self._active_view_and_model()
        if ctx:
            view, model, index = ctx
            for idx in view._selected_rule_indices() or [index]:
                model.set_color(idx, hex_color)

    def _apply_file_loaded_state(self):
        """Restore panel visibility from QSettings after loading a file."""
        for name in self._RULE_ACTIONS:
            getattr(self, name).setEnabled(True)
        self.ruleColorMenu.setEnabled(True)
        self._populate_color_menu()
        settings = QSettings()
        tree_visible = settings.value('View/ObjectTree', True, type=bool)
        self._object_tree.setVisible(tree_visible)
        self.actionObject_Tree.setChecked(tree_visible)
        editor_visible = settings.value('View/EditorPanel', True, type=bool)
        self.editorDockWidget.setVisible(editor_visible)
        self.actionEditor_panel.setChecked(editor_visible)
        self.compileAction.setEnabled(True)
        self.editCopyAction.setEnabled(True)
        self.editCutAction.setEnabled(True)
        self.editDeleteAction.setEnabled(True)
        self.editPasteAction.setEnabled(True)
        self.fileCloseAction.setEnabled(True)
        self.filePropAction.setEnabled(True)
        # Reload is valid as long as any source file is loaded - for an
        # imported .fwb the save target (.fwf) does not yet exist, but
        # the .fwb itself on _display_file can still be re-read.
        self.fileReloadAction.setEnabled(
            (self._display_file or self._current_file) is not None,
        )
        self.fileSaveAction.setEnabled(True)
        self.fileSaveAsAction.setEnabled(True)
        self.findAction.setEnabled(True)
        self.ImportAddressesFromFileAction.setEnabled(True)
        self.inspectAction.setEnabled(True)
        self.installAction.setEnabled(True)
        self.libImportAction.setEnabled(True)
        self.LookupVersionsAction.setEnabled(True)
        self.libExportAction.setEnabled(True)
        self.policyImportAction.setEnabled(True)
        self.toolbarFileSave.setEnabled(True)
        self.UpdateStandardLibraryAction.setEnabled(True)
        undo_visible = settings.value('View/UndoStack', False, type=bool)
        self.undoDockWidget.setVisible(undo_visible)
        self.actionUndo_view.setChecked(undo_visible)

    def _apply_theme_icons(self):
        """Override QRC icons with system theme icons where available.

        Only replaces an action's icon when the theme provides a non-null
        icon, so the .ui file icons serve as automatic fallbacks.
        """
        mapping = {
            '_redo_action': QIcon.ThemeIcon.EditRedo,
            '_undo_action': QIcon.ThemeIcon.EditUndo,
            'backAction': QIcon.ThemeIcon.GoPrevious,
            'editCopyAction': QIcon.ThemeIcon.EditCopy,
            'editCutAction': QIcon.ThemeIcon.EditCut,
            'editDeleteAction': QIcon.ThemeIcon.EditDelete,
            'editPasteAction': QIcon.ThemeIcon.EditPaste,
            'fileCloseAction': QIcon.ThemeIcon.WindowClose,
            'fileExitAction': QIcon.ThemeIcon.ApplicationExit,
            'fileNewAction': QIcon.ThemeIcon.DocumentNew,
            'fileOpenAction': QIcon.ThemeIcon.DocumentOpen,
            'filePrintAction': QIcon.ThemeIcon.DocumentPrint,
            'fileReloadAction': QIcon.ThemeIcon.DocumentRevert,
            'fileSaveAction': QIcon.ThemeIcon.DocumentSave,
            'fileSaveAsAction': QIcon.ThemeIcon.DocumentSaveAs,
            'findAction': QIcon.ThemeIcon.EditFind,
            'forwardAction': QIcon.ThemeIcon.GoNext,
            'helpAboutAction': QIcon.ThemeIcon.HelpAbout,
            'newObjectAction': QIcon.ThemeIcon.ListAdd,
            'toolbarFileNew': QIcon.ThemeIcon.DocumentNew,
            'toolbarFileOpen': QIcon.ThemeIcon.DocumentOpen,
            'toolbarFileSave': QIcon.ThemeIcon.DocumentSave,
        }
        for attr, theme_icon in mapping.items():
            action = getattr(self, attr, None)
            if action is None:
                continue
            icon = QIcon.fromTheme(theme_icon)
            if not icon.isNull():
                action.setIcon(icon)

    def _save_if_modified(self):
        """Prompt the user to save unsaved changes.

        Returns ``True`` if the caller may proceed (saved or discarded),
        ``False`` if the user chose Cancel.
        """
        self._flush_editor_changes()
        if not self._db_manager.is_dirty:
            return True
        display = getattr(self, '_display_file', None) or self._current_file
        name = str(display) if display else 'Untitled'
        box = QMessageBox(self)
        box.setIcon(QMessageBox.Icon.Information)
        box.setWindowTitle('FirewallFabrik')
        box.setText(
            self.tr(
                f'Some objects have been modified but not saved.\n'
                f'Do you want to save {name} changes now?'
            )
        )
        save_btn = box.addButton(self.tr('&Save'), QMessageBox.ButtonRole.AcceptRole)
        box.addButton(self.tr('&Discard'), QMessageBox.ButtonRole.DestructiveRole)
        box.addButton(self.tr('&Cancel'), QMessageBox.ButtonRole.RejectRole)
        box.setDefaultButton(save_btn)
        box.exec()
        clicked = box.clickedButton()
        if clicked is save_btn:
            self.fileSave()
            return True
        return box.buttonRole(clicked) == QMessageBox.ButtonRole.DestructiveRole

    def _update_title(self):
        display = getattr(self, '_display_file', None) or self._current_file
        dirty = '*' if self._db_manager.is_dirty else ''
        if display:
            self.setWindowTitle(
                f'{dirty}{display.name} - FirewallFabrik {__version__}',
            )
        else:
            self.setWindowTitle(f'FirewallFabrik {__version__}')

    @Slot()
    def fileNew(self):
        """Create a new object file (mirrors fwbuilder ProjectPanel::fileNew()).

        If the current window already has a file loaded, the new file is
        created in a brand-new FWWindow.  Otherwise it is loaded in place.
        """
        if self._current_file is not None or self._display_file is not None:
            # Current window has a file — open a new window.
            win = FWWindow()
            win.show()
            win._do_file_new()
        else:
            self._do_file_new()

    def _do_file_new(self):
        """Internal: create a new object file in *this* window."""
        if not self._save_if_modified():
            return

        # Show save dialog to choose filename.
        fd = QFileDialog(self)
        fd.setFileMode(QFileDialog.FileMode.AnyFile)
        fd.setDefaultSuffix('fwf')
        fd.setNameFilter(FILE_FILTERS)
        fd.setWindowTitle(self.tr('Create New File'))
        fd.setAcceptMode(QFileDialog.AcceptMode.AcceptSave)
        if not fd.exec():
            return

        file_path = Path(fd.selectedFiles()[0]).resolve()
        if file_path.suffix == '':
            file_path = file_path.with_suffix('.fwf')

        # Save tree state for the current file before closing.
        display = getattr(self, '_display_file', None)
        if display:
            self._object_tree.save_tree_state(str(display))
            self._rs_mgr.save_state()

        # Close current state (mirrors fileClose but without the save prompt).
        self._close_editor()
        self._rs_mgr.close_all()
        self._object_tree._tree.blockSignals(True)
        self._object_tree._tree.setCurrentItem(None)
        self._object_tree._tree.clear()
        self._object_tree._tree.blockSignals(False)
        self._object_tree._filter.clear()
        self.undoView.clear()

        # Create new database: load the Standard library, then add an
        # empty "User" library (mirrors fwbuilder's loadStandardObjects).
        self._db_manager = DatabaseManager()
        self._db_manager.on_history_changed = self._on_history_changed
        self._editor_mgr.set_db_manager(self._db_manager)
        self._rs_mgr.set_db_manager(self._db_manager)
        std_path = (
            Path(str(importlib.resources.files('firewallfabrik') / 'resources'))
            / 'libraries'
            / 'standard.fwf'
        )
        try:
            self._db_manager._load_yaml(std_path)
        except Exception:
            logger.exception('Failed to load standard library from %s', std_path)
            QMessageBox.critical(
                self,
                'FirewallFabrik',
                self.tr('Failed to load the standard object library.'),
            )
            return
        with self._db_manager.session(description='New file') as session:
            db_obj = session.scalars(
                sqlalchemy.select(FWObjectDatabase),
            ).first()
            user_lib = Library(id=uuid.uuid4(), name='User', database=db_obj)
            session.add(user_lib)
            session.flush()  # ensure user_lib.id is available
            create_library_folder_structure(session, user_lib.id)

        # Save to the chosen path.
        try:
            self._db_manager.save(file_path)
        except Exception:
            logger.exception('Failed to save %s', file_path)
            QMessageBox.critical(
                self,
                'FirewallFabrik',
                self.tr(f"Failed to save '{file_path}'"),
            )
            return

        # Set up UI.
        self._current_file = file_path
        self._display_file = file_path
        self._rs_mgr.set_display_file(file_path)
        self._update_title()
        self._add_to_recent(str(file_path))

        with self._db_manager.session() as session:
            self._object_tree.populate(session, file_key=str(file_path))

        self._object_tree.set_db_manager(self._db_manager)
        self._find_panel.set_db_manager(self._db_manager)
        self._find_panel.set_tree(self._object_tree._tree)
        self._find_panel.set_reload_callback(self._rs_mgr.reload_views)
        self._find_panel.set_open_rule_set_ids_callback(
            self._rs_mgr.get_active_firewall_rule_set_ids,
        )
        self._find_panel.reset()
        self._where_used_panel.set_db_manager(self._db_manager)
        self._where_used_panel.set_tree(self._object_tree._tree)
        self._where_used_panel.reset()

        self.newObjectAction.setEnabled(True)
        self._apply_file_loaded_state()
        self._object_tree.focus_filter()

    @Slot()
    def fileOpen(self):
        file_name, _ = QFileDialog.getOpenFileName(
            self,
            self.tr('Open File'),
            '',
            FILE_FILTERS,
        )
        if not file_name:
            return
        file_path = Path(file_name).resolve()

        # If the file is already open in another window, activate it.
        existing = WindowRegistry.instance().already_opened(file_path)
        if existing is not None:
            existing.activateWindow()
            existing.raise_()
            return

        # If this window has no file loaded, open here.
        if self._current_file is None and self._display_file is None:
            self._load_file(file_path)
        else:
            # Open in a new window.
            win = FWWindow()
            win.show()
            win._load_file(file_path)

    @Slot()
    def fileSave(self):
        if not self._current_file:
            self.fileSaveAs()
            return
        self._flush_editor_changes()
        try:
            self._db_manager.save(self._current_file)
        except Exception:
            logger.exception('Failed to save %s', self._current_file)
            QMessageBox.critical(
                self,
                'FirewallFabrik',
                self.tr(f"Failed to save '{self._current_file}'"),
            )
            return
        if self._display_file != self._current_file:
            self._display_file = self._current_file
            self._rs_mgr.set_display_file(self._current_file)
            self._add_to_recent(str(self._current_file))
        self._update_title()

    @Slot()
    def fileSaveAs(self):
        fd = QFileDialog(self)
        fd.setFileMode(QFileDialog.FileMode.AnyFile)
        fd.setDefaultSuffix('fwf')
        fd.setNameFilter(FILE_FILTERS)
        fd.setWindowTitle(self.tr('Save File As'))
        fd.setAcceptMode(QFileDialog.AcceptMode.AcceptSave)
        if self._current_file:
            fd.setDirectory(str(self._current_file.parent))
            fd.selectFile(self._current_file.name)
        elif self._display_file:
            fd.setDirectory(str(self._display_file.parent))
            fd.selectFile(self._display_file.with_suffix('.fwf').name)
        if not fd.exec():
            return

        file_path = Path(fd.selectedFiles()[0]).resolve()
        if file_path.suffix == '':
            file_path = file_path.with_suffix('.fwf')

        self._flush_editor_changes()
        try:
            self._db_manager.save(file_path)
        except Exception:
            logger.exception('Failed to save %s', file_path)
            QMessageBox.critical(
                self,
                'FirewallFabrik',
                self.tr(f"Failed to save '{file_path}'"),
            )
            return

        self._current_file = file_path
        self._display_file = file_path
        self._rs_mgr.set_display_file(file_path)
        self._update_title()
        self._add_to_recent(str(file_path))
        self.fileReloadAction.setEnabled(True)

    @Slot()
    def fileClose(self):
        if not self._save_if_modified():
            return

        # When other windows are open, close this window entirely.
        if WindowRegistry.instance().window_count() > 1:
            self.close()
            return

        # Last window — revert to no-file state.
        display = getattr(self, '_display_file', None)
        if display:
            self._object_tree.save_tree_state(str(display))
            self._rs_mgr.save_state()
        self._close_editor()
        self._rs_mgr.close_all()
        self._object_tree._tree.blockSignals(True)
        self._object_tree._tree.setCurrentItem(None)
        self._object_tree._tree.clear()
        self._object_tree._tree.blockSignals(False)
        self._object_tree._filter.clear()
        self.undoView.clear()
        self._db_manager = DatabaseManager()
        self._db_manager.on_history_changed = self._on_history_changed
        self._editor_mgr.set_db_manager(self._db_manager)
        self._rs_mgr.set_db_manager(self._db_manager)
        self._current_file = None
        self._display_file = None
        self._rs_mgr.set_display_file(None)
        self._update_title()
        self.newObjectAction.setEnabled(False)
        self._update_undo_actions()
        self._find_panel.set_db_manager(self._db_manager)
        self._find_panel.reset()
        self._where_used_panel.set_db_manager(self._db_manager)
        self._where_used_panel.reset()
        self._object_tree.set_db_manager(self._db_manager)
        self.editorDockWidget.blockSignals(True)
        self.undoDockWidget.blockSignals(True)
        self._apply_no_file_state()
        self.editorDockWidget.blockSignals(False)
        self.undoDockWidget.blockSignals(False)

    @Slot()
    def fileImport(self):
        """Import libraries from a .fwf or .fwb file into the current project."""
        import_library(self, self._db_manager, self._object_tree.reload)

    @Slot()
    def importPolicy(self):
        """Build a firewall from a running ruleset (fwbuilder FWWindow::importPolicy)."""
        from firewallfabrik.gui.import_firewall_wizard import ImportFirewallWizard

        library_id = self._library_for_import()
        if library_id is None:
            QMessageBox.warning(
                self,
                'FirewallFabrik',
                self.tr('There is no library the firewall could be added to.'),
            )
            return
        self._flush_editor_changes()
        wizard = ImportFirewallWizard(self._db_manager, library_id, self)
        wizard.exec()
        if wizard.fw_id is not None:
            self._on_tree_changed(str(wizard.fw_id), 'Firewall')
            self._object_tree.select_object(wizard.fw_id)

    def _library_for_import(self):
        """The library of the tree's selection, or the first writable one."""
        item = self._object_tree._tree.currentItem()
        if item is not None and not self._object_tree._get_library_ro(item):
            library_id = self._object_tree._get_item_library_id(item)
            if library_id is not None:
                return library_id
        with self._db_manager.session() as session:
            libraries = session.scalars(
                sqlalchemy.select(Library).order_by(Library.name)
            ).all()
            for library in libraries:
                if not library.ro and library.name not in (
                    'Standard',
                    'Deleted Objects',
                ):
                    return library.id
        return None

    @Slot()
    def fileExport(self):
        """Export one or more libraries to a standalone .fwf file."""
        export_libraries(self, self._db_manager)

    @Slot()
    def fileReload(self):
        """Re-read the current file from disk, discarding unsaved changes."""
        # Reload operates on the file the user actually opened
        # (``_display_file``).  For imported .fwb files the save target
        # (``_current_file``) is a .fwf that does not yet exist on disk,
        # so we must not key off that.
        source = self._display_file or self._current_file
        if source is None or not source.is_file():
            return
        self._flush_editor_changes()
        if self._db_manager.is_dirty:
            result = QMessageBox.question(
                self,
                'FirewallFabrik',
                self.tr(
                    'The file has been modified.\n'
                    'Do you want to discard your changes and reload from disk?'
                ),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            )
            if result != QMessageBox.StandardButton.Yes:
                return
        # Mark the current db state as "saved" so _load_file's own dirty
        # check (via _save_if_modified) does not prompt again.
        self._db_manager._saved_index = self._db_manager._current_index
        self._load_file(source)

    @Slot()
    def fileExit(self):
        """Prompt to save all windows, then close everything and quit."""
        registry = WindowRegistry.instance()
        # Ask each window to save unsaved changes.  If any cancels, abort.
        for win in registry.all_windows():
            if not win._save_if_modified():
                return
        # Close all windows (closeEvent will unregister each one).
        for win in list(registry.all_windows()):
            win._closing = True
            win.close()

    @Slot()
    def editPrefs(self):
        dlg = PreferencesDialog(self)
        dlg.exec()
        self._apply_appearance_settings()

    def _apply_appearance_settings(self):
        """Apply appearance preferences to the running GUI."""
        settings = QSettings()

        # Object tree: attributes column and tooltips.
        show = settings.value('UI/ShowObjectsAttributesInTree', True, type=bool)
        self._object_tree.set_show_attrs(show)
        tooltips = settings.value('UI/ObjTooltips', True, type=bool)
        self._object_tree.set_tooltips_enabled(tooltips)

        # Tree font.
        tree_font_str = settings.value('UI/Fonts/TreeFont', '', type=str)
        if tree_font_str:
            from PySide6.QtGui import QFont

            font = QFont()
            font.fromString(tree_font_str)
            self._object_tree._tree.setFont(font)

        # Toolbar icon text.
        style = (
            Qt.ToolButtonStyle.ToolButtonTextUnderIcon
            if settings.value('UI/IconWithText', False, type=bool)
            else Qt.ToolButtonStyle.ToolButtonIconOnly
        )
        self.toolBar.setToolButtonStyle(style)

        # Refresh open policy views so direction/action text and
        # comment clipping changes take effect immediately.
        if hasattr(self, '_rs_mgr'):
            self._rs_mgr.reload_views()

    @Slot()
    def help(self):
        QDesktopServices.openUrl(
            QUrl(
                'https://github.com/Linuxfabrik/firewallfabrik/tree/main/docs/user-guide'
            ),
        )

    @Slot()
    def showChangelog(self):
        QDesktopServices.openUrl(
            QUrl(
                'https://github.com/Linuxfabrik/firewallfabrik/blob/main/CHANGELOG.md'
            ),
        )

    # ------------------------------------------------------------------
    # Rules menu slots — delegate to the active PolicyView
    # ------------------------------------------------------------------

    def _active_view_and_model(self):
        """Return (view, model, index) for the active policy view, or None."""
        view = self._rs_mgr.active_policy_view()
        if view is None:
            return None
        model = view.model()
        if model is None:
            return None
        index = view.currentIndex()
        return view, model, index

    @Slot()
    def ruleInsertAbove(self):
        ctx = self._active_view_and_model()
        if ctx:
            view, model, index = ctx
            view._insert_and_scroll(model, index=index, before=True)

    @Slot()
    def ruleInsertBelow(self):
        ctx = self._active_view_and_model()
        if ctx:
            view, model, index = ctx
            view._insert_and_scroll(model, index=index)

    @Slot()
    def ruleMoveUp(self):
        ctx = self._active_view_and_model()
        if ctx:
            view, model, index = ctx
            view._move_and_select(model.move_rule_up(index))

    @Slot()
    def ruleMoveDown(self):
        ctx = self._active_view_and_model()
        if ctx:
            view, model, index = ctx
            view._move_and_select(model.move_rule_down(index))

    @Slot()
    def ruleCopy(self):
        ctx = self._active_view_and_model()
        if ctx:
            view, model, index = ctx
            model.copy_rules(view._selected_rule_indices() or [index])

    @Slot()
    def ruleCut(self):
        ctx = self._active_view_and_model()
        if ctx:
            view, model, index = ctx
            model.cut_rules(view._selected_rule_indices() or [index])

    @Slot()
    def rulePasteAbove(self):
        ctx = self._active_view_and_model()
        if ctx:
            view, model, index = ctx
            view._paste_and_scroll(model, index, before=True)

    @Slot()
    def rulePasteBelow(self):
        ctx = self._active_view_and_model()
        if ctx:
            view, model, index = ctx
            view._paste_and_scroll(model, index)

    @Slot()
    def ruleRemove(self):
        ctx = self._active_view_and_model()
        if ctx:
            view, model, index = ctx
            model.delete_rules(view._selected_rule_indices() or [index])

    @Slot()
    def ruleDisable(self):
        ctx = self._active_view_and_model()
        if ctx:
            _view, model, index = ctx
            model.set_disabled(index, True)

    @Slot()
    def ruleEnable(self):
        ctx = self._active_view_and_model()
        if ctx:
            _view, model, index = ctx
            model.set_disabled(index, False)

    @Slot()
    def ruleNewGroup(self):
        ctx = self._active_view_and_model()
        if ctx:
            view, model, index = ctx
            from PySide6.QtWidgets import QInputDialog

            name, ok = QInputDialog.getText(self, 'New Group', 'Group name:')
            if ok and name:
                selected = view._selected_rule_indices() or [index]
                model.create_group(name, selected)

    @Slot()
    @Slot(list)
    def compile(self, firewall_names=None):
        if not getattr(self, '_display_file', None):
            QMessageBox.warning(
                self,
                'FirewallFabrik',
                self.tr('No file is loaded. Open or create a file first.'),
            )
            return
        if self._db_manager.is_dirty or not self._current_file:
            result = QMessageBox.question(
                self,
                'FirewallFabrik',
                self.tr(
                    'The file must be saved before compiling.\nDo you want to save now?'
                ),
                QMessageBox.StandardButton.Save | QMessageBox.StandardButton.Cancel,
            )
            if result != QMessageBox.StandardButton.Save:
                return
        self.fileSave()
        if not self._current_file:
            return

        from firewallfabrik.gui.compile_dialog import CompileDialog

        dlg = CompileDialog(
            self._db_manager,
            self._current_file,
            parent=self,
            preselect_names=firewall_names or None,
        )
        dlg.exec()

        # Refresh the tree to show updated lastCompiled timestamps.
        file_key = (
            str(self._display_file) if getattr(self, '_display_file', None) else ''
        )
        with self._db_manager.session() as session:
            self._object_tree.populate(session, file_key=file_key)

    @Slot()
    @Slot(list)
    def install(self, firewall_names=None):
        if not getattr(self, '_display_file', None):
            QMessageBox.warning(
                self,
                'FirewallFabrik',
                self.tr('No file is loaded. Open or create a file first.'),
            )
            return
        if self._db_manager.is_dirty or not self._current_file:
            result = QMessageBox.question(
                self,
                'FirewallFabrik',
                self.tr(
                    'The file must be saved before installing.\nDo you want to save now?'
                ),
                QMessageBox.StandardButton.Save | QMessageBox.StandardButton.Cancel,
            )
            if result != QMessageBox.StandardButton.Save:
                return
        self.fileSave()
        if not self._current_file:
            return

        from firewallfabrik.gui.compile_dialog import CompileDialog

        dlg = CompileDialog(
            self._db_manager,
            self._current_file,
            parent=self,
            install_mode=True,
            preselect_names=firewall_names or None,
        )
        dlg.exec()

        # Refresh the tree to show updated lastInstalled timestamps.
        file_key = (
            str(self._display_file) if getattr(self, '_display_file', None) else ''
        )
        with self._db_manager.session() as session:
            self._object_tree.populate(session, file_key=file_key)

    @Slot()
    def inspect(self):
        """Show a dialog listing all rules that reference the currently selected object."""
        if not getattr(self, '_display_file', None):
            return
        items = self._object_tree._tree.selectedItems()
        if not items:
            QMessageBox.information(
                self,
                'Inspect',
                self.tr('Select an object in the tree first.'),
            )
            return
        item = items[0]
        obj_id = item.data(0, Qt.ItemDataRole.UserRole)
        obj_type = item.data(0, Qt.ItemDataRole.UserRole + 1)
        obj_name = item.text(0)
        if not obj_id or not obj_type:
            return
        dlg = InspectDialog(
            self._db_manager,
            obj_id,
            obj_name,
            obj_type,
            parent=self,
        )
        dlg.exec()

    @Slot()
    def toolsLookupVersions(self):
        """Look up and set the version of every firewall (``lookup_versions``)."""
        from firewallfabrik.gui.lookup_versions import lookup_all_versions

        # Pending edits in the panel go in first, and the panel is reopened
        # afterwards so it shows the version that was set.
        self._flush_editor_changes()
        obj_id = self._editor_mgr.current_obj_id
        obj_type = self._editor_mgr.current_obj_type
        self._close_editor()
        lookup_all_versions(self)
        self._refresh_after_history_change(obj_id, obj_type)

    @Slot()
    def toolsUpdateStandardLibrary(self):
        """Replace the Standard Library with the latest bundled version.

        Four-phase algorithm:

        Phase 0 — Parse & Analyse (read-only, no DB changes)
          Build path maps for old and new Standard Library, compute
          remapped / removed+referenced / removed+unreferenced sets.

        Phase 1 — Preview dialog
          Show a tree of upcoming changes so the user can review before
          committing.  Skip the dialog when there are no noteworthy
          changes (pure additions).

        Phase 2 — Migrate removed+referenced objects to User Library
          Objects deleted from the new Standard Library that are still
          referenced by user rules or groups are moved to the User
          library so that references stay valid.

        Phase 3 — Delete old + Insert new Standard Library
          Delete old Standard Library objects (excluding migrated ones),
          insert the new Standard Library, and remap remaining user
          references from old UUIDs to new UUIDs.

        Phase 4 — Refresh UI
          Update ref_index, save undo state, repopulate the object tree
          and show a summary message.
        """
        display = getattr(self, '_display_file', None)
        if display is None:
            QMessageBox.warning(
                self,
                'FirewallFabrik',
                self.tr('No file is loaded. Open or create a file first.'),
            )
            return

        if self._current_file is None:
            # A .fwb file is loaded but has not been saved as .fwf yet.
            QMessageBox.warning(
                self,
                'FirewallFabrik',
                self.tr(
                    'The file must be saved in .fwf format before the '
                    'Standard Library can be updated.\n'
                    'Please use File \u2192 Save As to save as .fwf first.'
                ),
            )
            return

        # ── Parse the bundled Standard Library ────────────────────────
        std_path = (
            Path(str(importlib.resources.files('firewallfabrik') / 'resources'))
            / 'libraries'
            / 'standard.fwf'
        )
        from firewallfabrik.core._yaml_reader import YamlReader

        reader = YamlReader()
        try:
            parse_result = reader.parse(std_path)
        except Exception:
            logger.exception(
                'Failed to parse standard library from %s',
                std_path,
            )
            QMessageBox.critical(
                self,
                'FirewallFabrik',
                self.tr('Failed to parse the standard object library.'),
            )
            return

        new_std = None
        for lib in parse_result.database.libraries:
            if lib.name == 'Standard':
                new_std = lib
                break
        if new_std is None:
            QMessageBox.critical(
                self,
                'FirewallFabrik',
                self.tr(
                    'The bundled standard library file does not contain '
                    'a "Standard" library.'
                ),
            )
            return

        # ── Phase 0: Analyse (read-only) ─────────────────────────────
        session = self._db_manager.create_session()
        try:
            old_std = session.scalars(
                sqlalchemy.select(Library).where(
                    Library.name == 'Standard',
                ),
            ).first()

            if old_std is None:
                session.close()
                QMessageBox.warning(
                    self,
                    'FirewallFabrik',
                    self.tr('No Standard Library found in the current file.'),
                )
                return

            old_std_id = old_std.id
            old_ref_map = _build_library_path_map(session, old_std)

            # Collect every UUID that belongs to the current Standard
            # Library so we can distinguish internal vs. user refs.
            std_device_ids_q = sqlalchemy.select(Host.id).where(
                Host.library_id == old_std_id,
            )
            std_iface_ids_q = sqlalchemy.select(Interface.id).where(
                sqlalchemy.or_(
                    Interface.library_id == old_std_id,
                    Interface.device_id.in_(std_device_ids_q),
                ),
            )

            old_ids = {old_std_id}
            for cls in (Address, Group, Host, Interface, Interval, Service):
                for (oid,) in session.execute(
                    sqlalchemy.select(cls.id).where(
                        cls.library_id == old_std_id,
                    ),
                ):
                    old_ids.add(oid)
            for (oid,) in session.execute(
                sqlalchemy.select(Interface.id).where(
                    Interface.device_id.in_(std_device_ids_q),
                ),
            ):
                old_ids.add(oid)
            for (oid,) in session.execute(
                sqlalchemy.select(Address.id).where(
                    Address.interface_id.in_(std_iface_ids_q),
                ),
            ):
                old_ids.add(oid)

            # Build new Standard Library path map from parse result.
            new_ref_map = {
                path: uid
                for path, uid in parse_result.ref_index.items()
                if path.startswith('Library:Standard/')
            }

            # Classify every old object into one of three buckets.
            # remapped: path in both old and new → {old_uuid: (new_uuid, path)}
            # removed_referenced: path only in old AND has user refs
            # removed_unused: path only in old AND no user refs
            uuid_remap = {}  # {old_uuid: (new_uuid, new_path)}
            removed_referenced = {}  # {old_uuid: path}
            removed_unused = {}  # {old_uuid: path}

            for path, old_uuid in old_ref_map.items():
                new_uuid = new_ref_map.get(path)
                if new_uuid is not None:
                    # Object exists in both — record remap if UUID differs.
                    if new_uuid != old_uuid:
                        uuid_remap[old_uuid] = (new_uuid, path)
                else:
                    # Object removed from new Standard Library.
                    if _has_user_references(session, old_uuid, old_ids):
                        removed_referenced[old_uuid] = path
                    else:
                        removed_unused[old_uuid] = path

            # Fuzzy matching: for objects not matched by path, try to
            # find an equivalent in the new library by content identity
            # (same type + same ports/addresses/protocol).  This catches
            # renames like "smtp" → "SMTP 25" where port 25/tcp is the
            # same but the name changed.  Path-matched new objects are
            # included in the pool because multiple old UUIDs may need
            # to remap to the same new UUID — e.g. user-created "smb"
            # and the original "SMB 445" can both point to the new
            # "SMB 445".
            new_obj_map = _build_new_obj_map(new_std)

            path_matched_new_uuids = {
                new_uuid for new_uuid, _path in uuid_remap.values()
            }
            new_key_index = {}  # {identity_key: [(new_uuid, new_obj, path)]}
            new_uuid_to_path = {uid: p for p, uid in new_ref_map.items()}
            for new_uuid, new_obj in new_obj_map.items():
                key = _identity_key(new_obj)
                if key is not None:
                    new_key_index.setdefault(key, []).append(
                        (new_uuid, new_obj, new_uuid_to_path.get(new_uuid, ''))
                    )

            # Try to match removed objects by content identity.
            # When multiple new candidates share the same key, pick the
            # one whose name is most similar (Levenshtein distance).
            fuzzy_matched = []
            for old_uuid in list(removed_referenced) + list(removed_unused):
                old_obj = _get_object(session, old_uuid)
                if old_obj is None:
                    continue
                key = _identity_key(old_obj)
                if key is None:
                    continue
                candidates = new_key_index.get(key)
                if not candidates:
                    continue
                best = _best_name_match(
                    old_obj.name,
                    [c[1] for c in candidates],
                )
                # Find the full tuple for the winner.
                for new_uuid, new_obj, new_path in candidates:
                    if new_obj is best:
                        uuid_remap[old_uuid] = (new_uuid, new_path)
                        # Only consume candidates that were NOT already
                        # claimed by path matching.  Path-matched objects
                        # stay in the pool so additional old objects can
                        # remap to them (many-old → one-new is valid).
                        if new_uuid not in path_matched_new_uuids:
                            candidates.remove(
                                (new_uuid, new_obj, new_path),
                            )
                        break
                removed_referenced.pop(old_uuid, None)
                removed_unused.pop(old_uuid, None)
                fuzzy_matched.append(old_uuid)

            if fuzzy_matched:
                logger.info(
                    'Fuzzy-matched %d object(s) by content identity',
                    len(fuzzy_matched),
                )

            # Build preview data: collect references for each affected
            # object so the user can see which rules/groups are touched.

            preview_updated = []
            preview_migrated = []
            preview_removed = []

            # Updated objects — only include those that actually changed
            # AND are referenced in user rules/groups.
            for old_uuid, (new_uuid, _path) in uuid_remap.items():
                old_obj = _get_object(session, old_uuid)
                new_obj = new_obj_map.get(new_uuid)
                if old_obj is None or new_obj is None:
                    continue
                diffs = _diff_objects(old_obj, new_obj)
                if not diffs:
                    continue  # UUID changed but content identical — skip
                old_name, old_type = _resolve_object_info(session, old_uuid)
                if old_name is None:
                    continue
                refs = _collect_references(session, old_uuid)
                if refs:
                    diff_summary = '; '.join(diffs)
                    preview_updated.append(
                        (
                            old_name,
                            old_type or '',
                            diff_summary,
                            refs,
                        )
                    )

            # Removed + referenced → will be migrated.
            for old_uuid in removed_referenced:
                name, obj_type = _resolve_object_info(session, old_uuid)
                if name is None:
                    continue
                refs = _collect_references(session, old_uuid)
                preview_migrated.append((name, obj_type or '', refs))

            # Removed + unused → will be deleted.
            for old_uuid in removed_unused:
                name, obj_type = _resolve_object_info(session, old_uuid)
                if name is None:
                    continue
                preview_removed.append((name, obj_type or ''))

            # Scan User library for objects that overlap with the new
            # Standard Library (same content identity).  These are NOT
            # modified — just shown as informational hints.
            # When multiple Standard Library objects share the same
            # identity key, pick the one whose name is most similar
            # to the user's object name.
            preview_duplicates = []
            user_lib = session.scalars(
                sqlalchemy.select(Library).where(Library.name == 'User'),
            ).first()
            if user_lib is not None:
                # Build a full identity-key index for the entire new
                # Standard Library (including path-matched objects).
                # Multiple objects can share the same key.
                full_new_key_index = {}
                for _new_uuid, new_obj in new_obj_map.items():
                    key = _identity_key(new_obj)
                    if key is not None:
                        full_new_key_index.setdefault(key, []).append(
                            new_obj,
                        )
                # Check User library services, addresses, intervals.
                for cls in (Service, Address, Interval):
                    for obj in session.scalars(
                        sqlalchemy.select(cls).where(
                            cls.library_id == user_lib.id,
                        ),
                    ).all():
                        key = _identity_key(obj)
                        if key is None:
                            continue
                        candidates = full_new_key_index.get(key)
                        if not candidates:
                            continue
                        best = _best_name_match(obj.name, candidates)
                        user_name = obj.name
                        user_type = getattr(obj, 'type', None) or (
                            'Interval' if isinstance(obj, Interval) else ''
                        )
                        preview_duplicates.append(
                            (user_name, user_type, best.name),
                        )

        except Exception:
            session.rollback()
            logger.exception('Failed to analyse Standard Library update')
            self._show_traceback_error(
                'Failed to analyse the Standard Library update.',
            )
            return
        finally:
            session.close()

        # ── Phase 1: Preview dialog ──────────────────────────────────
        has_changes = preview_updated or preview_migrated or preview_removed
        if has_changes or preview_duplicates:
            dlg = UpdateLibraryPreviewDialog(
                preview_updated,
                preview_migrated,
                preview_removed,
                preview_duplicates,
                parent=self,
            )
            if dlg.exec() != QDialog.DialogCode.Accepted:
                return
        else:
            answer = QMessageBox.question(
                self,
                'FirewallFabrik',
                self.tr(
                    'Replace the Standard Library with the latest version?\n'
                    'No existing references are affected.'
                ),
            )
            if answer != QMessageBox.StandardButton.Yes:
                return

        self._close_editor()
        self._rs_mgr.close_all()

        # ── Phase 2: Migrate removed+referenced to User Library ──────
        migrated_ids = set()
        session = self._db_manager.create_session()
        try:
            user_lib = session.scalars(
                sqlalchemy.select(Library).where(Library.name == 'User'),
            ).first()
            if user_lib is None:
                logger.warning(
                    'No User library found; skipping migration of %d objects',
                    len(removed_referenced),
                )
            else:
                for old_uuid in removed_referenced:
                    name, obj_type = _resolve_object_info(session, old_uuid)
                    if name is None or obj_type is None:
                        continue

                    folder_path = SYSTEM_GROUP_PATHS.get(obj_type)
                    if folder_path is None:
                        logger.warning(
                            'No User library folder mapping for type %r '
                            '(object %s); skipping migration',
                            obj_type,
                            name,
                        )
                        continue

                    target_group = find_group_by_path(
                        session,
                        user_lib.id,
                        folder_path,
                    )
                    if target_group is None:
                        logger.warning(
                            'User library folder %r not found for %s; '
                            'skipping migration',
                            folder_path,
                            name,
                        )
                        continue

                    # Move the object to the User library by updating
                    # library_id and group_id.  The object keeps its
                    # UUID, so all rule_elements and group_membership
                    # references remain valid automatically.
                    for cls in (Address, Service, Interval, Host, Group):
                        obj = session.get(cls, old_uuid)
                        if obj is not None:
                            obj.library_id = user_lib.id
                            obj.group_id = target_group.id
                            if cls is Group:
                                obj.parent_group_id = target_group.id
                            break

                    # Remove internal Standard Library group_membership
                    # rows that listed this object as a child of a
                    # Standard Library group (the object now lives in
                    # User library).
                    session.execute(
                        group_membership.delete().where(
                            group_membership.c.member_id == old_uuid,
                            group_membership.c.group_id.in_(
                                list(old_ids - {old_uuid}),
                            ),
                        ),
                    )
                    migrated_ids.add(old_uuid)

            session.commit()
        except Exception:
            session.rollback()
            logger.exception(
                'Failed to migrate removed objects to User library',
            )
            self._show_traceback_error(
                'Failed to migrate removed objects to User library.',
            )
            return
        finally:
            session.close()

        # ── Phase 3: Delete old + Insert new Standard Library ────────
        session = self._db_manager.create_session()
        try:
            # Re-query IDs excluding migrated objects.
            delete_ids = old_ids - migrated_ids

            # Subqueries for device-owned children.
            std_device_ids = sqlalchemy.select(Host.id).where(
                Host.library_id == old_std_id,
                Host.id.not_in(migrated_ids) if migrated_ids else sqlalchemy.true(),
            )
            std_iface_ids = sqlalchemy.select(Interface.id).where(
                sqlalchemy.or_(
                    Interface.library_id == old_std_id,
                    Interface.device_id.in_(std_device_ids),
                ),
            )
            std_ruleset_ids = sqlalchemy.select(RuleSet.id).where(
                RuleSet.device_id.in_(std_device_ids),
            )
            std_rule_ids = sqlalchemy.select(Rule.id).where(
                Rule.rule_set_id.in_(std_ruleset_ids),
            )

            # Delete group_membership rows for old Standard Library
            # groups (excluding migrated objects).
            session.execute(
                group_membership.delete().where(
                    group_membership.c.group_id.in_(list(delete_ids)),
                ),
            )

            # Delete children in FK-safe order.
            # 1. rule_elements → rules → rule_sets
            session.execute(
                rule_elements.delete().where(
                    rule_elements.c.rule_id.in_(std_rule_ids),
                ),
            )
            session.execute(
                sqlalchemy.delete(Rule).where(
                    Rule.rule_set_id.in_(std_ruleset_ids),
                ),
            )
            session.execute(
                sqlalchemy.delete(RuleSet).where(
                    RuleSet.device_id.in_(std_device_ids),
                ),
            )
            # 2. addresses
            session.execute(
                sqlalchemy.delete(Address).where(
                    Address.id.in_(list(delete_ids)),
                    Address.library_id == old_std_id,
                ),
            )
            session.execute(
                sqlalchemy.delete(Address).where(
                    Address.interface_id.in_(std_iface_ids),
                ),
            )
            # 3. interfaces
            session.execute(
                sqlalchemy.delete(Interface).where(
                    sqlalchemy.or_(
                        sqlalchemy.and_(
                            Interface.library_id == old_std_id,
                            Interface.id.not_in(list(migrated_ids))
                            if migrated_ids
                            else sqlalchemy.true(),
                        ),
                        Interface.device_id.in_(std_device_ids),
                    ),
                ),
            )
            # 4. services, intervals, devices
            if migrated_ids:
                session.execute(
                    sqlalchemy.delete(Service).where(
                        Service.library_id == old_std_id,
                        Service.id.not_in(list(migrated_ids)),
                    ),
                )
                session.execute(
                    sqlalchemy.delete(Interval).where(
                        Interval.library_id == old_std_id,
                        Interval.id.not_in(list(migrated_ids)),
                    ),
                )
                session.execute(
                    sqlalchemy.delete(Host).where(
                        Host.library_id == old_std_id,
                        Host.id.not_in(list(migrated_ids)),
                    ),
                )
            else:
                session.execute(
                    sqlalchemy.delete(Service).where(
                        Service.library_id == old_std_id,
                    ),
                )
                session.execute(
                    sqlalchemy.delete(Interval).where(
                        Interval.library_id == old_std_id,
                    ),
                )
                session.execute(
                    sqlalchemy.delete(Host).where(
                        Host.library_id == old_std_id,
                    ),
                )
            # 5. groups: clear self-referencing FK, then delete
            if migrated_ids:
                session.execute(
                    sqlalchemy.update(Group)
                    .where(
                        Group.library_id == old_std_id,
                        Group.id.not_in(list(migrated_ids)),
                    )
                    .values(parent_group_id=None),
                )
                session.execute(
                    sqlalchemy.delete(Group).where(
                        Group.library_id == old_std_id,
                        Group.id.not_in(list(migrated_ids)),
                    ),
                )
            else:
                session.execute(
                    sqlalchemy.update(Group)
                    .where(Group.library_id == old_std_id)
                    .values(parent_group_id=None),
                )
                session.execute(
                    sqlalchemy.delete(Group).where(
                        Group.library_id == old_std_id,
                    ),
                )
            # 6. library record
            session.execute(
                sqlalchemy.delete(Library).where(Library.id == old_std_id),
            )

            # Insert the new Standard Library.
            db_obj = session.scalars(
                sqlalchemy.select(FWObjectDatabase),
            ).first()
            new_std.database = db_obj
            session.add(new_std)
            session.flush()

            if parse_result.memberships:
                session.execute(
                    group_membership.insert(),
                    parse_result.memberships,
                )

            # Remap remaining user references (old_uuid → new_uuid).
            for old_uuid, (new_uuid, _path) in uuid_remap.items():
                session.execute(
                    rule_elements.update()
                    .where(rule_elements.c.target_id == old_uuid)
                    .values(target_id=new_uuid),
                )
                session.execute(
                    group_membership.update()
                    .where(group_membership.c.member_id == old_uuid)
                    .values(member_id=new_uuid),
                )

            session.commit()
        except Exception:
            session.rollback()
            logger.exception('Failed to update Standard Library')
            self._show_traceback_error(
                'Failed to update the Standard Library.',
            )
            return
        finally:
            session.close()

        # ── Phase 4: Refresh UI ──────────────────────────────────────
        # Merge ref_index: drop old Standard entries, add new ones,
        # and update paths for migrated objects.
        ref_index = {
            path: uid
            for path, uid in self._db_manager.ref_index.items()
            if not path.startswith('Library:Standard')
        }
        ref_index.update(parse_result.ref_index)

        # Add ref_index entries for migrated objects under User library.
        for old_uuid, old_path in removed_referenced.items():
            if old_uuid in migrated_ids:
                new_path = old_path.replace(
                    'Library:Standard/',
                    'Library:User/',
                    1,
                )
                ref_index[new_path] = old_uuid

        self._db_manager.ref_index = ref_index
        self._db_manager.save_state('Update Standard Library')

        file_key = (
            str(self._display_file) if getattr(self, '_display_file', None) else ''
        )
        with self._db_manager.session() as sess:
            self._object_tree.populate(sess, file_key=file_key)

        # Summary message.
        parts = []
        if uuid_remap:
            parts.append(f'{len(uuid_remap)} object(s) updated')
        if migrated_ids:
            parts.append(
                f'{len(migrated_ids)} object(s) moved to User library',
            )
        if removed_unused:
            parts.append(f'{len(removed_unused)} unused object(s) removed')
        summary = ', '.join(parts) if parts else 'No changes were needed'
        QMessageBox.information(
            self,
            'FirewallFabrik',
            self.tr(f'Standard Library updated successfully.\n{summary}.'),
        )

    @Slot()
    def debug(self):
        dlg = DebugDialog(self)
        dlg.exec()

    @Slot()
    def fileProp(self):
        display = getattr(self, '_display_file', None) or self._current_file
        dlg = FilePropertiesDialog(self._db_manager, display, parent=self)
        dlg.exec()

    @Slot()
    def helpAbout(self):
        dlg = AboutDialog(self)
        dlg.exec()

    @Slot()
    def newObject(self):
        """Show the "New Object" popup at the cursor position.

        Called via keyboard shortcut (Ctrl+N) or the Object menu entry.
        The toolbar button uses the attached QMenu directly (dropdown
        arrow), which also calls :meth:`_populate_new_object_menu`.
        """
        self._new_object_menu.popup(QCursor.pos())

    def _get_target_library_and_folder(self):
        """Return ``(lib_id, folder)`` for new-object creation.

        *folder* is the category folder path derived from the currently
        selected tree item (e.g. ``'MyFolder/Sub'``), or ``None`` if
        the selection is not inside a custom folder.
        """
        if self._db_manager is None:
            return None, None
        libs = self._object_tree._actions._get_writable_libraries()
        if not libs:
            return None, None
        writable_ids = {lid for lid, _name in libs}
        lib_id = None
        folder = None
        item = self._object_tree._tree.currentItem()
        if item is not None:
            item_lib_id = ObjectTree._get_item_library_id(item)
            if item_lib_id in writable_ids:
                lib_id = item_lib_id
            # Determine folder from selected item (mirrors _ctx_new_object).
            obj_type = item.data(0, Qt.ItemDataRole.UserRole + 1)
            if obj_type is None:
                folder = ObjectTree._get_category_folder_path(item)
            else:
                parent = item.parent()
                while parent is not None:
                    pt = parent.data(0, Qt.ItemDataRole.UserRole + 1)
                    if pt is not None:
                        break
                    folder = ObjectTree._get_category_folder_path(parent)
                    break
        if lib_id is None:
            lib_id = libs[0][0]
        return lib_id, folder

    def _populate_new_object_menu(self):
        """Rebuild the "New Object" dropdown menu entries."""
        self._new_object_menu.clear()
        lib_id, folder = self._get_target_library_and_folder()
        if lib_id is None:
            return
        for entry in _NEW_OBJECT_MENU_ENTRIES:
            if entry is None:
                self._new_object_menu.addSeparator()
                continue
            type_name, label = entry
            icon_path = ICON_MAP.get(type_name, '')
            action = self._new_object_menu.addAction(QIcon(icon_path), label)
            action.setData(type_name)
            action.triggered.connect(
                lambda checked=False, t=type_name, lid=lib_id, f=folder: (
                    self._on_new_object_action(t, lid, folder=f)
                )
            )

    def _on_new_object_action(self, type_name, lib_id, *, folder=None):
        """Handle a selection from the "New Object" menu."""
        if type_name == 'Cluster':
            from firewallfabrik.gui.new_cluster_dialog import NewClusterDialog

            dlg = NewClusterDialog(
                db_manager=self._db_manager,
                parent=self,
            )
            if dlg.exec() != QDialog.DialogCode.Accepted:
                return
            self._object_tree._actions.create_cluster_in_library(
                lib_id, dlg.get_result(), folder=folder
            )
        elif type_name == 'Host':
            from firewallfabrik.gui.new_host_dialog import NewHostDialog

            dlg = NewHostDialog(parent=self)
            if dlg.exec() != QDialog.DialogCode.Accepted:
                return
            name, interfaces = dlg.get_result()
            self._object_tree._actions.create_host_in_library(
                lib_id,
                folder=folder,
                name=name,
                interfaces=interfaces,
            )
        elif type_name == 'Firewall':
            from firewallfabrik.gui.new_device_dialog import NewDeviceDialog

            dlg = NewDeviceDialog(type_name, parent=self)
            if dlg.exec() != QDialog.DialogCode.Accepted:
                return
            name, extra_data = dlg.get_result()
            self._object_tree._actions.create_new_object_in_library(
                type_name,
                lib_id,
                extra_data=extra_data,
                folder=folder,
                name=name,
            )
        else:
            self._object_tree._actions.create_new_object_in_library(
                type_name,
                lib_id,
                folder=folder,
            )

    def _on_create_group_member(self, type_name, group_id_hex):
        """Handle 'Create new object and add to this group'.

        Creates the new object in its standard folder, adds a
        ``group_membership`` entry linking it to the group, then
        opens the new object's editor.  Mirrors fwbuilder's
        ``GroupObjectDialog::newObject()`` → ``createNewObject()``
        → ``addRef()`` flow.
        """
        # Save group info before the editor switches away.
        group_id = uuid.UUID(group_id_hex)
        editor = self._editor_mgr.current_editor
        if editor is None or self._editor_mgr.current_session is None:
            return
        lib_id = editor._obj.library_id

        # Flush pending editor changes.
        self._flush_editor_changes()

        # Create the object (this refreshes tree and opens new editor).
        if type_name == 'Cluster':
            from firewallfabrik.gui.new_cluster_dialog import NewClusterDialog

            dlg = NewClusterDialog(
                db_manager=self._db_manager,
                parent=self,
            )
            if dlg.exec() != QDialog.DialogCode.Accepted:
                return
            new_id = self._object_tree._actions.create_cluster_in_library(
                lib_id, dlg.get_result()
            )
        elif type_name in ('Firewall', 'Host'):
            from firewallfabrik.gui.new_device_dialog import NewDeviceDialog

            dlg = NewDeviceDialog(type_name, parent=self)
            if dlg.exec() != QDialog.DialogCode.Accepted:
                return
            name, extra_data = dlg.get_result()
            if type_name == 'Host' and extra_data.get('interfaces'):
                interfaces = extra_data.pop('interfaces')
                new_id = self._object_tree._actions.create_host_in_library(
                    lib_id, name=name, interfaces=interfaces
                )
            else:
                new_id = self._object_tree._actions.create_new_object_in_library(
                    type_name, lib_id, extra_data=extra_data, name=name
                )
        else:
            new_id = self._object_tree._actions.create_new_object_in_library(
                type_name, lib_id
            )

        if new_id is None:
            return

        # Add group_membership entry.
        session = self._db_manager.create_session()
        try:
            session.execute(
                group_membership.insert().values(
                    group_id=group_id,
                    member_id=new_id,
                )
            )
            session.commit()
            self._db_manager.save_state('Add to group')
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    # ------------------------------------------------------------------
    # File loading & recent-files menu
    # ------------------------------------------------------------------

    def _load_file(self, file_path):
        """Load *file_path*, update the UI, and record it in the recent list."""
        if not file_path.is_file():
            QMessageBox.warning(
                self,
                'FirewallFabrik',
                self.tr(f"File '{file_path}' does not exist or is not readable"),
            )
            return

        # If the file is already open in another window, just activate it.
        existing = WindowRegistry.instance().already_opened(file_path)
        if existing is not None and existing is not self:
            existing.activateWindow()
            existing.raise_()
            return

        if not self._save_if_modified():
            return

        # Save tree state for the current file before switching.
        display = getattr(self, '_display_file', None)
        if display:
            self._object_tree.save_tree_state(str(display))
            self._rs_mgr.save_state()

        self._close_editor()
        self._rs_mgr.close_all()

        original_path = file_path
        try:
            self._db_manager = DatabaseManager()
            self._db_manager.on_history_changed = self._on_history_changed
            self._editor_mgr.set_db_manager(self._db_manager)
            self._rs_mgr.set_db_manager(self._db_manager)
            file_path = self._db_manager.load(file_path)
        except sqlalchemy.exc.IntegrityError as e:
            logger.exception('Failed to load %s', file_path)
            msg = self.tr(f"Failed to load '{file_path}'.")
            if 'UNIQUE constraint failed' in str(e):
                lib_names = getattr(self._db_manager, '_library_names', None)
                parent_names = getattr(self._db_manager, '_parent_names', None)
                dup = duplicate_object_name(
                    e,
                    library_names=lib_names,
                    parent_names=parent_names,
                )
                detail = f': {dup}' if dup else ''
                if original_path.suffix == '.fwb':
                    msg += self.tr(
                        f'\n\nDuplicate names are not allowed{detail}. '
                        'Open the database in Firewall Builder, rename the '
                        'affected objects and retry the import.'
                    )
                else:
                    msg += self.tr(
                        f'\n\nDuplicate names are not allowed{detail}. '
                        'This should not happen during normal operations. '
                        'If you edited the YAML manually, double-check '
                        'your changes.'
                    )
            QMessageBox.critical(self, 'FirewallFabrik', msg)
            return
        except Exception:
            logger.exception('Failed to load %s', file_path)
            QMessageBox.critical(
                self,
                'FirewallFabrik',
                self.tr(f"Failed to load '{file_path}'"),
            )
            return

        # When importing a .fwb file, the save target is the corresponding
        # .fwf.  If that .fwf already exists on disk, leave _current_file
        # unset so the first Ctrl+S routes through fileSaveAs() — its native
        # dialog will ask the user to confirm the overwrite.
        if original_path.suffix == '.fwb' and file_path.exists():
            self._current_file = None
        else:
            self._current_file = file_path

        if original_path.suffix == '.fwb':
            self._offer_clear_legacy_compiler_paths()
        self._display_file = original_path
        self._rs_mgr.set_display_file(original_path)
        self._update_title()
        self._add_to_recent(str(original_path))

        with self._db_manager.session() as session:
            self._object_tree.populate(session, file_key=str(original_path))

        self._object_tree.set_db_manager(self._db_manager)
        self._find_panel.set_tree(self._object_tree._tree)
        self._find_panel.set_db_manager(self._db_manager)
        self._find_panel.set_reload_callback(self._rs_mgr.reload_views)
        self._find_panel.set_open_rule_set_ids_callback(
            self._rs_mgr.get_active_firewall_rule_set_ids,
        )
        self._find_panel.reset()

        self._where_used_panel.set_tree(self._object_tree._tree)
        self._where_used_panel.set_db_manager(self._db_manager)
        self._where_used_panel.reset()

        self.newObjectAction.setEnabled(
            bool(self._object_tree._actions._get_writable_libraries())
        )
        self._apply_file_loaded_state()
        self._rs_mgr.restore_state(str(original_path))

        # If no MDI sub-window was restored, open the first firewall's Policy.
        if not self.m_space.subWindowList():
            self._rs_mgr.open_first_firewall_policy()

        self._object_tree.focus_filter()

    def _offer_clear_legacy_compiler_paths(self):
        """Show a dialog offering to clear fwbuilder C++ compiler paths.

        Called after importing a .fwb file.  Firewalls that have a
        ``compiler`` option pointing to an old fwbuilder binary
        (containing ``fwb_``) are listed so the user can decide whether
        to clear them.
        """
        affected = []  # (fw_id, fw_name, compiler_path)
        with self._db_manager.session() as session:
            for fw in session.execute(
                sqlalchemy.select(Firewall).order_by(Firewall.name),
            ).scalars():
                comp = (fw.options or {}).get('compiler', '')
                if comp and 'fwb_' in comp:
                    affected.append((fw.id, fw.name, comp))

        if not affected:
            return

        ui_path = Path(__file__).resolve().parent / 'ui' / 'legacycompilerdialog_q.ui'
        dlg = QDialog(self)
        FWFUiLoader(dlg).load(str(ui_path))
        dlg.resize(620, 400)

        # Centre on parent
        center = self.geometry().center()
        geo = dlg.geometry()
        geo.moveCenter(center)
        dlg.setGeometry(geo)

        # Populate the firewall list
        for _fw_id, fw_name, comp_path in affected:
            item = QTreeWidgetItem()
            item.setText(0, fw_name)
            item.setText(1, comp_path)
            dlg.firewallList.addTopLevelItem(item)
        dlg.firewallList.resizeColumnToContents(0)

        if dlg.exec() != QDialog.DialogCode.Accepted:
            return

        # Clear the compiler option for all affected firewalls.
        fw_ids = [fw_id for fw_id, _name, _path in affected]
        with self._db_manager.session() as session:
            for fw in session.execute(
                sqlalchemy.select(Firewall).where(Firewall.id.in_(fw_ids)),
            ).scalars():
                opts = dict(fw.options or {})
                opts['compiler'] = ''
                fw.options = opts
            session.commit()

    def _prepare_recent_menu(self):
        """Populate the empty *menuOpen_Recent* with dynamic actions."""
        self.menuOpen_Recent.setToolTipsVisible(True)
        self._recent_actions = []
        for _ in range(_MAX_RECENT_FILES):
            action = QAction(self)
            action.setVisible(False)
            action.triggered.connect(self._open_recent_file)
            self.menuOpen_Recent.addAction(action)
            self._recent_actions.append(action)

        # Create the separator with an explicit parent (``self``) so its
        # Python wrapper keeps the C++ QAction alive.  ``QMenu.addSeparator()``
        # returns a QAction whose ownership is unstable in PySide6 - simply
        # iterating ``menu.actions()`` can drop the wrapper and destroy the
        # C++ object, which later crashed File > Reload.
        self._recent_separator = QAction(self)
        self._recent_separator.setSeparator(True)
        self.menuOpen_Recent.addAction(self._recent_separator)
        self.menuOpen_Recent.addAction(self.actionClearRecentFiles)

        self._purge_missing_recent_files()
        self._update_recent_actions()

    def _purge_missing_recent_files(self):
        """Drop entries from the recent-files list whose file no longer exists.

        Called once at window startup so the menu does not list paths that
        would fail with "file not found" when clicked. Empty/blank entries
        are also removed.
        """
        settings = QSettings()
        files = settings.value('recentFiles', []) or []
        if isinstance(files, str):
            files = [files]
        kept = [f for f in files if f and Path(f).is_file()]
        if kept != files:
            settings.setValue('recentFiles', kept)

    def _update_recent_actions(self):
        """Refresh the visible recent-file actions from QSettings."""
        settings = QSettings()
        files = settings.value('recentFiles', []) or []
        if isinstance(files, str):
            files = [files]

        num = min(len(files), _MAX_RECENT_FILES)
        display_paths = _compute_recent_display_paths(files[:num])
        for i in range(num):
            self._recent_actions[i].setText(display_paths[i])
            self._recent_actions[i].setToolTip(files[i])
            self._recent_actions[i].setData(files[i])
            self._recent_actions[i].setVisible(True)
            if i < 9:
                self._recent_actions[i].setShortcut(QKeySequence(f'Ctrl+{i + 1}'))
            else:
                self._recent_actions[i].setShortcut(QKeySequence())

        for i in range(num, _MAX_RECENT_FILES):
            self._recent_actions[i].setVisible(False)
            self._recent_actions[i].setShortcut(QKeySequence())

        self._recent_separator.setVisible(num > 0)

    def _add_to_recent(self, file_path):
        """Prepend *file_path* to the persisted recent-files list."""
        settings = QSettings()
        files = settings.value('recentFiles', []) or []
        if isinstance(files, str):
            files = [files]
        if file_path in files:
            files.remove(file_path)
        files.insert(0, file_path)
        del files[_MAX_RECENT_FILES:]
        settings.setValue('recentFiles', files)
        self._update_recent_actions()

    @Slot()
    def _open_recent_file(self):
        action = self.sender()
        if not action:
            return
        file_path = Path(action.data()).resolve()

        # If the file is already open in another window, activate it.
        existing = WindowRegistry.instance().already_opened(file_path)
        if existing is not None:
            existing.activateWindow()
            existing.raise_()
            return

        # If this window has no file loaded, open here.
        if self._current_file is None and self._display_file is None:
            self._load_file(file_path)
        else:
            # Open in a new window.
            win = FWWindow()
            win.show()
            win._load_file(file_path)

    @Slot()
    def clearRecentFilesMenu(self):
        settings = QSettings()
        settings.setValue('recentFiles', [])
        self._update_recent_actions()

    @Slot(str, str)
    def _open_object_editor(self, obj_id, obj_type):
        """Open the editor panel for the given object (triggered by tree double-click)."""
        self._editor_mgr.open_object(obj_id, obj_type)

    @Slot()
    def _on_editor_changed(self):
        """Handle a change in the active editor: apply and commit."""
        self._editor_mgr.on_editor_changed()

    def _on_tree_changed(self, activate_obj_id='', activate_obj_type=''):
        """Refresh the tree, MDI views, and editor after a CRUD operation.

        When *activate_obj_id* is non-empty, the editor for that object is
        opened after the rebuild.  When empty, no editor is opened (the
        previous one was already closed).
        """
        self._close_editor()
        self._rs_mgr.reload_views()

        file_key = (
            str(self._display_file) if getattr(self, '_display_file', None) else ''
        )
        with self._db_manager.session() as session:
            self._object_tree.populate(session, file_key=file_key)

        # Open the requested editor (if any).
        if activate_obj_id:
            self._open_object_editor(activate_obj_id, activate_obj_type)

    def _update_lock_actions(self):
        """Enable or disable Object > Lock/Unlock based on the current tree selection."""
        items = self._object_tree._tree.selectedItems()
        # Find the first selected item with an object type.
        obj_type = ''
        obj_is_locked = False
        lib_is_ro = False
        for it in items:
            obj_type = it.data(0, Qt.ItemDataRole.UserRole + 1) or ''
            if obj_type:
                obj_is_locked = it.data(0, Qt.ItemDataRole.UserRole + 7) or False
                lib_is_ro = self._object_tree._get_library_ro(it)
                break
        can_lock = obj_type in LOCKABLE_TYPES and not lib_is_ro
        self.ObjectLockAction.setEnabled(can_lock and not obj_is_locked)
        self.ObjectUnlockAction.setEnabled(can_lock and obj_is_locked)

    @Slot()
    def toggleViewObjectTree(self):
        """Show or hide the object tree panel."""
        visible = self.actionObject_Tree.isChecked()
        self._object_tree.setVisible(visible)
        QSettings().setValue('View/ObjectTree', visible)

    @Slot()
    def toggleViewEditor(self):
        """Show or hide the editor panel."""
        visible = self.actionEditor_panel.isChecked()
        self.editorDockWidget.setVisible(visible)
        QSettings().setValue('View/EditorPanel', visible)

    @Slot()
    def toggleViewUndo(self):
        """Show or hide the undo stack panel."""
        visible = self.actionUndo_view.isChecked()
        self.undoDockWidget.setVisible(visible)
        QSettings().setValue('View/UndoStack', visible)

    @Slot()
    def _show_editor_panel(self):
        """Show the editor dock and switch to the Editor tab."""
        self._editor_mgr.show_editor_panel()

    @Slot()
    def _show_find_panel(self):
        """Show the editor dock and switch to the Find tab."""
        if not self.editorDockWidget.isVisible():
            self.editorDockWidget.setVisible(True)
            self.actionEditor_panel.setChecked(True)
        self.editorPanelTabWidget.setCurrentIndex(1)
        self._find_panel.focus_input()

    def _show_where_used_panel(self):
        """Show the editor dock and switch to the Where Used tab."""
        if not self.editorDockWidget.isVisible():
            self.editorDockWidget.setVisible(True)
            self.actionEditor_panel.setChecked(True)
        self.editorPanelTabWidget.setCurrentIndex(2)

    def _show_output_context_menu(self, pos):
        """Show context menu for the output pane with Copy and Select All."""
        menu = self.output_box.createStandardContextMenu(pos)
        # The standard menu already contains Copy / Select All but without
        # visible shortcuts.  Replace them with versions that show the
        # key binding.
        for action in menu.actions():
            text = action.text().replace('&', '')
            if text == 'Copy':
                action.setText('Copy\tCtrl+C')
            elif text == 'Select All':
                action.setText('Select All\tCtrl+A')
        menu.exec(self.output_box.mapToGlobal(pos))

    def _show_output_panel(self):
        """Show the editor dock and switch to the Output tab."""
        if not self.editorDockWidget.isVisible():
            self.editorDockWidget.setVisible(True)
            self.actionEditor_panel.setChecked(True)
        self.editorPanelTabWidget.setCurrentIndex(3)

    def compile_single_rule(self, rule_id, rule_set_id):
        """Compile a single rule and display the output in the Output panel."""
        import re
        from html import escape

        from firewallfabrik.platforms.iptables._compiler_driver import (
            CompilerDriver_ipt,
        )
        from firewallfabrik.platforms.nftables._compiler_driver import (
            CompilerDriver_nft,
        )

        _PLATFORM_DRIVER = {
            'iptables': CompilerDriver_ipt,
            'nftables': CompilerDriver_nft,
        }

        with self._db_manager.session() as session:
            rs = session.get(RuleSet, rule_set_id)
            if rs is None:
                return
            device = rs.device
            if device is None:
                return
            device_id = device.id
            fw_name = device.name
            rs_name = rs.name
            platform = (device.data or {}).get('platform', '')
            rule = session.get(Rule, rule_id)
            rule_position = rule.position if rule is not None else '?'

        driver_cls = _PLATFORM_DRIVER.get(platform)
        if driver_cls is None:
            self.output_box.setHtml(
                f'<p style="color: red;"><b>Unsupported platform: '
                f'{escape(platform or "(none)")}</b></p>'
            )
            self._show_output_panel()
            return

        driver = driver_cls(self._db_manager)
        driver.single_rule_compile_on = True
        driver.single_rule_id = str(rule_id)

        result = driver.run(
            cluster_id='',
            fw_id=str(device_id),
            single_rule_id=str(rule_id),
        )

        # Collapse runs of whitespace (except newlines) for iptables output.
        # nftables uses meaningful indentation that must be preserved.
        if result and platform == 'iptables':
            result = re.sub(r'[^\S\n]+', ' ', result)

        # Build HTML output.
        header = (
            f'Compiling {escape(fw_name)} / {escape(rs_name)} / Rule {rule_position}'
        )
        parts = [f'<p><b>{header}</b></p>']
        if driver.all_errors:
            parts.append('<pre style="color: red;">')
            parts.append(escape('\n'.join(dict.fromkeys(driver.all_errors))))
            parts.append('</pre>')
        if driver.all_warnings:
            parts.append('<pre style="color: orange;">')
            parts.append(escape('\n'.join(dict.fromkeys(driver.all_warnings))))
            parts.append('</pre>')
        if result:
            parts.append(f'<pre>{escape(result)}</pre>')
        elif not driver.all_errors:
            parts.append('<p><i>No output generated.</i></p>')

        self.output_box.setHtml('\n'.join(parts))
        self._show_output_panel()

    def open_comment_editor(self, model, index):
        """Open the comment editor panel in the editor pane."""
        self._editor_mgr.open_comment_editor(model, index)

    def open_rule_options(self, model, index):
        """Open the rule options panel in the editor pane."""
        self._editor_mgr.open_rule_options(model, index)

    def open_action_editor(self, model, index):
        """Open the action parameters panel in the editor pane."""
        self._editor_mgr.open_action_editor(model, index)

    def open_direction_editor(self, model, index):
        """Open the (blank) direction pane in the editor pane."""
        self._editor_mgr.open_direction_editor(model, index)

    def open_metric_editor(self, model, index):
        """Open the metric editor panel in the editor pane."""
        self._editor_mgr.open_metric_editor(model, index)

    def show_any_editor(self, slot):
        """Show the 'Any' object description in the editor pane."""
        self._editor_mgr.show_any_editor(slot)

    def show_where_used(self, obj_id, name, obj_type):
        """Show where-used results for the given object."""
        self._show_where_used_panel()
        self._where_used_panel.find_object(obj_id, name, obj_type)

    def _on_find_from_tree(self, obj_id, name, obj_type):
        """Handle Find request from the object tree context menu."""
        self._show_find_panel()
        self._find_panel.focus_input()

    def _on_where_used_from_tree(self, obj_id, name, obj_type):
        """Handle Where Used request from the object tree context menu."""
        self.show_where_used(obj_id, name, obj_type)

    @Slot()
    def editCopy(self):
        """Handle Ctrl+C — route to tree or policy view based on focus."""
        self._clipboard.copy()

    @Slot()
    def editCut(self):
        """Handle Ctrl+X — route to tree or policy view based on focus."""
        self._clipboard.cut()

    @Slot()
    def editDelete(self):
        """Handle Delete key — route to tree or policy view based on focus."""
        self._clipboard.delete()

    @Slot()
    def editPaste(self):
        """Handle Ctrl+V — route to tree or policy view based on focus."""
        self._clipboard.paste()

    @Slot(bool)
    def _on_editor_visibility_changed(self, visible):
        """Sync the View menu checkbox when the editor dock is closed via X."""
        if self._closing:
            return
        self.actionEditor_panel.setChecked(visible)
        QSettings().setValue('View/EditorPanel', visible)

    @Slot(bool)
    def _on_undo_visibility_changed(self, visible):
        """Sync the View menu checkbox when the undo dock is closed via X."""
        if self._closing:
            return
        self.actionUndo_view.setChecked(visible)
        QSettings().setValue('View/UndoStack', visible)

    # ------------------------------------------------------------------
    # Undo / redo
    # ------------------------------------------------------------------

    @Slot()
    def _do_undo(self):
        # Capture the active editor *before* closing, so that
        # _refresh_after_history_change can reopen it afterwards.
        obj_id = self._editor_mgr.current_obj_id
        obj_type = self._editor_mgr.current_obj_type
        # Close the editor session *before* the restore so that no stale
        # ORM connection interferes with ``_restore_db`` (which drops and
        # recreates all tables via raw SQL on the shared StaticPool
        # connection).
        self._close_editor()
        if self._db_manager.undo():
            self._refresh_after_history_change(obj_id, obj_type)

    @Slot()
    def _do_redo(self):
        obj_id = self._editor_mgr.current_obj_id
        obj_type = self._editor_mgr.current_obj_type
        self._close_editor()
        if self._db_manager.redo():
            self._refresh_after_history_change(obj_id, obj_type)

    @Slot(int)
    def _on_undo_list_clicked(self, row):
        if row < 0:
            return
        obj_id = self._editor_mgr.current_obj_id
        obj_type = self._editor_mgr.current_obj_type
        self._close_editor()
        # List rows are offset by 1 because State 0 is hidden.
        if self._db_manager.jump_to(row + 1):
            self._refresh_after_history_change(obj_id, obj_type)

    def _on_history_changed(self):
        self._update_undo_actions()
        self._update_undo_list()
        self._update_title()

    def _update_undo_actions(self):
        self._undo_action.setEnabled(self._db_manager.can_undo)
        self._redo_action.setEnabled(self._db_manager.can_redo)

    def _update_undo_list(self):
        self.undoView.blockSignals(True)
        self.undoView.clear()
        for snap in self._db_manager.get_history():
            if snap.index == 0:
                continue
            self.undoView.addItem(snap.description or f'State {snap.index}')
            if snap.is_current:
                self.undoView.setCurrentRow(snap.index - 1)
        self.undoView.blockSignals(False)

    def _refresh_after_history_change(self, obj_id=None, obj_type=None):
        self._rs_mgr.reload_views()

        file_key = (
            str(self._display_file) if getattr(self, '_display_file', None) else ''
        )
        with self._db_manager.session() as session:
            self._object_tree.populate(session, file_key=file_key)
        self._find_panel.reset()
        self._where_used_panel.reset()
        if obj_id is not None:
            self._open_object_editor(obj_id, obj_type)

    def _flush_editor_changes(self):
        """Apply any pending editor widget changes to the database."""
        self._editor_mgr.flush()

    def _close_editor(self):
        """Close the current editor session."""
        self._editor_mgr.close()

    def _on_editor_object_saved(self, obj):
        """Update tree item and MDI views after editor saves an object."""
        self._object_tree.update_item(obj)
        self._rs_mgr.reload_views()

    def _on_firewall_modified(self, fw_id):
        """Update the Firewall tree item after a rule mutation stamped it.

        Also refresh the rule-set children so the Attribute column's
        "N rules" text follows insertions/deletions.
        """
        with self._db_manager.session() as session:
            fw = session.get(Firewall, fw_id)
            if fw is not None:
                self._object_tree.update_item(fw)
                for rs in fw.rule_sets:
                    self._object_tree.update_item(rs)

    def _show_traceback_error(self, summary):
        """Show a critical error dialog with the current traceback.

        The traceback is placed in a scrollable detailed-text area so
        it does not dominate the screen and can easily be copied.
        """
        dlg = QMessageBox(
            QMessageBox.Icon.Critical,
            'FirewallFabrik',
            summary,
            QMessageBox.StandardButton.Ok,
            self,
        )
        dlg.setDetailedText(traceback.format_exc())
        dlg.exec()

    # ------------------------------------------------------------------
    # Stub slots for .ui connections not yet implemented
    # ------------------------------------------------------------------

    @Slot()
    def editFind(self):
        self._show_find_panel()

    @Slot(int)
    def editorPanelTabChanged(self, index):
        if index != 0:
            return
        # Guard: fires during __init__ before _object_tree exists.
        if not hasattr(self, '_object_tree'):
            return
        items = self._object_tree._tree.selectedItems()
        if not items:
            return
        item = items[0]
        obj_id = item.data(0, Qt.ItemDataRole.UserRole)
        obj_type = item.data(0, Qt.ItemDataRole.UserRole + 1)
        if obj_id and obj_type:
            self._editor_mgr.open_object(obj_id, obj_type)

    @Slot()
    def lockObject(self):
        self._object_tree._actions._ctx_lock()

    @Slot()
    def toolsImportAddressesFromFile(self):
        """Import address/network objects from a text file.

        Opens a file dialog, parses the selected file, creates the
        objects in the first writable library and shows a summary.
        Mirrors fwbuilder's *Import Addresses From File* wizard but
        uses a streamlined single-step flow.
        """
        from firewallfabrik.gui.import_addresses import (
            ImportResult,
            import_entries,
            parse_address_file,
        )

        if self._db_manager is None:
            return

        # Determine target library.
        lib_id, _folder = self._get_target_library_and_folder()
        if lib_id is None:
            QMessageBox.warning(
                self,
                'Import Addresses',
                'No writable library available. Please open or create a '
                'project file first.',
            )
            return

        # Ask the user to pick a text file.
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            'Import Addresses From File',
            '',
            'Text files (*.txt *.csv *.hosts);;All files (*)',
        )
        if not file_path:
            return

        # Parse.
        entries, parse_errors = parse_address_file(file_path)
        if not entries and not parse_errors:
            QMessageBox.information(
                self,
                'Import Addresses',
                'The selected file does not contain any valid address entries.',
            )
            return
        if not entries and parse_errors:
            QMessageBox.warning(
                self,
                'Import Addresses',
                'No valid entries found.\n\nErrors:\n' + '\n'.join(parse_errors[:20]),
            )
            return

        # Resolve target groups per object type.
        group_cache: dict[str, uuid.UUID | None] = {}
        with self._db_manager.session(
            description='Import addresses from file'
        ) as session:
            for entry in entries:
                if entry.obj_type not in group_cache:
                    path = SYSTEM_GROUP_PATHS.get(entry.obj_type, '')
                    grp = find_group_by_path(session, lib_id, path)
                    group_cache[entry.obj_type] = grp.id if grp else None

            # Assign the correct group to each entry and import.
            result = ImportResult()
            for obj_type, grp_id in group_cache.items():
                type_entries = [e for e in entries if e.obj_type == obj_type]
                if type_entries:
                    partial = import_entries(session, lib_id, grp_id, type_entries)
                    result.created += partial.created
                    result.skipped += partial.skipped
                    result.errors.extend(partial.errors)

        # Combine parse errors with import errors for the summary.
        all_errors = parse_errors + (result.errors or [])

        # Refresh the object tree.
        self._object_tree.reload()

        # Show summary.
        lines = [f'Successfully imported: {result.created}']
        if result.skipped:
            lines.append(f'Skipped (duplicates/errors): {result.skipped}')
        if all_errors:
            lines.append('')
            lines.append('Details:')
            # Limit the number of error lines shown.
            for err in all_errors[:30]:
                lines.append(f'  - {err}')
            if len(all_errors) > 30:
                lines.append(f'  ... and {len(all_errors) - 30} more')

        QMessageBox.information(
            self,
            'Import Addresses',
            '\n'.join(lines),
        )

    @Slot()
    def unlockObject(self):
        self._object_tree._actions._ctx_unlock()

    @staticmethod
    def _gather_all_tags(session):
        """Collect every tag used across all object tables."""
        return EditorManager.gather_all_tags(session)
