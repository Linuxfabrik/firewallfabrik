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

"""Shared pytest fixtures for compiler expected output tests."""

from pathlib import Path

import pytest
import sqlalchemy

import firewallfabrik.core
from firewallfabrik.core.objects import Firewall

from .fake_dns import fake_dns

FIXTURES_DIR = Path(__file__).parent / 'fixtures'
EXPECTED_OUTPUT_DIR = Path(__file__).parent / 'expected-output'
FIXTURES_PRIVATE_DIR = Path(__file__).parent / 'private' / 'fixtures'
EXPECTED_OUTPUT_PRIVATE_DIR = Path(__file__).parent / 'private' / 'expected-output'


FIXTURE_EXTENSIONS = ('.fwf', '.fwb')


def _find_fixture(
    fixture_name: str,
    fixtures_dir: Path = FIXTURES_DIR,
) -> Path | None:
    """Find a fixture file by name, trying .fwf then .fwb extensions."""
    for ext in FIXTURE_EXTENSIONS:
        path = fixtures_dir / f'{fixture_name}{ext}'
        if path.exists():
            return path
    return None


_db_cache: dict[Path, tuple[bytes, dict]] = {}


def _get_db(fixture_path: Path) -> firewallfabrik.core.DatabaseManager:
    """Return a DatabaseManager loaded from a cached in-memory SQLite snapshot.

    The fixture file is parsed once and its database serialized via
    ``sqlite3.Connection.serialize()``.  Each call creates a fresh
    DatabaseManager and restores the snapshot with ``deserialize()``
    so that every test is fully isolated.
    """
    resolved = fixture_path.resolve()
    if resolved not in _db_cache:
        db = firewallfabrik.core.DatabaseManager()
        db.load(str(fixture_path))
        conn = db.engine.raw_connection()
        snapshot = conn.dbapi_connection.serialize()
        conn.close()
        _db_cache[resolved] = (snapshot, db.ref_index)

    snapshot, ref_index = _db_cache[resolved]
    copy = firewallfabrik.core.DatabaseManager()
    conn = copy.engine.raw_connection()
    conn.dbapi_connection.deserialize(snapshot)
    conn.close()
    copy.ref_index = ref_index
    return copy


def _find_firewalls(fixture_path: Path) -> list[str]:
    """Return all firewall names in a .fwf or .fwb file."""
    db = _get_db(fixture_path)
    with db.session() as session:
        firewalls = session.execute(sqlalchemy.select(Firewall)).scalars().all()
        return [fw.name for fw in firewalls]


def _compile(
    fixture_path: Path,
    fw_name: str,
    tmp_path: Path,
    platform: str,
    prepare=None,
) -> Path:
    """Compile a firewall from a .fwf/.fwb fixture and return the output file path.

    Args:
        fixture_path: Path to the .fwf or .fwb fixture file.
        fw_name: Name of the firewall object to compile.
        tmp_path: Temporary directory for output.
        platform: 'ipt' or 'nft'.
        prepare: Optional callable taking a session, run before the
            compile.  A shared fixture is shared, so a test that needs
            one object changed repairs its own copy here rather than
            editing the file every other test reads.

    Returns:
        Path to the generated output file.
    """
    db = _get_db(fixture_path)

    if prepare is not None:
        with db.session() as session:
            prepare(session)

    cluster_id, fw_id = _resolve_target(db, fw_name)

    if platform == 'ipt':
        from firewallfabrik.platforms.iptables._compiler_driver import (
            CompilerDriver_ipt,
        )

        driver = CompilerDriver_ipt(db)
    elif platform == 'nft':
        from firewallfabrik.platforms.nftables._compiler_driver import (
            CompilerDriver_nft,
        )

        driver = CompilerDriver_nft(db)
    else:
        msg = f'Unknown platform: {platform}'
        raise ValueError(msg)

    driver.wdir = str(tmp_path)
    driver.source_dir = str(fixture_path.parent)
    driver.file_name_setting = f'{fw_name}.fw'

    with fake_dns():
        result = driver.run(cluster_id=cluster_id, fw_id=fw_id, single_rule_id='')

    if result:
        pytest.fail(f'Compilation error for {fw_name} ({platform}): {result}')

    # Don't fail on driver.all_errors — the C++ compiler also produces
    # output even when errors/warnings occur.  They are embedded as
    # comments in the generated script and will be caught by the output
    # diff against the expected output file.

    output_path = Path(driver.file_names[fw_id])
    assert output_path.exists(), f'Output file not created: {output_path}'
    return output_path


def _resolve_target(db, fw_name: str) -> tuple[str, str]:
    """Return ``(cluster id, firewall id)`` for an expected-output name.

    A cluster is not a machine: it is compiled by compiling each of its
    members with the cluster named alongside, and both Firewall Builder
    and `compile-corpus.py` write the result as `<cluster>_<member>.fw`.
    The name of such a file therefore names two objects, and looking it
    up as one firewall finds nothing - which is why the C++ reference
    output for every cluster member was never imported.
    """
    with db.session() as session:
        fw = session.execute(
            sqlalchemy.select(Firewall).where(Firewall.name == fw_name),
        ).scalar_one_or_none()
        if fw is not None:
            return '', str(fw.id)

        from firewallfabrik.core.objects import Cluster

        for cluster in session.execute(sqlalchemy.select(Cluster)).scalars():
            prefix = f'{cluster.name}_'
            if not fw_name.startswith(prefix):
                continue
            member_name = fw_name[len(prefix) :]
            for member in cluster.get_members_list():
                if member.name == member_name:
                    return str(cluster.id), str(member.id)

    msg = f'No firewall or cluster member named "{fw_name}"'
    raise LookupError(msg)


@pytest.fixture()
def compile_ipt():
    """Return a helper that compiles a .fwf fixture with the iptables driver."""

    def _inner(fixture_path: Path, fw_name: str, tmp_path: Path, prepare=None) -> Path:
        return _compile(fixture_path, fw_name, tmp_path, 'ipt', prepare)

    return _inner


@pytest.fixture()
def compile_nft():
    """Return a helper that compiles a .fwf/.fwb fixture with the nftables driver."""

    def _inner(fixture_path: Path, fw_name: str, tmp_path: Path, prepare=None) -> Path:
        return _compile(fixture_path, fw_name, tmp_path, 'nft', prepare)

    return _inner


def discover_test_cases(platform: str) -> list[tuple[str, str]]:
    """Discover (fixture_name, fw_name) pairs from expected output directory.

    Returns a list of tuples suitable for pytest parametrize.
    """
    platform_dir = EXPECTED_OUTPUT_DIR / platform
    if not platform_dir.exists():
        return []

    cases = []
    for fixture_dir in sorted(platform_dir.iterdir()):
        if not fixture_dir.is_dir():
            continue
        fixture_name = fixture_dir.name
        if _find_fixture(fixture_name) is None:
            continue
        for expected_file in sorted(fixture_dir.glob('*.fw')):
            fw_name = expected_file.stem
            cases.append((fixture_name, fw_name))
    return cases


def discover_private_test_cases() -> list[tuple[str, str]]:
    """Discover (fixture_name, fw_name) pairs from private fixtures.

    Loads each .fwf/.fwb in tests/private/fixtures/ and enumerates
    all Firewall objects.  Returns [] if the directory doesn't exist.
    """
    if not FIXTURES_PRIVATE_DIR.exists():
        return []
    cases = []
    for path in sorted(FIXTURES_PRIVATE_DIR.iterdir()):
        if path.suffix not in FIXTURE_EXTENSIONS:
            continue
        for fw_name in _find_firewalls(path):
            cases.append((path.stem, fw_name))
    return cases
