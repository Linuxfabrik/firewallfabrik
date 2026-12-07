#!/usr/bin/env python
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

"""Recompile fixtures and update expected output files with normalized output.

Usage:
    python tests/update_expected_output.py                              # recompile all
    python tests/update_expected_output.py --fixture basic_accept_deny  # recompile one fixture
    python tests/update_expected_output.py --platform nft               # recompile only nftables
    python tests/update_expected_output.py --normalize-only             # normalize existing expected output files in-place
    python tests/update_expected_output.py --normalize-only --platform ipt  # normalize only iptables expected output files
"""

import argparse
import sys
import tempfile
from pathlib import Path

# Allow running from the repo root without installing
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'src'))

import sqlalchemy
from fake_dns import fake_dns
from normalize import normalize_ipt, normalize_nft

import firewallfabrik.core
from firewallfabrik.core.objects import Firewall

TESTS_DIR = Path(__file__).resolve().parent
FIXTURES_DIR = TESTS_DIR / 'fixtures'
EXPECTED_OUTPUT_DIR = TESTS_DIR / 'expected-output'
FIXTURES_PRIVATE_DIR = TESTS_DIR / 'private' / 'fixtures'
EXPECTED_OUTPUT_PRIVATE_DIR = TESTS_DIR / 'private' / 'expected-output'

PLATFORMS = {
    'ipt': {
        'normalize': normalize_ipt,
        'driver_path': 'firewallfabrik.platforms.iptables._compiler_driver',
        'driver_class': 'CompilerDriver_ipt',
    },
    'nft': {
        'normalize': normalize_nft,
        'driver_path': 'firewallfabrik.platforms.nftables._compiler_driver',
        'driver_class': 'CompilerDriver_nft',
    },
}


def is_cpp_reference(fixture_path: Path, platform: str, private: bool) -> bool:
    """Is this expected output the C++ compiler's, rather than ours?

    The iptables expected output of the ``.fwb`` fixtures was produced by
    the C++ ``fwb_ipt`` compiler and is the compatibility target the Python
    compiler is measured against.  Overwriting it with our own output
    replaces the yardstick with the thing being measured, which is how it
    was lost once already.  Private fixtures have no C++ reference, so they
    are ours to regenerate.

    To re-import the reference, copy the ``.fw.orig`` files from the
    fwbuilder tree into place and run ``--normalize-only`` instead; see
    docs/developer-guide/testing.md.
    """
    return not private and platform == 'ipt' and fixture_path.suffix == '.fwb'


def normalize_existing(
    platform: str,
    fixture: str | None = None,
    expected_output_dir: Path = EXPECTED_OUTPUT_DIR,
) -> list[str]:
    """Normalize existing expected output files in-place.

    Reads each .fw file under expected_output_dir/<platform>/, applies the
    platform normalizer, and writes the result back.

    Returns a list of normalized file paths (relative to repo root).
    """
    normalize = PLATFORMS[platform]['normalize']
    platform_dir = expected_output_dir / platform

    if not platform_dir.exists():
        print(f'  No expected output directory: {platform_dir}', file=sys.stderr)
        return []

    if fixture:
        dirs = [platform_dir / fixture]
        if not dirs[0].exists():
            print(f'  No expected output directory: {dirs[0]}', file=sys.stderr)
            return []
    else:
        dirs = sorted(d for d in platform_dir.iterdir() if d.is_dir())

    updated = []
    for fixture_dir in dirs:
        for expected_path in sorted(fixture_dir.glob('*.fw')):
            raw = expected_path.read_text()
            normalized = normalize(raw)
            if raw != normalized:
                expected_path.write_text(normalized)
                rel = expected_path.relative_to(TESTS_DIR.parent)
                updated.append(str(rel))
                print(f'  Normalized: {rel}')
    return updated


def compile_and_update(
    fwf_path: Path,
    platform: str,
    expected_output_dir: Path = EXPECTED_OUTPUT_DIR,
) -> list[str]:
    """Compile all firewalls in a fixture and update expected output files.

    Returns a list of updated file paths (relative to repo root).
    """
    import importlib

    cfg = PLATFORMS[platform]
    mod = importlib.import_module(cfg['driver_path'])
    driver_cls = getattr(mod, cfg['driver_class'])
    normalize = cfg['normalize']

    fixture_name = fwf_path.stem
    expected_fixture_dir = expected_output_dir / platform / fixture_name
    expected_fixture_dir.mkdir(parents=True, exist_ok=True)

    db = firewallfabrik.core.DatabaseManager()
    db.load(str(fwf_path))

    updated = []

    with db.session() as session:
        firewalls = session.execute(sqlalchemy.select(Firewall)).scalars().all()

        for fw in firewalls:
            fw_id = str(fw.id)
            fw_name = fw.name

            with tempfile.TemporaryDirectory() as tmp_dir:
                driver = driver_cls(db)
                driver.wdir = tmp_dir
                driver.source_dir = str(fwf_path.parent)
                driver.file_name_setting = f'{fw_name}.fw'

                with fake_dns():
                    result = driver.run(cluster_id='', fw_id=fw_id, single_rule_id='')

                if driver.all_errors or result:
                    msg = result or '; '.join(driver.all_errors)
                    print(
                        f'  WARNING compiling {fw_name} ({platform}): {msg}',
                        file=sys.stderr,
                    )

                output_path = Path(driver.file_names.get(fw_id, ''))
                if not output_path.is_file():
                    print(
                        f'  SKIPPED {fw_name} ({platform}): no output produced',
                        file=sys.stderr,
                    )
                    continue
                raw_output = output_path.read_text()

            normalized = normalize(raw_output)
            expected_path = expected_fixture_dir / f'{fw_name}.fw'
            expected_path.write_text(normalized)
            updated.append(str(expected_path.relative_to(TESTS_DIR.parent)))
            print(f'  Updated: {expected_path.relative_to(TESTS_DIR.parent)}')

    return updated


def main():
    parser = argparse.ArgumentParser(
        description='Update expected output files for compiler regression tests.',
    )
    parser.add_argument(
        '--fixture',
        default=None,
        help='Update only the named fixture (without extension).',
    )
    parser.add_argument(
        '--platform',
        choices=['ipt', 'nft'],
        default=None,
        help='Update only the specified platform.',
    )
    parser.add_argument(
        '--normalize-only',
        action='store_true',
        default=False,
        help='Normalize existing expected output files in-place instead of recompiling.',
    )
    parser.add_argument(
        '--private',
        action='store_true',
        default=False,
        help='Operate on private fixtures (tests/private/fixtures/ and tests/private/expected-output/).',
    )
    args = parser.parse_args()

    platforms = [args.platform] if args.platform else list(PLATFORMS.keys())

    fixtures_dir = FIXTURES_PRIVATE_DIR if args.private else FIXTURES_DIR
    expected_output_dir = (
        EXPECTED_OUTPUT_PRIVATE_DIR if args.private else EXPECTED_OUTPUT_DIR
    )
    label = 'private ' if args.private else ''

    if args.normalize_only:
        total_updated = 0
        for platform in platforms:
            print(f'Normalizing {label}expected output files ({platform}):')
            updated = normalize_existing(
                platform,
                fixture=args.fixture,
                expected_output_dir=expected_output_dir,
            )
            total_updated += len(updated)
        if total_updated == 0:
            print(f'\nAll {label}expected output files are already normalized.')
        else:
            print(f'\n{total_updated} {label}expected output file(s) normalized.')
        return 0

    if args.fixture:
        # Try .fwf first, then .fwb
        fixture = None
        for ext in ('.fwf', '.fwb'):
            candidate = fixtures_dir / f'{args.fixture}{ext}'
            if candidate.exists():
                fixture = candidate
                break
        if fixture is None:
            print(f'Fixture not found: {args.fixture}(.fwf/.fwb)', file=sys.stderr)
            return 1
        fixtures = [fixture]
    else:
        fixtures = sorted(
            [*fixtures_dir.glob('*.fwf'), *fixtures_dir.glob('*.fwb')],
            key=lambda p: p.stem,
        )
        if not fixtures:
            print(
                f'No {label}fixtures found in {fixtures_dir.relative_to(TESTS_DIR.parent)}/',
                file=sys.stderr,
            )
            return 1

    total_updated = 0
    skipped_reference = 0
    for fwf_path in fixtures:
        for platform in platforms:
            if is_cpp_reference(fwf_path, platform, args.private):
                skipped_reference += 1
                print(
                    f'{fwf_path.stem} ({platform}): SKIPPED, this is the C++ '
                    'reference output. Re-import it from the fwbuilder tree '
                    'and run --normalize-only instead.'
                )
                continue
            print(f'{fwf_path.stem} ({platform}):')
            updated = compile_and_update(
                fwf_path, platform, expected_output_dir=expected_output_dir
            )
            total_updated += len(updated)

    print(f'\n{total_updated} expected output file(s) updated.')
    if skipped_reference:
        print(f'{skipped_reference} C++ reference fixture(s) left untouched.')
    # Asking for nothing but the reference is a request the script refuses,
    # so say so with a non-zero exit instead of a silent no-op.
    if skipped_reference and total_updated == 0:
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
