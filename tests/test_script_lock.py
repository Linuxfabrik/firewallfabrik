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

"""Two runs of a generated script do not change the firewall at once.

Every command that changes the firewall takes a lock (flock) and waits
for it; the commands that only look do not.  "reload" runs "$0 start",
which must not wait for the lock its own parent holds.  The programs the
script calls do not get the descriptor of the lock (#193).
"""

import shutil
import subprocess  # nosec B404
import time
from pathlib import Path

import pytest

from tests.tool_probe import (
    CAN_ASK_IPTABLES,
    CAN_ASK_NFT,
    SKIP_REASON,
    SKIP_REASON_IPTABLES,
)

from .conftest import FIXTURES_DIR, _compile

PLATFORMS = [
    pytest.param(
        'ipt',
        marks=pytest.mark.skipif(not CAN_ASK_IPTABLES, reason=SKIP_REASON_IPTABLES),
    ),
    pytest.param('nft', marks=pytest.mark.skipif(not CAN_ASK_NFT, reason=SKIP_REASON)),
]

pytestmark = pytest.mark.skipif(shutil.which('flock') is None, reason='needs flock')

# How long the other holder keeps the lock, and how much of it a command
# that has to wait must at least have waited.
HOLD = 3
WAITED = 2


def _script(tmp_path, platform):
    return Path(
        _compile(FIXTURES_DIR / 'basic_accept_deny.fwf', 'fw-test', tmp_path, platform)
    )


def _run(tmp_path, script, command, *, hold=False, busybox=False):
    """Run *command* in a namespace, optionally while another process holds the lock.

    With *busybox*, the flock the script finds is the one of busybox: the
    script puts /bin and /usr/bin in front of the PATH, so the applet is
    bound over the binary in a mount namespace of its own.

    Returns the exit status, the seconds the command took and its output.
    """
    lock = tmp_path / 'fwf.lock'
    holder = f'flock {lock} sleep {HOLD} & sleep 0.5' if hold else ':'
    replace_flock = ':'
    if busybox:
        applet = tmp_path / 'flock'
        applet.write_text('#!/bin/sh\nexec busybox flock "$@"\n')
        applet.chmod(0o755)
        replace_flock = f'mount --bind {applet} {shutil.which("flock")} || exit 99'
    harness = f"""
        {replace_flock}
        export FWF_LOCK_FILE={lock}
        {holder}
        begin=$(date +%s%N)
        sh {script} {command} > {tmp_path}/said.txt 2>&1
        echo $? > {tmp_path}/status.txt
        echo $(( ($(date +%s%N) - begin) / 1000000 )) > {tmp_path}/took.txt
        wait
    """
    subprocess.run(  # nosec B603 B607
        ['unshare', '-rnm' if busybox else '-rn', 'sh', '-c', harness],
        capture_output=True,
        text=True,
        check=True,
        timeout=120,
    )
    return (
        int((tmp_path / 'status.txt').read_text()),
        int((tmp_path / 'took.txt').read_text()) / 1000,
        (tmp_path / 'said.txt').read_text(),
    )


@pytest.mark.parametrize('platform', PLATFORMS)
def test_a_command_that_changes_the_firewall_waits_for_the_lock(tmp_path, platform):
    script = _script(tmp_path, platform)
    status, took, said = _run(tmp_path, script, 'stop', hold=True)
    assert status == 0, said
    assert took >= WAITED, f'stop did not wait for the lock ({took:.1f}s)'


@pytest.mark.parametrize('platform', PLATFORMS)
def test_status_does_not_wait_for_the_lock(tmp_path, platform):
    script = _script(tmp_path, platform)
    _, took, said = _run(tmp_path, script, 'status', hold=True)
    assert took < WAITED, f'status waited for the lock ({took:.1f}s): {said}'


@pytest.mark.parametrize('platform', PLATFORMS)
def test_reload_does_not_wait_for_its_own_lock(tmp_path, platform):
    script = _script(tmp_path, platform)
    start = time.monotonic()
    status, _, said = _run(tmp_path, script, 'reload')
    assert status == 0, said
    assert time.monotonic() - start < 30, 'reload waited for the lock it holds'
    assert 'still holds' not in said, said


@pytest.mark.skipif(shutil.which('busybox') is None, reason='needs busybox')
@pytest.mark.parametrize('platform', PLATFORMS)
def test_the_flock_of_busybox_takes_the_lock_too(tmp_path, platform):
    """busybox flock has no -w, and OpenWrt has it first in the PATH (#232)."""
    script = _script(tmp_path, platform)
    status, _, said = _run(tmp_path, script, 'stop', busybox=True)
    assert status == 0, said
    assert 'still holds' not in said, said
    status, took, said = _run(tmp_path, script, 'stop', hold=True, busybox=True)
    assert status == 0, said
    assert took >= WAITED, f'stop did not wait for the lock ({took:.1f}s)'


@pytest.mark.skipif(shutil.which('logger') is None, reason='needs logger')
@pytest.mark.parametrize('platform', PLATFORMS)
def test_the_programs_the_script_calls_do_not_inherit_the_lock(tmp_path, platform):
    """With SELinux enforcing, every inherited descriptor is an AVC denial (#193).

    "logger" is replaced by a wrapper that notes whether it was handed
    descriptor 9 and whether the lock is held while it runs.
    """
    script = _script(tmp_path, platform)
    lock = tmp_path / 'fwf.lock'
    seen = tmp_path / 'seen.txt'
    real = shutil.which('logger')
    wrapper = tmp_path / 'logger'
    wrapper.write_text(
        '#!/bin/sh\n'
        f'if test -e /proc/$$/fd/9; then echo inherited >> {seen}; fi\n'
        f'if flock -n {lock} true; then echo free; else echo held; fi >> {seen}\n'
        f'exec {tmp_path}/logger.real "$@"\n'
    )
    wrapper.chmod(0o755)
    harness = f"""
        cp {real} {tmp_path}/logger.real || exit 99
        mount --bind {wrapper} {real} || exit 99
        export FWF_LOCK_FILE={lock}
        sh {script} start > {tmp_path}/said.txt 2>&1
        echo $? > {tmp_path}/status.txt
    """
    subprocess.run(  # nosec B603 B607
        ['unshare', '-rnm', 'sh', '-c', harness],
        capture_output=True,
        text=True,
        check=True,
        timeout=120,
    )
    said = (tmp_path / 'said.txt').read_text()
    assert int((tmp_path / 'status.txt').read_text()) == 0, said
    calls = seen.read_text().split()
    assert calls, 'the script did not call logger'
    assert 'inherited' not in calls, 'a program got the descriptor of the lock'
    assert 'free' not in calls, 'the lock was not held while the script worked'
