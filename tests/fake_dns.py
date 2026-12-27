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

"""A fixed resolver for the expected output tests.

The regression fixtures use DNSName objects that the compiler resolves at
compile time.  Asking the real DNS would make the expected output depend on the
network: answers change (www.google.com), names vanish, and a single failed
lookup on a CI runner fails every test that uses such a name.  The
compilation of the expected output tests and of
``update_expected_output.py`` therefore runs against this table.

Each name keeps the address families it had when the fixtures were
written, which is what the expected output encodes: an IPv4-only name
contributes nothing to an IPv6 pass, a name without any record is a failed
lookup.  The addresses come from the documentation ranges of RFC 5737 and
RFC 3849.
"""

import contextlib
import socket
from unittest import mock

# name -> {address family: addresses}.  A name that is missing here does
# not resolve.
FAKE_DNS = {
    '6bone.net': {
        socket.AF_INET: ['192.0.2.61'],
    },
    'linuxfabrik.ch': {
        socket.AF_INET: ['192.0.2.10'],
    },
    'ny6ix.net': {
        socket.AF_INET: ['192.0.2.66'],
    },
    'www.cnn.com': {
        socket.AF_INET: ['198.51.100.21', '198.51.100.22'],
        socket.AF_INET6: ['2001:db8:c::21', '2001:db8:c::22'],
    },
    'www.google.com': {
        socket.AF_INET: ['203.0.113.31', '203.0.113.32'],
        socket.AF_INET6: ['2001:db8:9::31', '2001:db8:9::32'],
    },
}


def _getaddrinfo(host, port, family=0, socktype=0, proto=0, flags=0):
    """Answer like :func:`socket.getaddrinfo`, from :data:`FAKE_DNS`."""
    records = FAKE_DNS.get(host, {})
    families = [family] if family else [socket.AF_INET, socket.AF_INET6]
    infos = []
    for af in families:
        for address in records.get(af, []):
            sockaddr = (address, port or 0)
            if af == socket.AF_INET6:
                sockaddr = (address, port or 0, 0, 0)
            infos.append((af, socktype or socket.SOCK_STREAM, proto, '', sockaddr))
    if not infos:
        raise socket.gaierror(socket.EAI_NONAME, 'Name or service not known')
    return infos


@contextlib.contextmanager
def fake_dns():
    """Resolve every name from :data:`FAKE_DNS` while the block runs."""
    with mock.patch.object(socket, 'getaddrinfo', _getaddrinfo):
        yield
