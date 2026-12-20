"""The key exchanges this process offers over TLS.

Every connection the agent makes or accepts must use a key exchange that
pairs a classical exchange with ML-KEM, so that a recorded session stays
private if either half is later broken. Only TLS 1.3 has such exchanges.
OpenSSL takes the key exchanges from a settings file, each context sets its
own lowest version, and this module checks that both are in force.
"""

from __future__ import annotations

import contextlib
import ssl
from collections.abc import Callable
from pathlib import Path

# The paired key exchanges of RFC 10024, by their registered numbers.
PAIRED_GROUPS = {
    0x11EB: "SecP256r1MLKEM768",
    0x11EC: "X25519MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
}

# The OpenSSL settings that restrict the process to PAIRED_GROUPS.
SETTINGS_FILE = Path(__file__).with_name("openssl.cnf")

_SUPPORTED_GROUPS = 10
_SUPPORTED_VERSIONS = 43
_TLS_1_3 = 0x0304


def offered(context: ssl.SSLContext) -> tuple[list[int], list[int]]:
    """What a client using ``context`` offers a server.

    Returns:
        The TLS versions and the key exchanges, each by registered number.
    """
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    client = context.wrap_bio(incoming, outgoing, server_hostname="localhost")
    with contextlib.suppress(ssl.SSLWantReadError):
        client.do_handshake()
    extensions = _extensions(outgoing.read())
    versions = extensions.get(_SUPPORTED_VERSIONS, b"")[1:]
    groups = extensions.get(_SUPPORTED_GROUPS, b"")[2:]
    return _numbers(versions), _numbers(groups)


def require_paired_key_exchange(context: ssl.SSLContext) -> None:
    """Confirm that a client using ``context`` offers TLS 1.3 with paired key exchanges only.

    Raises:
        ValueError: It would offer an earlier TLS version or a classical-only
            key exchange, or offers no paired one.
    """
    versions, groups = offered(context)
    if versions != [_TLS_1_3]:
        raise ValueError("TLS in this process would accept a version earlier than TLS 1.3")
    if not groups or any(group not in PAIRED_GROUPS for group in groups):
        raise ValueError(
            "TLS in this process would accept a key exchange with no post-quantum half: "
            f"set OPENSSL_CONF={SETTINGS_FILE} before starting the agent"
        )


def server_context(_config: object, default: Callable[[], ssl.SSLContext]) -> ssl.SSLContext:
    """The context the agent's API is served with: the server's default, TLS 1.3 only."""
    context = default()
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    return context


def _numbers(pairs: bytes) -> list[int]:
    return [int.from_bytes(pairs[i : i + 2]) for i in range(0, len(pairs), 2)]


def _extensions(hello: bytes) -> dict[int, bytes]:
    """The extensions of a TLS ClientHello record, by type."""
    position = 5 + 4 + 2 + 32  # Record header, handshake header, version, random.
    position += 1 + hello[position]  # Session ID.
    position += 2 + int.from_bytes(hello[position : position + 2])  # Cipher suites.
    position += 1 + hello[position]  # Compression methods.
    end = position + 2 + int.from_bytes(hello[position : position + 2])
    position += 2
    found: dict[int, bytes] = {}
    while position < end:
        kind = int.from_bytes(hello[position : position + 2])
        length = int.from_bytes(hello[position + 2 : position + 4])
        found[kind] = hello[position + 4 : position + 4 + length]
        position += 4 + length
    return found
