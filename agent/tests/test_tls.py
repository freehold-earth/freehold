"""The agent's check that its TLS offers TLS 1.3 with paired key exchanges only."""

from __future__ import annotations

import os
import ssl
import subprocess
import sys

import pytest

from freehold_agent.__main__ import serve
from freehold_agent.config import AgentConfig, trust_store
from freehold_agent.tls import (
    PAIRED_GROUPS,
    SETTINGS_FILE,
    offered,
    server_context,
)

_REPORT = (
    "import ssl, sys\n"
    "from freehold_agent.config import trust_store\n"
    "from freehold_agent.tls import offered, require_paired_key_exchange\n"
    "context = trust_store(None)\n"
    "if sys.argv[1:] == ['tls1.2']:\n"
    "    context.minimum_version = ssl.TLSVersion.TLSv1_2\n"
    "print(offered(context))\n"
    "require_paired_key_exchange(context)\n"
)


def _run(settings: str | None, *arguments: str) -> subprocess.CompletedProcess[str]:
    """Run the check in a fresh process, since OpenSSL reads its settings once."""
    env = {k: v for k, v in os.environ.items() if k != "OPENSSL_CONF"}
    if settings is not None:
        env["OPENSSL_CONF"] = settings
    return subprocess.run(
        [sys.executable, "-c", _REPORT, *arguments],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_with_the_settings_file_only_tls_1_3_and_paired_key_exchanges_are_offered() -> None:
    result = _run(str(SETTINGS_FILE))
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == str(([0x0304], [0x11ED, 0x11EC, 0x11EB]))
    assert set(PAIRED_GROUPS) == {0x11ED, 0x11EC, 0x11EB}


def test_without_the_settings_file_the_check_fails_and_names_the_fix() -> None:
    result = _run(None)
    assert result.returncode != 0
    assert f"OPENSSL_CONF={SETTINGS_FILE}" in result.stderr


def test_a_context_that_allows_tls_1_2_fails_the_check_even_with_the_settings_file() -> None:
    result = _run(str(SETTINGS_FILE), "tls1.2")
    assert result.returncode != 0
    assert "earlier than TLS 1.3" in result.stderr


def test_the_api_is_served_with_tls_1_3_only() -> None:
    context = server_context(None, lambda: ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER))
    assert context.minimum_version is ssl.TLSVersion.TLSv1_3


@pytest.mark.skipif("OPENSSL_CONF" in os.environ, reason="the settings are in force here")
def test_the_agent_does_not_serve_while_a_classical_key_exchange_is_offered(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    served: list[object] = []
    monkeypatch.setattr("freehold_agent.__main__.uvicorn.run", lambda *a, **k: served.append(a))
    assert offered(trust_store(None))[0] == [0x0304]
    with pytest.raises(ValueError, match="post-quantum"):
        serve(AgentConfig(tls_cert_file=__file__, tls_key_file=__file__))
    assert served == []
