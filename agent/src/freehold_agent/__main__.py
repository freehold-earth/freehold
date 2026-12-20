"""Freehold agent entry point: serves the FastAPI coordination app via uvicorn."""

from __future__ import annotations

import uvicorn

from freehold_agent.api import create_app
from freehold_agent.config import AgentConfig
from freehold_agent.tls import require_paired_key_exchange, server_context


def serve(config: AgentConfig) -> None:
    """Serve the coordination API over TLS where the configuration says.

    Args:
        config: The agent's configuration; its host, port, certificate and key
            are what the API is served with.

    Raises:
        ValueError: If the configuration names no certificate and key to
            serve with; the API is never served in cleartext.
            Also if TLS in this process would offer a version earlier than
            TLS 1.3, or a key exchange with no post-quantum half.
    """
    if config.tls_cert_file is None or config.tls_key_file is None:
        raise ValueError(
            "FREEHOLD_TLS_CERT_FILE and FREEHOLD_TLS_KEY_FILE must name the agent's "
            "certificate and key: the API is served over TLS only"
        )
    app = create_app(config)
    require_paired_key_exchange(config.trust_store())
    uvicorn.run(
        app,
        host=config.host,
        port=config.port,
        ssl_certfile=config.tls_cert_file,
        ssl_keyfile=config.tls_key_file,
        ssl_context_factory=server_context,
    )


def main() -> None:
    """Start the agent from the environment, or say in one line why it cannot.

    A setting outside its set, a missing certificate, key or CA file, TLS
    settings that are not in force, and a port already taken all end the same
    way: one line naming the cause.
    """
    try:
        serve(AgentConfig.from_env())
    except (ValueError, OSError) as exc:
        raise SystemExit(f"freehold-agent: {exc}") from exc


if __name__ == "__main__":
    main()
