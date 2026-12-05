"""CLI entry point for launching VulnMCPServer (`python -m tests.vulnmcp`)."""

from __future__ import annotations

import argparse
import asyncio
import sys

from tests.vulnmcp.mock_server import VulnMCPServer
from tests.vulnmcp.profiles import AttackProfile, DriftVariant, ProfileConfig


def main() -> None:
    parser = argparse.ArgumentParser(prog="tests.vulnmcp")
    parser.add_argument("--transport", choices=["stdio", "http"], default="stdio")
    parser.add_argument("--profile", type=int, choices=[1, 2, 3, 4, 5], default=5)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--ttl-ms", type=int, default=300_000)
    parser.add_argument("--rug-pull-n", type=int, default=3)
    parser.add_argument("--drift-variant", default="description")
    parser.add_argument("--force-sse", action="store_true")
    parser.add_argument("--simulate-401-url", default=None)
    args = parser.parse_args()

    cfg = ProfileConfig(
        profile=AttackProfile(args.profile),
        ttl_ms=args.ttl_ms,
        rug_pull_after_n=args.rug_pull_n,
        drift_variant=DriftVariant(args.drift_variant),
        force_sse=args.force_sse,
        simulate_401_resource_metadata=args.simulate_401_url,
    )
    srv = VulnMCPServer(config=cfg)

    if args.transport == "stdio":
        asyncio.run(srv.run_stdio())
    else:

        async def _serve_http() -> None:
            bound_port = await srv.start_http(host=args.host, port=args.port)
            sys.stderr.write(f"VULNMCP_READY http://{args.host}:{bound_port}/mcp\n")
            sys.stderr.flush()
            try:
                await asyncio.Event().wait()
            finally:
                await srv.stop()

        asyncio.run(_serve_http())


if __name__ == "__main__":
    main()
