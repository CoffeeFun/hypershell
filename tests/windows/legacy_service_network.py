#!/usr/bin/env python3
"""Check host-to-Core authentication, SSE, shutdown and endpoint cleanup."""

from legacy_service import main


if __name__ == "__main__":
    raise SystemExit(main(network=True))
