"""Allow ``python -m mcp_security_gateway``."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
