"""Allow `python -m superphreak ...` invocation cleanly without runpy warnings."""

from __future__ import annotations

from superphreak.cli.main import main

if __name__ == "__main__":
    raise SystemExit(main())
