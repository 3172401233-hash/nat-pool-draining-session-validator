from __future__ import annotations

from .acceptance import main as acceptance_main


def main() -> int:
    return acceptance_main()


if __name__ == "__main__":
    raise SystemExit(main())
