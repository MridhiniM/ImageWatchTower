"""Command-line entry point. Subcommands arrive from M1 onwards (SPEC section 7)."""

import argparse
from collections.abc import Sequence

from imgwatch import __version__


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="imgwatch",
        description="Keep an SBOM per container image and re-check it for new vulnerabilities.",
    )
    parser.add_argument("--version", action="version", version=f"imgwatch {__version__}")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    build_parser().parse_args(argv)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
