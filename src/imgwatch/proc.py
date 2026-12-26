"""Running external tools (Syft, Grype) safely, and the errors imgwatch reports.

Every call passes arguments as a list, has a timeout, and gets a clean environment.
Tool output is untrusted: it is decoded with replacement characters and never
passed to a shell.
"""

import os
import re
import subprocess
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

# Exit codes (SPEC section 5.5: a failed scan must never look like "no findings").
EXIT_OK = 0
EXIT_FINDINGS = 1  # scan succeeded and --fail-on threshold was reached
EXIT_USAGE = 2  # bad arguments, invalid image name, bad configuration
EXIT_SCAN_FAILED = 3  # image not found, network, timeout, tool crash, bad tool output
EXIT_DB = 4  # vulnerability DB outdated, missing or could not be updated

# Environment variables passed through to the tools. Everything else, including any
# inherited GRYPE_* or SYFT_* setting, is dropped.
PASSTHROUGH_ENV = frozenset(
    {
        "PATH",
        "HOME",
        "TMPDIR",
        "DOCKER_CONFIG",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "no_proxy",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
    }
)


class ImgwatchError(Exception):
    """An expected failure, with a one-line message and the exit code to use."""

    exit_code = EXIT_SCAN_FAILED

    def __init__(self, message: str, detail: str = "") -> None:
        super().__init__(message)
        self.message = message
        self.detail = detail


class InvalidInput(ImgwatchError):
    exit_code = EXIT_USAGE


class ScanFailed(ImgwatchError):
    exit_code = EXIT_SCAN_FAILED


class ToolNotFound(ScanFailed):
    pass


class ToolTimeout(ScanFailed):
    pass


class BadToolOutput(ScanFailed):
    pass


class DatabaseError(ImgwatchError):
    exit_code = EXIT_DB


@dataclass(frozen=True)
class Completed:
    returncode: int
    stdout: str
    stderr: str


def clean_env(
    overrides: Mapping[str, str], environ: Mapping[str, str] | None = None
) -> dict[str, str]:
    source = os.environ if environ is None else environ
    env = {k: v for k, v in source.items() if k in PASSTHROUGH_ENV}
    env.update(overrides)
    return env


def run(args: Sequence[str], *, timeout: float, env: Mapping[str, str]) -> Completed:
    tool = Path(args[0]).name
    try:
        cp = subprocess.run(  # noqa: S603 -- list args, no shell, validated inputs
            list(args),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=dict(env),
            check=False,
        )
    except FileNotFoundError as e:
        raise ToolNotFound(f"{tool} not found at {args[0]}; run `make tools`") from e
    except subprocess.TimeoutExpired as e:
        raise ToolTimeout(f"{tool} did not finish within {timeout:g} seconds") from e
    return Completed(cp.returncode, cp.stdout, cp.stderr)


_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def printable(text: str) -> str:
    """Make untrusted text safe for a terminal: no escape sequences or control chars."""
    return _CONTROL.sub("?", text)


def error_summary(stderr: str, limit: int = 300) -> str:
    """The most useful line of a tool's stderr, made printable and shortened."""
    lines = [ln.strip() for ln in stderr.splitlines() if ln.strip()]
    errors = [ln for ln in lines if "ERROR" in ln]
    # Syft lists one reason per resolver under the ERROR line; the first reason is
    # the registry one, which is the interesting one.
    reasons = [ln for ln in lines if ln.startswith("- ")]
    line = reasons[0][2:] if reasons else (errors[0] if errors else (lines[-1] if lines else ""))
    line = printable(line)
    return line if len(line) <= limit else line[: limit - 3] + "..."
