import shutil
from pathlib import Path

import pytest

from imgwatch.proc import (
    ToolNotFound,
    ToolTimeout,
    clean_env,
    error_summary,
    printable,
    run,
    short_error,
    without_nul,
    worst_exit,
)


def test_clean_env_keeps_only_safe_variables() -> None:
    environ = {
        "PATH": "/usr/bin",
        "HOME": "/home/me",
        "DOCKER_CONFIG": "/home/me/.docker",
        "HTTPS_PROXY": "http://proxy:3128",
        "no_proxy": "localhost",
        "SSL_CERT_FILE": "/etc/ca.pem",
        "GRYPE_DB_VALIDATE_AGE": "false",
        "GRYPE_DB_CACHE_DIR": "/repo/.frozen-db",
        "SYFT_REGISTRY_AUTH_PASSWORD": "secret",
        "AWS_SECRET_ACCESS_KEY": "secret",
    }
    env = clean_env({"GRYPE_DB_AUTO_UPDATE": "false"}, environ)
    assert env == {
        "PATH": "/usr/bin",
        "HOME": "/home/me",
        "DOCKER_CONFIG": "/home/me/.docker",
        "HTTPS_PROXY": "http://proxy:3128",
        "no_proxy": "localhost",
        "SSL_CERT_FILE": "/etc/ca.pem",
        "GRYPE_DB_AUTO_UPDATE": "false",
    }


def test_run_times_out() -> None:
    sleep = shutil.which("sleep")
    assert sleep
    with pytest.raises(ToolTimeout, match="did not finish within 0.2 seconds"):
        run([sleep, "5"], timeout=0.2, env={})


def test_run_missing_tool(tmp_path: Path) -> None:
    with pytest.raises(ToolNotFound, match="make tools"):
        run([str(tmp_path / "no-such-tool")], timeout=5, env={})


def test_printable_removes_terminal_escapes() -> None:
    assert printable("ok\x1b[31mred\x07") == "ok?[31mred?"


def test_error_summary_prefers_registry_reason() -> None:
    stderr = (
        "[0003] ERROR could not determine source: errors occurred:\n"
        "  - oci-registry: first reason\n"
        "  - oci-model: second reason\n"
    )
    assert error_summary(stderr) == "oci-registry: first reason"


@pytest.mark.parametrize(
    ("codes", "expected"),
    [
        ([], 0),
        ([0, 0], 0),
        ([6], 6),
        ([3, 6], 3),  # a failed image beats a failed alert
        ([6, 3, 3], 3),
        ([4, 3], 4),  # outdated vulnerability DB beats a failed image
        ([3, 4, 6], 4),
        ([5, 4, 3, 6], 5),  # broken state database beats everything but usage
        ([2, 5], 2),
    ],
)
def test_worst_exit_precedence(codes: list[int], expected: int) -> None:
    assert worst_exit(codes) == expected


def test_worst_exit_rejects_unknown_codes() -> None:
    with pytest.raises(ValueError):
        worst_exit([7])


def test_short_error_drops_sql_and_parameters() -> None:
    class DataError(Exception):
        orig = ValueError("value too long for type character varying(300)\nDETAIL: more")

        def __str__(self) -> str:
            return "(psycopg) value too long\n[SQL: INSERT INTO findings ...]\n[parameters: {...}]"

    assert short_error(DataError()) == (
        "unexpected error: DataError: value too long for type character varying(300)"
    )
    assert short_error(KeyError("x")) == "unexpected error: KeyError: 'x'"
    assert short_error(RuntimeError()) == "unexpected error: RuntimeError"
    long = short_error(RuntimeError("y" * 1000))
    assert len(long) == 240 and long.endswith("...")
    assert short_error(RuntimeError("a\x1b[2Jb\x00")) == "unexpected error: RuntimeError: a?[2Jb?"


def test_without_nul_replaces_everywhere() -> None:
    doc = {"a\x00": ["x\x00y", {"n": "\x00"}], "k": 1, "f": None}
    assert without_nul(doc) == {"a�": ["x�y", {"n": "�"}], "k": 1, "f": None}


def test_error_summary_drops_tool_log_prefix() -> None:
    stderr = "[0000] ERROR failed to catalog: unable to decode sbom: sbom format not recognized\n"
    assert (
        error_summary(stderr)
        == "failed to catalog: unable to decode sbom: sbom format not recognized"
    )
