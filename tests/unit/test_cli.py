import io
from pathlib import Path
from typing import Any

import pytest

from imgwatch import __version__, cli, scanner
from imgwatch.cli import main
from imgwatch.proc import EXIT_DB, EXIT_FINDINGS, EXIT_OK, EXIT_SCAN_FAILED, EXIT_USAGE

from .conftest import ERRORS, FIXTURE_NOW, GRYPE_JSON, SYFT_JSON, fake_tool


def test_version_flag_prints_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])

    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == f"imgwatch {__version__}"


def test_no_arguments_prints_help() -> None:
    out = io.StringIO()
    assert main([], out=out) == 0
    assert "scan" in out.getvalue()


@pytest.fixture
def tools(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """Point imgwatch at fake syft/grype that replay the real captured output."""
    monkeypatch.setattr(scanner, "utcnow", lambda: FIXTURE_NOW)
    monkeypatch.setenv("IMGWATCH_GRYPE_DB_DIR", str(tmp_path / "db"))

    def install(**overrides: Any) -> None:
        syft = {"stdout": SYFT_JSON, **overrides.get("syft", {})}
        grype = {"stdout": GRYPE_JSON, **overrides.get("grype", {})}
        monkeypatch.setenv("IMGWATCH_SYFT", str(fake_tool(tmp_path / "syft", **syft)))
        monkeypatch.setenv("IMGWATCH_GRYPE", str(fake_tool(tmp_path / "grype", **grype)))

    install()
    return {"install": install, "tmp": tmp_path}


def test_scan_prints_real_findings(tools: dict[str, Any]) -> None:
    out = io.StringIO()
    assert main(["scan", "nginx:1.21.6"], out=out) == EXIT_OK
    text = out.getvalue()
    assert "Platform:  linux/amd64" in text
    assert "sha256:25dedae0aceb6b4fe5837a0acbacc6580453717f126a095aa05a3c6fcea14dd4" in text
    assert "nginx@sha256:2bcabc23b45489fb0885d69a06ba1d648aeda973fae7bb981bafbb884165e514" in text
    assert "syft 1.58.0, grype 0.124.0" in text
    assert "CVE-2023-4863" in text
    assert "20 findings" in text
    assert "6 known exploited" in text


def test_fail_on_threshold(tools: dict[str, Any]) -> None:
    assert main(["scan", "nginx:1.21.6", "--fail-on", "critical"], out=io.StringIO()) == (
        EXIT_FINDINGS
    )


def test_scan_with_no_findings_exits_zero(tools: dict[str, Any]) -> None:
    empty = tools["tmp"] / "empty.grype.json"
    empty.write_text(GRYPE_JSON.read_text().replace('"matches": [', '"matches": [], "x": ['))
    tools["install"](grype={"stdout": empty})
    out = io.StringIO()
    assert main(["scan", "nginx:1.21.6", "--fail-on", "low"], out=out) == EXIT_OK
    assert "0 findings (none)" in out.getvalue()


# case -> (fake tool overrides, image argument, expected exit code)
FAILURES: dict[str, tuple[dict[str, Any], str, int]] = {
    "invalid image name": ({}, "dir:/etc", EXIT_USAGE),
    "image not found": (
        {"syft": {"stdout": None, "stderr": ERRORS / "syft-tag-not-found.stderr", "rc": 1}},
        "nginx:1.21.6",
        EXIT_SCAN_FAILED,
    ),
    "no network": (
        {"syft": {"stdout": None, "stderr": ERRORS / "syft-no-network.stderr", "rc": 1}},
        "registry.invalid/x/y:1",
        EXIT_SCAN_FAILED,
    ),
    "syft prints garbage": (
        {"syft": {"stdout": ERRORS / "grype-no-db.stderr"}},
        "nginx:1.21.6",
        EXIT_SCAN_FAILED,
    ),
    "db update fails": (
        {
            "grype": {
                "db_update_rc": 1,
                "db_update_stderr": ERRORS / "grype-db-update-no-network.stderr",
            }
        },
        "nginx:1.21.6",
        EXIT_DB,
    ),
    "db too old": (
        {"grype": {"stdout": None, "stderr": ERRORS / "grype-db-too-old.stderr", "rc": 1}},
        "nginx:1.21.6",
        EXIT_DB,
    ),
    "grype prints nothing": ({"grype": {"stdout": None}}, "nginx:1.21.6", EXIT_SCAN_FAILED),
    "grype exits 0 with an error": (
        {"grype": {"stdout": None, "stderr": ERRORS / "grype-bad-sbom.stderr"}},
        "nginx:1.21.6",
        EXIT_SCAN_FAILED,
    ),
}


@pytest.mark.parametrize("case", FAILURES)
def test_failed_scan_never_looks_like_success(
    tools: dict[str, Any], capsys: pytest.CaptureFixture[str], case: str
) -> None:
    overrides, image, expected = FAILURES[case]
    tools["install"](**overrides)
    out = io.StringIO()
    rc = main(["scan", image, "--fail-on", "critical"], out=out)
    assert rc == expected
    assert rc not in (EXIT_OK, EXIT_FINDINGS)
    assert out.getvalue() == ""  # no table, no "0 findings"
    assert capsys.readouterr().err.startswith("imgwatch: error: ")


def test_unexpected_crash_is_a_failure(
    tools: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*_: Any, **__: Any) -> None:
        raise RuntimeError("bug")

    monkeypatch.setattr(cli, "create_sbom", boom)
    assert main(["scan", "nginx:1.21.6"], out=io.StringIO()) == EXIT_SCAN_FAILED


def test_frozen_db_is_refused(tools: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("IMGWATCH_GRYPE_DB_DIR", str(tools["tmp"] / ".frozen-db"))
    assert main(["scan", "nginx:1.21.6"], out=io.StringIO()) == EXIT_USAGE
