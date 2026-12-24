import pytest

from imgwatch import __version__
from imgwatch.cli import main


def test_version_flag_prints_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])

    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == f"imgwatch {__version__}"


def test_no_arguments_exits_zero() -> None:
    assert main([]) == 0
