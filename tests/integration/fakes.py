"""Stand-ins for syft and grype that replay real captured output.

Behaviour comes from a JSON config file that tests rewrite between runs. Every call is
appended to a log, so tests can check, for example, that Syft was not asked to pull.
"""

import json
import stat
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"

# name -> (watchlist ref as in demo/watchlist.yaml, platform manifest digest)
IMAGES = {
    "nginx": "sha256:25dedae0aceb6b4fe5837a0acbacc6580453717f126a095aa05a3c6fcea14dd4",
    "redis": "sha256:226cbafc637cd58cf008bf87ec9d1548ad1b672ef4279433495bdff100cdb883",
    "python": "sha256:9fbdd2a1863384390d42ed34b454e81469bf4ac0572369105f780c10bc0d60cb",
}
FIXTURE_NAMES = {
    "nginx": "nginx-1.21.6-linux-amd64",
    "redis": "redis-6.2.6-linux-amd64",
    "python": "python-3.9.10-slim-linux-amd64",
}

_SCRIPT = """#!{python}
import json, sys, time
cfg = json.load(open({config!r}))
args = sys.argv[1:]
with open(cfg["log"], "a") as log:
    log.write({name!r} + " " + " ".join(args) + "\\n")

def act(spec):
    if spec.get("sleep"):
        time.sleep(spec["sleep"])
    if spec.get("stdout"):
        sys.stdout.write(open(spec["stdout"]).read())
    if spec.get("stderr"):
        sys.stderr.write(open(spec["stderr"]).read())
    sys.exit(spec.get("rc", 0))

if {name!r} == "syft":
    if args[:1] == ["version"]:
        print(json.dumps({{"application": "syft", "version": cfg["syft_version"]}}))
        sys.exit(0)
    ref = args[1].removeprefix("registry:")
    act(cfg["syft"].get(ref, {{"stderr": cfg["unknown_stderr"], "rc": 1}}))
else:
    if args[:2] == ["db", "update"]:
        act(cfg["grype_db_update"])
    sbom = json.load(open(args[0].removeprefix("sbom:")))
    act(cfg["grype"][sbom["source"]["metadata"]["manifestDigest"]])
"""


def fixture(name: str, kind: str) -> Path:
    return FIXTURES / f"{FIXTURE_NAMES[name]}.{kind}.json"


def error(name: str) -> Path:
    return FIXTURES / "errors" / f"{name}.stderr"


class FakeTools:
    def __init__(self, tmp: Path, refs: dict[str, str]) -> None:
        self.tmp = tmp
        self.config = tmp / "fake-tools.json"
        self.log = tmp / "fake-tools.log"
        self.syft = tmp / "syft"
        self.grype = tmp / "grype"
        self.refs = refs
        self.reset()
        for name, path in (("syft", self.syft), ("grype", self.grype)):
            path.write_text(
                _SCRIPT.format(python=sys.executable, config=str(self.config), name=name)
            )
            path.chmod(path.stat().st_mode | stat.S_IXUSR)

    def reset(self) -> None:
        self.cfg: dict[str, Any] = {
            "log": str(self.log),
            "syft_version": "1.58.0",
            "unknown_stderr": str(error("syft-tag-not-found")),
            "grype_db_update": {"rc": 0},
            "syft": {ref: {"stdout": str(fixture(n, "syft"))} for n, ref in self.refs.items()},
            "grype": {IMAGES[n]: {"stdout": str(fixture(n, "grype"))} for n in self.refs},
        }
        self.write()

    def write(self) -> None:
        self.config.write_text(json.dumps(self.cfg))

    def set_syft(self, name: str, **spec: Any) -> None:
        self.cfg["syft"][self.refs[name]] = {
            k: str(v) if isinstance(v, Path) else v for k, v in spec.items()
        }
        self.write()

    def set_grype(self, name: str, **spec: Any) -> None:
        self.cfg["grype"][IMAGES[name]] = {
            k: str(v) if isinstance(v, Path) else v for k, v in spec.items()
        }
        self.write()

    def set_db_update(self, **spec: Any) -> None:
        self.cfg["grype_db_update"] = {
            k: str(v) if isinstance(v, Path) else v for k, v in spec.items()
        }
        self.write()

    def calls(self) -> list[str]:
        return self.log.read_text().splitlines() if self.log.exists() else []

    def derived_grype(self, name: str, label: str, drop_first: int = 0, **descriptor: str) -> Path:
        """DERIVED test data: the real fixture with matches dropped or versions changed.

        Dropping matches yields a real subset; changing descriptor versions only
        simulates a scanner upgrade. Never adds or edits a vulnerability.
        """
        doc = json.loads(fixture(name, "grype").read_text())
        doc["matches"] = doc["matches"][drop_first:]
        doc["descriptor"].update(descriptor)
        path = self.tmp / f"{name}-{label}.grype.json"
        path.write_text(json.dumps(doc))
        return path

    def derived_syft(self, name: str, label: str, **descriptor: str) -> Path:
        doc = json.loads(fixture(name, "syft").read_text())
        doc["descriptor"].update(descriptor)
        path = self.tmp / f"{name}-{label}.syft.json"
        path.write_text(json.dumps(doc))
        return path

    def mutated(self, name: str, kind: str, label: str, mutate: Callable[[Any], None]) -> Path:
        """DERIVED test data: the real fixture with one targeted change, for edge cases
        real images can produce (odd bytes, very long versions). The caller labels it."""
        doc = json.loads(fixture(name, kind).read_text())
        mutate(doc)
        path = self.tmp / f"{name}-{label}.{kind}.json"
        path.write_text(json.dumps(doc))
        return path
