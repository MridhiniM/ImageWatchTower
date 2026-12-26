"""Trim raw Syft and Grype JSON (from capture-fixtures.sh) into small committed fixtures.

Only drops entries; never edits a value. Selection is deterministic so a re-run on the
same raw files gives the same output.

Usage: uv run python scripts/trim_fixtures.py tests/fixtures/raw/<name>
  (reads <name>.syft.json, <name>.grype.json, <name>.capture.txt;
   writes tests/fixtures/<name>.{syft,grype,meta}.json)
"""

import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

FIXTURES = Path(__file__).resolve().parent.parent / "tests" / "fixtures"

DROPPED = [
    "syft: top-level 'files'",
    "syft: artifacts not referenced by a kept Grype match",
    "syft: 'metadata.files' inside each kept artifact",
    "syft: artifactRelationships unless both ends are kept artifacts",
    "grype: matches not selected (see selection)",
    "syft and grype: 'descriptor.configuration' (echoes local paths)",
    "grype: 'descriptor.db.status.path' and the capture log's 'Path:' line (local path)",
]


def _without_local_paths(descriptor: dict[str, Any]) -> dict[str, Any]:
    out = {k: v for k, v in descriptor.items() if k != "configuration"}
    if "db" in out:
        status = {k: v for k, v in out["db"]["status"].items() if k != "path"}
        out["db"] = {**out["db"], "status": status}
    return out


SELECTION = (
    "all known-exploited matches; plus, for each severity, the highest-risk match per "
    "fix state; plus every match with no EPSS. Ties broken by vulnerability id, package."
)


def _key(m: dict[str, Any]) -> tuple[float, str, str]:
    return (-float(m["vulnerability"]["risk"]), m["vulnerability"]["id"], m["artifact"]["name"])


def select_matches(matches: list[dict[str, Any]]) -> list[dict[str, Any]]:
    chosen: dict[int, dict[str, Any]] = {}
    for i, m in enumerate(matches):
        v = m["vulnerability"]
        if v.get("knownExploited") or not v.get("epss"):
            chosen[i] = m
    seen: set[tuple[str, str]] = set()
    for i, m in sorted(enumerate(matches), key=lambda im: _key(im[1])):
        v = m["vulnerability"]
        bucket = (v["severity"], v["fix"]["state"])
        if bucket not in seen:
            seen.add(bucket)
            chosen[i] = m
    return [chosen[i] for i in sorted(chosen, key=lambda i: _key(matches[i]))]


def trim_syft(syft: dict[str, Any], keep_ids: set[str]) -> dict[str, Any]:
    out = {k: v for k, v in syft.items() if k != "files"}
    out["descriptor"] = _without_local_paths(syft["descriptor"])
    artifacts = []
    for a in syft["artifacts"]:
        if a["id"] in keep_ids:
            a = dict(a)
            if isinstance(a.get("metadata"), dict):
                a["metadata"] = {k: v for k, v in a["metadata"].items() if k != "files"}
            artifacts.append(a)
    out["artifacts"] = artifacts
    out["artifactRelationships"] = [
        r
        for r in syft["artifactRelationships"]
        if r["parent"] in keep_ids and r["child"] in keep_ids
    ]
    return out


def main(prefix: str) -> None:
    base = Path(prefix)
    name = base.name
    syft = json.loads(base.with_name(f"{name}.syft.json").read_text())
    grype = json.loads(base.with_name(f"{name}.grype.json").read_text())
    capture = base.with_name(f"{name}.capture.txt").read_text()

    matches = select_matches(grype["matches"])
    keep_ids = {m["artifact"]["id"] for m in matches}
    grype_out = {
        **grype,
        "descriptor": _without_local_paths(grype["descriptor"]),
        "matches": matches,
    }
    syft_out = trim_syft(syft, keep_ids)

    src = syft["source"]["metadata"]
    meta = {
        "note": "Real scanner output, trimmed. Not simulated.",
        "image": src["userInput"],
        "platform": f"{src['os']}/{src['architecture']}",
        "index_digest_repo_digests": src["repoDigests"],
        "platform_manifest_digest": src["manifestDigest"],
        "syft_version": syft["descriptor"]["version"],
        "grype_version": grype["descriptor"]["version"],
        "grype_db": grype_out["descriptor"]["db"]["status"],
        "capture_log": [ln for ln in capture.splitlines() if not ln.startswith("Path:")],
        "raw_counts": {
            "syft_artifacts": len(syft["artifacts"]),
            "grype_matches": len(grype["matches"]),
        },
        "kept_counts": {
            "syft_artifacts": len(syft_out["artifacts"]),
            "grype_matches": len(matches),
        },
        "selection": SELECTION,
        "dropped": DROPPED,
        "trim_command": f"uv run python scripts/trim_fixtures.py {prefix}",
        "trimmed_at_utc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }

    for suffix, doc in (("syft", syft_out), ("grype", grype_out), ("meta", meta)):
        path = FIXTURES / f"{name}.{suffix}.json"
        path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
        print(f"{path.relative_to(FIXTURES.parent.parent)}  {path.stat().st_size:>8} bytes")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
