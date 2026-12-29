import copy
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import pytest

from imgwatch import sbom
from imgwatch.config import Settings
from imgwatch.proc import BadToolOutput, Completed, InvalidInput, ScanFailed
from imgwatch.sbom import (
    create_sbom,
    parse_reference,
    parse_syft,
    validate_image_ref,
    validate_platform,
)

from .conftest import SYFT_JSON, error_text

DIGEST = "sha256:" + "a" * 64


@pytest.mark.parametrize(
    "ref",
    [
        "nginx",
        "nginx:1.21.6",
        "library/nginx",
        f"nginx@{DIGEST}",
        f"nginx:1.21.6@{DIGEST}",
        "localhost:5001/imgwatch/api:abc123",
        "kind-registry:5000/imgwatch/scanner:dev",
        "us-central1-docker.pkg.dev/my-project/image-watchtower/api:1",
        "ghcr.io/org/repo_name/img-name:v1.2.3-rc.1",
    ],
)
def test_valid_image_refs(ref: str) -> None:
    assert validate_image_ref(ref) == ref


@pytest.mark.parametrize(
    "ref",
    [
        "",
        "-o",
        "--output=/tmp/x",
        "dir:/etc",
        "file:/etc/passwd",
        "docker-archive:/tmp/x.tar",
        "NGINX",
        "nginx:",
        "nginx;rm -rf /",
        "nginx $(id)",
        "nginx\n",
        "../etc/passwd",
        "nginx:tag with space",
        "nginx:tågé",  # non-ASCII letters
        "nginx:١٢٣",  # Arabic-Indic digits, which \w would accept
        "nginx:１",  # fullwidth digit
        "nginx@sha256:short",
        "a" * 600,
    ],
)
def test_invalid_image_refs(ref: str) -> None:
    with pytest.raises(InvalidInput):
        validate_image_ref(ref)


@pytest.mark.parametrize("p", ["linux/amd64", "linux/arm64", "linux/arm64/v8", "linux/arm/v7"])
def test_valid_platforms(p: str) -> None:
    validate_platform(p)


@pytest.mark.parametrize("p", ["amd64", "linux", "linux/amd64;id", "-x/y", "linux/AMD64"])
def test_invalid_platforms(p: str) -> None:
    with pytest.raises(InvalidInput):
        validate_platform(p)


def test_parse_real_syft_output(syft_doc: Any) -> None:
    s = parse_syft(syft_doc, "linux/amd64")
    assert s.platform == "linux/amd64"
    # Verified against Docker Hub: 2bca... is the multi-platform index for the tag,
    # 25de... is its linux/amd64 manifest.
    assert s.manifest_digest == (
        "sha256:25dedae0aceb6b4fe5837a0acbacc6580453717f126a095aa05a3c6fcea14dd4"
    )
    assert s.repo_digests == (
        "index.docker.io/library/nginx@sha256:"
        "2bcabc23b45489fb0885d69a06ba1d648aeda973fae7bb981bafbb884165e514",
    )
    assert s.syft_version == "1.58.0"
    assert s.package_count == 13  # trimmed fixture; the full image has 143


def test_parse_syft_platform_mismatch(syft_doc: Any) -> None:
    with pytest.raises(ScanFailed, match="asked for linux/arm64 but the image is linux/amd64"):
        parse_syft(syft_doc, "linux/arm64")


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d["source"]["metadata"].pop("manifestDigest"),
        lambda d: d["source"]["metadata"].update(manifestDigest="sha256:xyz"),
        lambda d: d["source"]["metadata"].update(repoDigests=["nginx:latest"]),
        lambda d: d["source"].update(type="directory"),
        lambda d: d["descriptor"].update(name="other"),
        lambda d: d.update(artifacts=None),
    ],
)
def test_parse_syft_rejects_unexpected_output(syft_doc: Any, mutate: Any) -> None:
    doc = copy.deepcopy(syft_doc)
    mutate(doc)
    with pytest.raises(BadToolOutput):
        parse_syft(doc, "linux/amd64")


class FakeRun:
    """Replaces proc.run inside sbom.py; records every call."""

    def __init__(self, results: list[Completed]) -> None:
        self.results = results
        self.calls: list[tuple[list[str], Mapping[str, str]]] = []

    def __call__(self, args: Sequence[str], *, timeout: float, env: Mapping[str, str]) -> Completed:
        self.calls.append((list(args), env))
        return self.results.pop(0)


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(syft="/x/syft", grype="/x/grype", grype_db_dir=tmp_path)


def test_create_sbom_pulls_from_registry_only(
    monkeypatch: pytest.MonkeyPatch, settings: Settings
) -> None:
    fake = FakeRun([Completed(0, SYFT_JSON.read_text(), "")])
    monkeypatch.setattr(sbom, "run", fake)
    create_sbom("nginx:1.21.6", "linux/amd64", settings)
    args, env = fake.calls[0]
    assert args == [
        "/x/syft",
        "scan",
        "registry:nginx:1.21.6",
        "--platform",
        "linux/amd64",
        "-o",
        "syft-json",
    ]
    assert env["SYFT_CHECK_FOR_APP_UPDATE"] == "false"


@pytest.mark.parametrize(
    ("fixture", "message"),
    [
        ("syft-tag-not-found", "image not found or access denied: nginx:1.21.6"),
        ("syft-repo-not-found", "image not found or access denied"),
        ("syft-no-network", "cannot reach the registry"),
        ("syft-no-platform", "has no linux/amd64 variant"),
    ],
)
def test_real_syft_errors_are_classified(
    monkeypatch: pytest.MonkeyPatch, settings: Settings, fixture: str, message: str
) -> None:
    monkeypatch.setattr(sbom, "run", FakeRun([Completed(1, "", error_text(fixture))]))
    with pytest.raises(ScanFailed, match=message) as exc:
        create_sbom("nginx:1.21.6", "linux/amd64", settings)
    assert exc.value.detail  # the tool's reason is kept for -v


# SYNTHETIC: we have not captured a real 429 yet. This is the registry API error
# code (TOOMANYREQUESTS) in the same shape as Syft's other registry errors.
RATE_LIMITED = (
    "[0001] ERROR could not determine source:\n"
    "  - oci-registry: GET https://index.docker.io/v2/library/nginx/manifests/1.21.6: "
    "TOOMANYREQUESTS: You have reached your pull rate limit.\n"
)


def test_rate_limit_retries_with_backoff(
    monkeypatch: pytest.MonkeyPatch, settings: Settings
) -> None:
    fake = FakeRun([Completed(1, "", RATE_LIMITED)] * 2 + [Completed(0, SYFT_JSON.read_text(), "")])
    monkeypatch.setattr(sbom, "run", fake)
    sleeps: list[float] = []
    create_sbom("nginx:1.21.6", "linux/amd64", settings, sleep=sleeps.append)
    assert sleeps == [2.0, 4.0]


def test_rate_limit_gives_up(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    monkeypatch.setattr(sbom, "run", FakeRun([Completed(1, "", RATE_LIMITED)] * 4))
    with pytest.raises(ScanFailed, match="rate limit"):
        create_sbom("nginx:1.21.6", "linux/amd64", settings, sleep=lambda _: None)


def test_syft_garbage_output(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    monkeypatch.setattr(sbom, "run", FakeRun([Completed(0, "not json", "")]))
    with pytest.raises(BadToolOutput):
        create_sbom("nginx:1.21.6", "linux/amd64", settings)


@pytest.mark.parametrize(
    ("ref", "repository", "tag", "digest"),
    [
        ("nginx", "docker.io/library/nginx", None, None),
        ("nginx:1.21.6", "docker.io/library/nginx", "1.21.6", None),
        ("library/nginx", "docker.io/library/nginx", None, None),
        ("index.docker.io/library/nginx", "docker.io/library/nginx", None, None),
        ("registry-1.docker.io/bitnami/redis:7", "docker.io/bitnami/redis", "7", None),
        (f"nginx:1.21.6@{DIGEST}", "docker.io/library/nginx", "1.21.6", DIGEST),
        ("localhost:5001/imgwatch/api:dev", "localhost:5001/imgwatch/api", "dev", None),
        ("kind-registry:5000/imgwatch/scanner", "kind-registry:5000/imgwatch/scanner", None, None),
        ("ghcr.io/org/img", "ghcr.io/org/img", None, None),
    ],
)
def test_parse_reference(ref: str, repository: str, tag: str | None, digest: str | None) -> None:
    r = parse_reference(ref)
    assert (r.repository, r.tag, r.digest) == (repository, tag, digest)


def test_sbom_digests_are_normalised(syft_doc: Any) -> None:
    s = parse_syft(syft_doc, "linux/amd64")
    assert s.repository == "docker.io/library/nginx"
    assert s.index_digests == [
        (
            "docker.io/library/nginx",
            "sha256:2bcabc23b45489fb0885d69a06ba1d648aeda973fae7bb981bafbb884165e514",
        )
    ]


@pytest.mark.parametrize(
    ("ref", "plain_http"),
    [
        ("localhost:5001/imgwatch/api:dev", True),
        ("nginx:1.21.6", False),
        ("localhost:5002/imgwatch/api:dev", False),  # only the exact host:port listed
        ("ghcr.io/org/img:1", False),
    ],
)
def test_plain_http_only_for_listed_registries(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, ref: str, plain_http: bool
) -> None:
    settings = Settings(
        syft="/x/syft",
        grype="/x/grype",
        grype_db_dir=tmp_path,
        insecure_registries=frozenset({"localhost:5001"}),
    )
    fake = FakeRun([Completed(0, SYFT_JSON.read_text(), "")])
    monkeypatch.setattr(sbom, "run", fake)
    create_sbom(ref, "linux/amd64", settings)
    _, env = fake.calls[0]
    assert ("SYFT_REGISTRY_INSECURE_USE_HTTP" in env) is plain_http
