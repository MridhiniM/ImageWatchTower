"""SBOM generation with Syft, pulling straight from the registry (no Docker daemon)."""

import json
import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from imgwatch.config import Settings
from imgwatch.proc import (
    BadToolOutput,
    InvalidInput,
    ScanFailed,
    clean_env,
    error_summary,
    run,
    without_nul,
)

# Image reference grammar, from github.com/distribution/reference (no IPv6 hosts).
_DOMAIN_PART = r"(?:[a-zA-Z0-9]|[a-zA-Z0-9][a-zA-Z0-9-]*[a-zA-Z0-9])"
_DOMAIN = rf"{_DOMAIN_PART}(?:\.{_DOMAIN_PART})*(?::[0-9]+)?"
_PATH_PART = r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"
_NAME = rf"(?:{_DOMAIN}/)?{_PATH_PART}(?:/{_PATH_PART})*"
_TAG = r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}"  # ASCII only; \w would accept any Unicode letter
_DIGEST = r"[A-Za-z][A-Za-z0-9]*(?:[-_+.][A-Za-z][A-Za-z0-9]*)*:[0-9a-fA-F]{32,}"
_REFERENCE = re.compile(rf"(?P<name>{_NAME})(?::(?P<tag>{_TAG}))?(?:@(?P<digest>{_DIGEST}))?")
_PLATFORM = re.compile(r"(?P<os>[a-z0-9]+)/(?P<arch>[a-z0-9_]+)(?:/[a-z0-9]+)?")
_SHA256 = re.compile(r"sha256:[0-9a-f]{64}")

MAX_REFERENCE_LEN = 512
RATE_LIMIT_RETRIES = 3


def validate_image_ref(ref: str) -> str:
    """Reject anything that is not a plain image reference. Image names are untrusted."""
    m = _REFERENCE.fullmatch(ref) if len(ref) <= MAX_REFERENCE_LEN else None
    if not m:
        raise InvalidInput(f"not a valid image reference: {ref[:100]!r}")
    if len(m["name"]) > 255:
        raise InvalidInput("image name is longer than 255 characters")
    return ref


DOCKER_HUB_ALIASES = frozenset({"docker.io", "index.docker.io", "registry-1.docker.io"})


def normalize_repository(name: str) -> str:
    """Canonical repository name for storing and matching (SPEC 5.2).

    nginx, library/nginx, index.docker.io/library/nginx -> docker.io/library/nginx
    """
    first, _, rest = name.partition("/")
    if rest and ("." in first or ":" in first or first == "localhost"):
        domain, path = first, rest
    else:
        domain, path = "docker.io", name
    if domain in DOCKER_HUB_ALIASES:
        domain = "docker.io"
        if "/" not in path:
            path = f"library/{path}"
    return f"{domain}/{path}"


@dataclass(frozen=True)
class Reference:
    repository: str  # normalised
    tag: str | None
    digest: str | None


def parse_reference(ref: str) -> Reference:
    validate_image_ref(ref)
    m = _REFERENCE.fullmatch(ref)
    if m is None:  # unreachable after validation; kept as a real check, not an assert
        raise InvalidInput(f"not a valid image reference: {ref[:100]!r}")
    return Reference(normalize_repository(m["name"]), m["tag"], m["digest"])


def registry_host(ref: str) -> str:
    """The registry part of a reference: localhost:5001/x/y:1 -> localhost:5001."""
    return parse_reference(ref).repository.split("/", 1)[0]


def validate_platform(platform: str) -> tuple[str, str]:
    m = _PLATFORM.fullmatch(platform)
    if not m:
        raise InvalidInput(
            f"not a valid platform (expected os/arch, e.g. linux/amd64): {platform!r}"
        )
    return m["os"], m["arch"]


@dataclass(frozen=True)
class Sbom:
    image_ref: str
    platform: str  # os/arch actually scanned, as reported by Syft
    manifest_digest: str  # platform-specific manifest
    repo_digests: tuple[str, ...]  # repo@digest as pulled; for a multi-platform tag, the index
    syft_version: str
    package_count: int
    document: dict[str, Any]

    @property
    def repository(self) -> str:
        if self.repo_digests:
            return normalize_repository(self.repo_digests[0].split("@", 1)[0])
        return parse_reference(self.image_ref).repository

    @property
    def index_digests(self) -> list[tuple[str, str]]:
        """(normalised repository, digest) for each repo digest Syft reported."""
        out = []
        for rd in self.repo_digests:
            repo, digest = rd.split("@", 1)
            out.append((normalize_repository(repo), digest))
        return out


def syft_version(settings: Settings) -> str:
    """The installed Syft version, without pulling anything (for SBOM reuse)."""
    env = clean_env({"SYFT_CHECK_FOR_APP_UPDATE": "false"})
    result = run([settings.syft, "version", "-o", "json"], timeout=30, env=env)
    try:
        version = json.loads(result.stdout)["version"]
    except (json.JSONDecodeError, KeyError, TypeError) as e:
        raise BadToolOutput("could not read the Syft version", error_summary(result.stderr)) from e
    if result.returncode != 0 or not isinstance(version, str):
        raise BadToolOutput("could not read the Syft version", error_summary(result.stderr))
    return version


def _classify_syft_failure(ref: str, platform: str, stderr: str) -> ScanFailed:
    summary = error_summary(stderr)
    if "no child with platform" in stderr:
        return ScanFailed(f"image {ref} has no {platform} variant", summary)
    if any(s in stderr for s in ("MANIFEST_UNKNOWN", "NAME_UNKNOWN", "UNAUTHORIZED", "DENIED")):
        # Docker Hub answers UNAUTHORIZED for repositories that do not exist.
        return ScanFailed(f"image not found or access denied: {ref}", summary)
    network = (
        "no such host",
        "dial tcp",
        "connection refused",
        "i/o timeout",
        "network is unreachable",
        "TLS handshake",
    )
    if any(s in stderr for s in network):
        return ScanFailed(f"cannot reach the registry for {ref} (network or DNS problem)", summary)
    return ScanFailed(f"syft failed for {ref}", summary)


def _is_rate_limited(stderr: str) -> bool:
    # Registry API error code for HTTP 429. Not yet seen in a captured fixture.
    return "TOOMANYREQUESTS" in stderr or " 429 " in stderr


def parse_syft(doc: Any, requested_platform: str) -> Sbom:
    doc = without_nul(doc)  # Postgres cannot store NUL in text or JSONB
    try:
        if doc["descriptor"]["name"] != "syft":
            raise BadToolOutput("syft output is not a Syft SBOM")
        meta = doc["source"]["metadata"]
        if doc["source"]["type"] != "image":
            raise BadToolOutput(f"syft scanned a {doc['source']['type']!r}, not an image")
        manifest_digest = meta["manifestDigest"]
        repo_digests = tuple(meta["repoDigests"])
        os_, arch = meta["os"], meta["architecture"]
        user_input = meta["userInput"]
        syft_version = doc["descriptor"]["version"]
        artifacts = doc["artifacts"]
    except (KeyError, TypeError) as e:
        raise BadToolOutput(f"unexpected Syft JSON: missing or wrong field {e}") from e

    if not isinstance(manifest_digest, str) or not _SHA256.fullmatch(manifest_digest):
        raise BadToolOutput("syft did not report a sha256 manifest digest")
    if not all(isinstance(d, str) and "@sha256:" in d for d in repo_digests):
        raise BadToolOutput("syft reported a malformed repo digest")
    if not isinstance(artifacts, list):
        raise BadToolOutput("syft artifacts is not a list")
    want_os, want_arch = validate_platform(requested_platform)
    if (os_, arch) != (want_os, want_arch):
        raise ScanFailed(f"asked for {requested_platform} but the image is {os_}/{arch}")

    return Sbom(
        image_ref=str(user_input),
        platform=f"{os_}/{arch}",
        manifest_digest=manifest_digest,
        repo_digests=repo_digests,
        syft_version=str(syft_version),
        package_count=len(artifacts),
        document=doc,
    )


def create_sbom(
    ref: str,
    platform: str,
    settings: Settings,
    sleep: Callable[[float], None] = time.sleep,
) -> Sbom:
    validate_image_ref(ref)
    validate_platform(platform)
    # The registry: scheme forces a direct registry pull and stops a crafted name
    # (dir:, file:, docker-archive: ...) from making Syft read local files.
    args = [settings.syft, "scan", f"registry:{ref}", "--platform", platform, "-o", "syft-json"]
    env = clean_env({"SYFT_CHECK_FOR_APP_UPDATE": "false"})
    if registry_host(ref) in settings.insecure_registries:
        # Plain HTTP only for a registry listed explicitly; this Syft run pulls only
        # this one image, so the setting cannot reach any other registry.
        env["SYFT_REGISTRY_INSECURE_USE_HTTP"] = "true"

    for attempt in range(RATE_LIMIT_RETRIES + 1):
        result = run(args, timeout=settings.scan_timeout_s, env=env)
        if result.returncode == 0:
            break
        if _is_rate_limited(result.stderr) and attempt < RATE_LIMIT_RETRIES:
            sleep(2.0 * 2**attempt)
            continue
        if _is_rate_limited(result.stderr):
            msg = f"registry rate limit hit for {ref}; try again later"
            raise ScanFailed(msg, error_summary(result.stderr))
        raise _classify_syft_failure(ref, platform, result.stderr)

    try:
        doc = json.loads(result.stdout)
    except json.JSONDecodeError as e:
        raise BadToolOutput("syft did not print valid JSON", error_summary(result.stderr)) from e
    return parse_syft(doc, platform)
