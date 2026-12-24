#!/usr/bin/env bash
# Install pinned Syft and Grype release binaries into .tools/bin.
# Checksums are pinned here (copied from the official *_checksums.txt of each
# release), so a tampered download or a moved release fails the install.
#
# Usage: scripts/install-tools.sh [install-dir]
set -euo pipefail

SYFT_VERSION="1.58.0"
GRYPE_VERSION="0.124.0"

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
install_dir="${1:-$repo_root/.tools/bin}"

case "$(uname -s)_$(uname -m)" in
  Darwin_arm64)                platform="darwin_arm64" ;;
  Linux_x86_64)                platform="linux_amd64" ;;
  Linux_aarch64 | Linux_arm64) platform="linux_arm64" ;;
  *) echo "unsupported platform: $(uname -s) $(uname -m)" >&2; exit 1 ;;
esac

expected_sha256() {
  case "$1" in
    syft_1.58.0_darwin_arm64.tar.gz)   echo "24818be31c9473ad791e80802412e0942da8a2747facb53432b0c3053a699053" ;;
    syft_1.58.0_linux_amd64.tar.gz)    echo "8bf6b1b9f1cd0b9eaca595f8f4b45f5d2815850a5b0f78d31fac0023772d24e8" ;;
    syft_1.58.0_linux_arm64.tar.gz)    echo "3d9c44f7ce58599d3bd81461dfec1db79d0df5590485376831b079896448b1e2" ;;
    grype_0.124.0_darwin_arm64.tar.gz) echo "0b7a3ebc5060c8b5d45c3f888c8d51c7d07b722326618c4bd3b1cfcffc5ed2e8" ;;
    grype_0.124.0_linux_amd64.tar.gz)  echo "eac3d7bfde660dcf286c32da3e470e1dd957fe5fe31bf4b32967587b35fb28fe" ;;
    grype_0.124.0_linux_arm64.tar.gz)  echo "aa47fcf12b17facbb55c7d620ce2eb819e2bc4a2fd3f1b5a67c416532cb5f145" ;;
    *) echo "no pinned checksum for $1" >&2; return 1 ;;
  esac
}

sha256_of() {
  if command -v sha256sum >/dev/null; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

install_tool() {
  local name="$1" version="$2"
  local archive="${name}_${version}_${platform}.tar.gz"
  local url="https://github.com/anchore/${name}/releases/download/v${version}/${archive}"

  if [[ -x "$install_dir/$name" ]] \
    && grep -qE "^Version:[[:space:]]+${version}$" <<<"$("$install_dir/$name" version 2>/dev/null)"; then
    echo "$name $version already installed"
    return
  fi

  local want got
  want="$(expected_sha256 "$archive")"
  curl -fsSL --retry 3 --max-time 300 -o "$tmp/$archive" "$url"
  got="$(sha256_of "$tmp/$archive")"
  if [[ "$got" != "$want" ]]; then
    echo "checksum mismatch for $archive: expected $want, got $got" >&2
    exit 1
  fi

  tar -xzf "$tmp/$archive" -C "$tmp" "$name"
  install -m 0755 "$tmp/$name" "$install_dir/$name"
  echo "installed $name $version ($archive, sha256 verified)"
}

mkdir -p "$install_dir"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

install_tool syft "$SYFT_VERSION"
install_tool grype "$GRYPE_VERSION"
