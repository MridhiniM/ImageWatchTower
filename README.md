# Image Watchtower

Image Watchtower finds every container image running in a Kubernetes cluster, keeps a
software inventory (SBOM) of each one, re-checks those inventories every night against
the latest vulnerability data, and alerts only on what changed.

> **Not the other Watchtower.** There is an unrelated open-source tool called
> Watchtower that automatically updates running containers. This project does not
> update anything; it only reports.

## Status

Early work in progress. See [SPEC.md](SPEC.md) for the design and milestones.

## Honest positioning

Commercial software composition analysis (SCA) products, including Black Duck SCA,
already do continuous vulnerability monitoring, with much richer data, policy and
licence analysis. This project does not compete with them. It is a small open-source
implementation, built to understand the mechanism end to end and to practise running
a real service.

## Development

Requires [uv](https://docs.astral.sh/uv/) (it installs Python 3.13 itself).

```bash
make tools   # pinned Syft and Grype into .tools/bin, checksums verified
make check   # lint, type check, unit tests
make help    # all targets
```

## Scan one image (no database, no Docker daemon needed)

```bash
export PATH="$PWD/.tools/bin:$PATH"
uv run imgwatch scan nginx:1.21.6                       # linux/amd64 by default
uv run imgwatch scan nginx:1.21.6 --platform linux/arm64
uv run imgwatch scan nginx:1.21.6 --fail-on critical    # exit 1 if any Critical
```

The image is pulled straight from its registry. The first run downloads the
vulnerability database to `~/.cache/imgwatch/grype-db` (set `IMGWATCH_GRYPE_DB_DIR`
to change it).

| Exit | Meaning |
|---|---|
| 0 | Scan succeeded (zero or more findings) |
| 1 | Scan succeeded and `--fail-on` was reached |
| 2 | Usage error or invalid image name |
| 3 | Scan failed: image not found, network, timeout, tool error |
| 4 | Vulnerability database outdated or could not be updated |

A failed scan never prints a findings table and never exits 0 or 1.
