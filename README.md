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
