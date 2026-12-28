# Image Watchtower: working rules

Read `SPEC.md` before doing anything. It is the source of truth. If something in it is wrong or outdated, say so and propose a change; do not silently do something else.

## How we work
- One milestone (SPEC section 14) at a time, on its own branch, ending in a pull request. Do not start the next one until I say so.
- Start each milestone with a short plan: files to change, risks, how we will prove it works. Wait for my OK.
- Small commits with clear messages.
- Finish the core before suggesting stretch items. Do not add tools, services or dependencies that SPEC does not mention without asking.
- "Done" means you ran it and saw it work. Show me the command and its output. If you could not test something, say so.
- Before opening or updating any pull request, prove it on a fresh clone of the branch in a temporary folder (never this working copy): `make tools`, `make check` and `make test-integration`, plus any targets the milestone adds (`scripts/fresh-clone-check.sh` does this with its own project name, ports and image tags; never `down -v` the main `imgwatch` project). Show the output. This catches files that exist only locally (for example ones hidden by `.gitignore`).

## Teaching mode
I am confident in Python, Docker and GitHub Actions: be brief there.
I am still learning Terraform, GCP and Kubernetes. For those:
- Before writing a resource, say in 1 to 3 sentences what it does and why we need it.
- Explain new terms the first time they appear.
- At the end of the milestone, ask me the SPEC section 13 questions **one at a time** and wait for my answer. Correct me honestly. Do not write my answers in `docs/learning-log.md`.

## Never without my explicit yes in chat
- `terraform apply`, `terraform destroy`, or any `gcloud` command that creates, changes or deletes something. Show me the plan; I run it.
- Anything on the forbidden list in SPEC section 9.
- Pushing to `main`, force-pushing, or changing repository settings.
- Weakening a security control or a test to make something pass.
- Deleting, moving or overwriting `.frozen-db/`, `.tools/` or `frozen-db-*.tar.gz*`, or running `git clean -x` / `-X` (or anything else that removes ignored files). They are the only copies of the demo DB and its exact Grype binary.

## Security
- No secrets, keys, tokens, project IDs or billing IDs in git. Use variables and a git-ignored `*.tfvars`, with a committed `.example` file.
- No service account keys. Workload Identity Federation only.
- Pin GitHub Actions to full commit SHAs. Look the SHA up from the official repository; never write one from memory.
- No `shell=True`. Treat image names and scanner output as untrusted input.
- Use no employer code, data, credentials or internal names in this repo.

## Accuracy
- Check current official docs for Terraform provider, GKE, Syft and Grype syntax before writing it.
- Capture real Syft and Grype output as fixtures before writing parsers. Never invent JSON fields or CVE data.
- Label simulated data as simulated, in the database and in the UI.

## Commands (create these in M0, fill in as we go)
`make check` lint and unit tests · `make test-integration` · `make kind-up` / `kind-down` · `make scan-now` · `make up` / `deploy` / `backup` / `down` / `leftovers`
