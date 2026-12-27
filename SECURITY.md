# Security Policy

## Supported versions

Only the latest released version receives security fixes. This is a
single-maintainer project; older releases are not backpatched.

| Version | Supported |
| ------- | --------- |
| 0.4.x   | yes       |
| < 0.4   | no        |

## Reporting a vulnerability

**Please do not open a public issue for a security problem.**

Email **ronimuliawan@proton.me** with:

- the affected version (`ghostdu --version`),
- what an attacker gains, and the conditions required,
- reproduction steps or a proof of concept,
- any suggested fix.

Private vulnerability reporting through GitHub is not enabled on this
repository, so email is the intended channel. You can expect an
acknowledgement, an assessment, and a coordinated disclosure timeline. Credit
is given in the release notes unless you prefer otherwise.

## Scope

ghostdu deletes and moves real files, and queries the Docker daemon. Reports
that matter most:

- **Deletion guardrails** — any path that removes or trashes an object the
  safety tier should have protected, or that bypasses the identity
  verification between confirmation and execution.
- **Docker socket handling** — anything that lets a hostile or wedged daemon
  escalate beyond reporting/pruning, exceed the response or time bounds, or
  influence which resources are pruned.
- **Terminal output** — control characters or escape sequences from
  filesystem or daemon data reaching the terminal unsanitized.
- **Privilege** — any path that requires or acquires privileges beyond the
  invoking user's existing filesystem and Docker socket permissions.

## Security model

The threat model, the guarantees the project makes, and the guarantees it
explicitly does **not** make are documented in [SAFETY.md](SAFETY.md):

- [Safety model](SAFETY.md#safety-model) — deletion guardrails, the bound on
  open handles, and the concurrent-writer boundary.
- [Docker authority](SAFETY.md#docker-authority) — direct `/var/run/docker.sock`
  use, no privilege elevation, no CLI context switching.
- [Trash interruption and recovery](SAFETY.md#trash-interruption-and-recovery) —
  orphan metadata handling and what is not swept automatically.

Read those before reporting a behavior that is documented as an accepted
limitation; it may already be intentional.

## Release verification

Release archives ship with `.sha256` sidecar files for integrity checks. Releases
built after `v0.1.1` also emit keyless Sigstore SLSA build provenance
attestations via `actions/attest`, and releases built after `v0.2.0` attach a
CycloneDX 1.5 JSON SBOM (`ghostdu-<version>.cdx.json` + `.sha256`) alongside a
signed `https://cyclonedx.org/bom` SBOM attestation.

For v0.4.0 and later, download the archive, SBOM and both checksum files
from [Releases](https://github.com/rons-codes/ghostdu/releases) into one directory.
Run the following checks there with [GitHub CLI](https://cli.github.com/manual/gh_attestation_verify).
Set the version and architecture to match your downloads. Earlier releases
were built under the previous owner, `ronimuliawan-coder`.

```sh
(
  set -e
  version=0.4.0
  arch=x86_64  # or aarch64
  archive="ghostdu-$version-$arch.tar.gz"
  sbom="ghostdu-$version.cdx.json"

  sha256sum -c "$archive.sha256"
  sha256sum -c "$sbom.sha256"
  gh attestation verify "$archive" \
    --repo rons-codes/ghostdu \
    --signer-workflow rons-codes/ghostdu/.github/workflows/release.yml \
    --source-ref "refs/tags/v$version"
  gh attestation verify "$sbom" \
    --repo rons-codes/ghostdu \
    --signer-workflow rons-codes/ghostdu/.github/workflows/release.yml \
    --source-ref "refs/tags/v$version"
  gh attestation verify "$archive" \
    --repo rons-codes/ghostdu \
    --predicate-type https://cyclonedx.org/bom \
    --signer-workflow rons-codes/ghostdu/.github/workflows/release.yml \
    --source-ref "refs/tags/v$version"
)
```

The `.sha256` files catch corruption against the release page; `gh attestation
verify` cryptographically binds both the tarball and standalone `.cdx.json`
SBOM digests (plus the CycloneDX SBOM predicate on each tarball after `v0.2.0`)
to this repository, tag ref, and release workflow, so modifying `ghostdu-<version>.cdx.json`
and its `.sha256` sidecar together still fails verification. `v0.1.0` and
`v0.1.1` carry archive `.sha256` checksums only, and `v0.2.0` carries archive
`.sha256` checksums plus SLSA build provenance.

## Out of scope

- Issues requiring an already-compromised account or root on the host.
- Denial of service against your own daemon by acting as root.
- Reports about unsupported older versions.
