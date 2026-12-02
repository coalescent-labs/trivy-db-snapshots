# trivy-db-snapshots

[![Trivy DB snapshot](https://github.com/coalescent-labs/trivy-db-snapshots/actions/workflows/snapshot.yml/badge.svg?branch=main)](https://github.com/coalescent-labs/trivy-db-snapshots/actions/workflows/snapshot.yml)
[![Cleanup old DB snapshots](https://github.com/coalescent-labs/trivy-db-snapshots/actions/workflows/cleanup.yml/badge.svg?branch=main)](https://github.com/coalescent-labs/trivy-db-snapshots/actions/workflows/cleanup.yml)

Dated, frozen snapshots of the public [Aqua Security Trivy](https://trivy.dev) databases
(vulnerability DB + Java index DB), published as GitHub Releases so our release bundles can be
scanned against a **fixed, declared point-in-time CVE set**.

## Why this exists

Aqua does **not** keep dated snapshots of the Trivy DB: `ghcr.io/aquasecurity/trivy-db:2` is the
*schema* tag and is overwritten roughly every 6 hours, so there is no "DB as of 1 May" to pull.
To pin the CVE knowledge a shipped bundle was assessed against — and to keep that assessment
stable for the bundle's patches — we capture the DB ourselves at a known instant and archive it.

Each snapshot records **`UpdatedAt`** (the moment Aqua built that DB). That timestamp is the
authoritative *as-of* date we declare to customers:

> *"Bundle 6.0 (July 2026) resolves the CVEs present in the public Aqua Trivy database as of
> `<UpdatedAt>`."*

## What CVE data is in the Trivy DB

The Trivy vulnerability DB is **not a single CVE feed**: Aqua builds it (repo
[aquasecurity/trivy-db](https://github.com/aquasecurity/trivy-db)) by aggregating many public advisory
sources, normalised by CVE / advisory ID. Roughly:

| Kind of source                   | Upstream databases                                                                                                                                                                                                                                                                                                                                                                             |
| -------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| General CVE data                 | [NVD](https://nvd.nist.gov/) (NIST's enrichment of the [MITRE CVE list](https://www.cve.org/): descriptions, CVSS, CWE) — used as fallback for severity/scores                                                                                                                                                                                                                                 |
| OS packages (distro advisories)  | Red Hat (OVAL / Security Data), Debian Security Tracker, Ubuntu CVE Tracker, Alpine secdb, Amazon Linux Security Center, Oracle Linux OVAL, SUSE CVRF, AlmaLinux Errata, Rocky Linux UpdateInfo, Azure Linux / CBL-Mariner, Photon OS, Arch Linux, Wolfi / Chainguard, …                                                                                                                       |
| Application / language libraries | [GitHub Advisory Database](https://github.com/advisories) (GHSA: Maven, npm, pip, NuGet, Go, RubyGems, Composer, Pub, Erlang, Swift), [Go Vulnerability Database](https://pkg.go.dev/vuln/), [OSV](https://osv.dev/) (crates.io), Ruby Advisory Database, PHP Security Advisories, Node.js Security WG, [GitLab Advisory Database](https://gitlab.com/gitlab-org/advisories-community) (C/C++) |
| Other                            | Kubernetes Official CVE feed                                                                                                                                                                                                                                                                                                                                                                   |

For an OS package Trivy uses the **distro vendor's** advisory and severity (e.g. Red Hat may rate a CVE
*Low* where NVD says *High*); for libraries (JARs, npm, …) it uses mainly **GHSA**. NVD is the fallback
when the vendor gives no severity. The authoritative, always-current list is Trivy's
[vulnerability data sources](https://trivy.dev/latest/docs/scanner/vulnerability/) page.

The **Java DB** (`trivy-java-db`) is *not* a CVE database: it is an index of Maven Central artifacts
and their SHA-1 digests, used only to identify JARs that lack `pom.properties`. Java CVEs come from
GHSA (Maven), inside the vulnerability DB.

## Layout of a snapshot (one GitHub Release per snapshot, tag = `YYYY.MM`)

| Asset                          | Contents                                                                                                     |
| ------------------------------ | ------------------------------------------------------------------------------------------------------------ |
| `trivy-db-<tag>.tar.gz`        | vulnerability DB (`db/`)                                                                                     |
| `trivy-java-db-<tag>.tar.gz`   | Java index DB (`java-db/`)                                                                                   |
| `snapshot-manifest-<tag>.json` | `dbUpdatedAt`, `javaDbUpdatedAt`, `trivyVersion`, `dbSchema`, `capturedAt`, `source.dbDigest`/`javaDbDigest` |

### Which upstream DB version is it?

Aqua does not number DB builds: the only "version" is the schema tag (`:2`), which is a moving pointer.
The exact build is identified by **`UpdatedAt`** plus the **OCI digest** of the artifact Aqua published.
The snapshot job resolves `ghcr.io/aquasecurity/trivy-db:2` (and `trivy-java-db:1`) to its digest
*before* downloading, then downloads **by digest**, so the reference written in the release notes and
manifest — e.g. `ghcr.io/aquasecurity/trivy-db@sha256:dcd9…72ee` — is exactly what was archived. It can
be compared against Aqua's [package versions](https://github.com/aquasecurity/trivy-db/pkgs/container/trivy-db)
(old digests are typically garbage-collected upstream, which is why we archive the content).

`db` and `java-db` are separate assets so neither approaches GitHub's 2 GiB per-file limit.
Release assets do not count toward repo size and are not billed, so retention is cheap.

## How it is produced

- **`.github/workflows/snapshot.yml`** — runs `scripts/snapshot-trivy-db.sh` on the **1st of every
  month at 06:00 UTC**, and on manual dispatch. Dispatch it with an explicit `tag` (e.g. `2026.07`)
  to force *today's* DB into a specific month — used to seed the current bundle just before release.
- **`.github/workflows/cleanup.yml`** — monthly; deletes snapshots older than 5 years.

## Using a snapshot with Trivy

The assets are a Trivy cache directory split in two. Download a snapshot (public, no auth) and point
Trivy at it, disabling updates so the CVE set stays frozen:

```bash
tag=2026.07
base="https://github.com/coalescent-labs/trivy-db-snapshots/releases/download/$tag"
mkdir -p trivy-cache
curl -fsSL "$base/trivy-db-$tag.tar.gz"      | tar -xz -C trivy-cache   # -> trivy-cache/db
curl -fsSL "$base/trivy-java-db-$tag.tar.gz" | tar -xz -C trivy-cache   # -> trivy-cache/java-db

trivy image --cache-dir "$PWD/trivy-cache" \
  --skip-db-update --skip-java-db-update \
  <your-image>
```

> **Schema note:** the DB `schema` (see `dbSchema` in the manifest, currently v2) is tied to the Trivy
> version. Scan a frozen snapshot with a Trivy that supports its schema — `snapshot-manifest-<tag>.json`
> records the `trivyVersion` the snapshot was produced with.

## Producing a snapshot locally

```bash
gh auth login                                   # needs write on this repo
./scripts/snapshot-trivy-db.sh --tag 2026.07    # downloads today's DB, publishes release 2026.07
./scripts/snapshot-trivy-db.sh --tag 2026.07 --dry-run   # build assets only, no release
```

## Visibility

This repository is **public**: it mirrors already-public Trivy data, so there is nothing to
protect, and public access means consumers fetch snapshots with a plain unauthenticated `curl`
(no tokens anywhere). Write access — creating/deleting releases — remains restricted to the
organization, as enforced by GitHub permissions.
