---
title: "SQLcl runner on Cloud.gov"
description: "Deployment and operation of the bound SQLcl worker using the Java buildpack."
status: canonical
tier: 2
last_updated: "2026-11-23"
---

# SQLcl runner — **Cloud.gov (in-boundary)** via the Java buildpack

**Why this subdirectory exists:** this is the **only** supported way to run the SQLcl
interpreter (interactive queries + the `hardening/sql/*.sql` assessment scripts)
against a brokered Oracle DB **inside the Cloud.gov boundary**. SQLcl is pure Java, so
`cf push` through the platform Java buildpack runs it directly — no Docker image, no
registry, no registry credentials, no cross-arch build.

A Docker image is deliberately **not** used in-boundary: it would be a
public-registry-derived, non-`ubuntu-hardened` image and so must first be re-based on
`ubuntu-hardened` and onboarded to the mandatory container-scanning/hardening pipeline
(ECR/Grype/ClamAV/`usg`), which also collides with the Oracle OTN redistribution
restriction. The buildpack app avoids all of that: it pulls from no public registry
and — as a `cflinuxfs` buildpack app — is outside that pipeline's scope. It also
models the deployment path for a **customer** (who owns final DB hardening); customers
must assess their own license rights before using SQLcl.

GSA Tech Law confirmed by email on November 2, 2026 that our internal SQLcl testing
use conforms to the OTN license. That confirmation does not authorize redistribution
or establish rights for customer or other uses.

> The Docker image in [`../sqlcl/`](../sqlcl/) is retained for **local 23ai dev testing
> only** (`make sqlcl-repl` / `make sqlcl-run`) — built locally, never pushed. It runs
> the same wrapper + SQL scripts, so local dev and this in-boundary runner cannot drift.

## No drift: shared logic is copied from the single sources at push time

The connection discovery and TLS logic are **not duplicated** here. `make
stage-sqlcl-cf` copies the canonical files into this dir just before `cf push`:

- `runner/lib/db-connect.sh` → `lib/db-connect.sh`
- `runner/sqlcl/sqlcl-connect.sh` → `sqlcl-connect.sh`
- `hardening/sql/` → `hardening/`
- `runner/certs/rds-govcloud-global-bundle.crt.bundle` → `certs/rds-govcloud-global-bundle.pem`

These staged copies are git-ignored (see `.gitignore`) so the single sources stay
authoritative. Only `manifest.yml`, `entrypoint.sh`, `build-truststore.sh`,
`.profile.d/`, and this README are committed.

## Verified SQLcl distribution

`make push-sqlcl-cf` downloads SQLcl 26.3.0 directly from Oracle and verifies
Oracle's published MD5 and SHA1 checksums before extracting it. A failed download,
checksum, archive, or version check stops before `cf push` and does not replace an
existing verified distribution.

```bash
# Download, verify, and extract without deploying:
make vendor-sqlcl-cf

# Offline development only (the normal path downloads directly from Oracle):
make vendor-sqlcl-cf SQLCL_CF_ARCHIVE_PATH="$PWD/sqlcl-26.3.0.260.1620.zip"
```

`vendor/sqlcl/` is git-ignored because the distribution is large and Oracle-licensed.
The pinned source and checksums are recorded in `vendor/README.md` and the Makefile.

The explicit route-less worker command keeps the container available for `cf
ssh`; it does not connect to the database. SQLcl runs only on demand through
`cf ssh` and `entrypoint.sh`.

### Staging detection is separate from worker startup (#110)

The SQLcl distribution is nested under `vendor/sqlcl/`. The manifest supplies
`JBP_CONFIG_JAVA_MAIN` with `oracle.dbtools.raptor.scriptrunner.cmdline.SqlCli`
so the Java buildpack can select its Java Main container during staging. The
explicit idle worker command still controls startup; this setting does not run
SQLcl or connect to Oracle automatically.

Static regression checks do not establish platform compatibility. Before closing
#110, an authorized operator must confirm staging with the installed buildpack,
idle-worker startup, JRE discovery through the entrypoint, and a SELECT-only query
over verified TLS using the intended bound service. No deployment is authorized
by the local checks.

### Java application detection during staging

The idle shell command controls startup, but the Java buildpack still needs to
detect a supported Java application during staging. SQLcl's main JAR is nested
under `vendor/sqlcl/lib/`, outside the root-level JAR/manifest search performed by
[Java buildpack v5.1.1](https://github.com/cloudfoundry/java-buildpack/blob/v5.1.1/src/java/containers/java_main.go).
The manifest therefore explicitly sets:

```yaml
JBP_CONFIG_JAVA_MAIN: "{ java_main_class: oracle.dbtools.raptor.scriptrunner.cmdline.SqlCli }"
CLASSPATH: "vendor/sqlcl/lib/*:vendor/sqlcl/lib/ext/*"
```

The main class matches `Main-Class` in the vendored `dbtools-sqlcl.jar`.
The buildpack's Java Main configuration selects the container; the classpath
includes the nested SQLcl libraries. The app still starts with the manifest's
idle command, and `entrypoint.sh` uses Oracle's `bin/sql` launcher on demand.

If staging reports `No suitable container found for this application`, confirm
the manifest's `JBP_CONFIG_JAVA_MAIN` was applied and the vendored SQLcl launcher
and JARs are present. A subsequent missing `deps/0/config.yml` message can follow
that staging failure; it does not establish that the wrong buildpack was selected.
After pushing, confirm staging proceeds through Java Main supply/finalization
and the worker starts before attempting a database connection.

## Deploy + run (Cloud.gov)

```bash
# Use an existing Cloud Foundry session, or set CF_API plus CI deployer credentials
# in the environment (CF_DEPLOYER_USERNAME and CF_DEPLOYER_PASSWORD). The target
# preserves an existing session; only when no session exists does it select CF_API
# and authenticate with the deployer credentials. It stages shared files, downloads
# and verifies SQLcl, then pushes via the buildpack. Never commit those credentials.
# It reads .env by default for an operator workflow; CI should inject its secret-store
# variables and set CF_ENV_FILE=/nonexistent (or another approved env-file path).
# Set both CF_ORG and CF_SPACE to target explicitly, or pre-target both with cf.
make push-sqlcl-cf

cf bind-service cg-sqlcl-oracle-cf <oracle-db>
cf restart cg-sqlcl-oracle-cf

# The default `cf ssh` working directory is $HOME/app. Invoke through Bash so the
# command does not depend on the file's executable bit.
# Run a SELECT-only assessment script (verify-ca on TCPS 2484; VCAP resolves ORCL):
cf ssh cg-sqlcl-oracle-cf -c 'bash $HOME/app/entrypoint.sh -f $HOME/app/hardening/00_connectivity_check.sql'

# Interactive REPL (note -t for a TTY):
cf ssh -t cg-sqlcl-oracle-cf -c 'bash $HOME/app/entrypoint.sh'
```

TLS modes (`ORAQUERY_TLS`), credential handling, and script/exit behavior are
identical to `runner/sqlcl/README.md` — that logic lives in the shared
`sqlcl-connect.sh` this app delegates to.

## Files

| Path                                               | Purpose                                                                                                                                       |
| -------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------- |
| `manifest.yml`                                     | `cf push` config: platform Java buildpack + JRE 17, sleeping worker, no route.                                                                |
| `entrypoint.sh`                                    | cf-ssh entrypoint: resolve+export JAVA_HOME (buildpack JRE), locate vendored SQLcl, ensure truststore, delegate to shared `sqlcl-connect.sh`. |
| `build-truststore.sh`                              | Shared truststore builder (PEM→PKCS12 via buildpack `keytool`); called by both `.profile.d` and `entrypoint.sh`.                              |
| `.profile.d/10-build-truststore.sh`                | Best-effort truststore build at container start; delegates to `build-truststore.sh`.                                                          |
| `vendor/sqlcl/`                                    | Vendored SQLcl distribution (git-ignored; see `vendor/README.md`).                                                                            |
| `lib/`, `sqlcl-connect.sh`, `hardening/`, `certs/` | **Staged copies** of the single sources (git-ignored; produced by `make stage-sqlcl-cf`).                                                     |
