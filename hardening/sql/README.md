---
title: "Oracle 19c STIG SQL hardening and assessment"
description: "RDS-aware customer hardening scripts, execution order, and rollback guidance."
status: canonical
tier: 2
last_updated: "2026-11-13"
---

# Oracle 19c STIG SQL hardening & assessment (RDS-aware)

> Filed from the aws-broker Oracle 19c epic
> ([cloud-gov/aws-broker#519](https://github.com/cloud-gov/aws-broker/issues/519),
> WS10 [#529](https://github.com/cloud-gov/aws-broker/issues/529)); overlay
> gap tracked in
> [#1](https://github.com/cloud-gov/cg-oracle-database-19c-stig-overlay/issues/1).

SQL-level STIG hardening + assessment for **brokered AWS RDS Oracle 19c**. These
scripts are the _SQL layer_ only. OS/listener/host controls are **AWS-inherited**
on managed RDS and are validated as such by the InSpec profile, not remediated
here (see `../control-layers.yml`).

## Principles

- **Assessment-first.** `*_assess.sql` and `01_inventory.sql` only _read_ state.
- **Idempotent (mostly).** Re-running `10`/`11`/`12`/`15`/`30` changes nothing on an
  already-hardened DB. **`20` is idempotent only against accounts it left locked**
  — if an operator deliberately unlocks a sample account, re-running `20` will
  re-lock it (it acts on OPEN / expired-unlocked accounts). Document that intent
  before scheduling `20` on a live system.
- **Detect-first for destructive change.** PUBLIC-grant revocations and any
  destructive change are **detected and reported**, never applied automatically —
  they require an explicit operator allowlist (app/vendor breakage risk).
- **Non-SYS.** Scripts assume the RDS **master user**, not `SYS`/`SYSDBA`.
  RDS-incompatible commands skip with a reason.
- **Fail loud, not silent.** `20`/`30` count failures and `RAISE_APPLICATION_ERROR`
  if any operation errored, so an automated run cannot record a false PASS when
  every statement was rejected.
- **Only touch sample schemas.** `20` locks/expires **Oracle-provided sample
  schemas only** (HR/OE/PM/IX/SH/BI/SCOTT) — never option/security schemas
  (DVSYS/Database Vault, LBACSYS, AUDSYS): locking those can break a live RDS
  option.
- **RDS layering.** Controls satisfied by an RDS **parameter group** (e.g.
  `audit_trail`) are _set_ by the broker
  ([aws-broker#525](https://github.com/cloud-gov/aws-broker/issues/525)) but remain
  **SQL-verifiable** — see `control-layers.yml` (`set_by` ≠ `verified_by`).

## Script groups

### Apply all customer hardening scripts through Cloud.gov

`customer-hardening.sql` is the ordered driver for every database-altering customer
hardening script: `10`, `11`, `12`, `15`, `20`, `30`, `60`, then `16`. Script `16`
runs last so the temporary profile exists and DEFAULT has its reviewed session
cap. It also sets ORA_STIG_PROFILE's lifetime to 55 while retaining five days of
grace, failing before alteration if a different grace value requires review. It intentionally
excludes assessment-only and rollback scripts. Run it through the bound Cloud.gov
SQLcl app with:

```sh
make harden-customer-cloudgov HARDENING_INPUT=path/to/customer-hardening-input.sql
```

Start from `customer-hardening-input.sql.example`. The input is a reviewed,
non-secret SQLcl file that requires the customer to make and record the
organization-defined decisions for account-profile assignment, the approved password
verification function, and session headroom. Do not add credentials: the runner
reads them only from its bound service. The target uploads the input only to the
selected app instance for the duration of the run, then removes it.

The input is trusted, privileged operational input and is not validated or
sanitized before SQLcl processes it. The operator who controls it also controls the
Cloud Foundry account and bound-service access that execute it, so has full authority
to run SQL against the target instance. Do not accept this file from an untrusted
source; review it under the same change-control process as other database-altering
operations.

When running `11_ora_stig_profile.sql`, `12_password_verify_function.sql`, or
`15_concurrent_sessions.sql` outside this driver, pass their required positional
argument respectively: `Y|N`, the approved verification-function identifier, or a
positive integer session headroom.

| Script                            | Kind   | Purpose                                                                                                                                                                                                                                                                                                                                             |
| --------------------------------- | ------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `00_connectivity_check.sql`       | assess | verify connection + effective user/privs                                                                                                                                                                                                                                                                                                            |
| `01_inventory.sql`                | assess | inventory users, profiles, roles, audit state                                                                                                                                                                                                                                                                                                       |
| `10_profiles.sql`                 | harden | enforce password/lockout limits on the **DEFAULT** profile (incl. SV-270549/550/551)                                                                                                                                                                                                                                                                |
| `11_ora_stig_profile.sql`         | harden | assign the Oracle-supplied **`ORA_STIG_PROFILE`** (already carries the SV-270549/550/551 lockout limits) to org-defined **non-Oracle** user accounts, detect-first (`assign_users=N` to report only). Preserves accounts on `TEMPORARY_USERS` so script `60`'s 72-hour lock job continues to cover them. Does not create/modify/verify the profile. |
| `12_password_verify_function.sql` | harden | bind the Oracle-supplied **`ORA12C_STIG_VERIFY_FUNCTION`** to the **DEFAULT** profile for DOD password complexity (SV-270561), detect-first (`apply_fix=N` to report only). Preferred path is `11` (`ORA_STIG_PROFILE` already binds a compliant verify function); `12` covers accounts that stay on DEFAULT.                                       |
| `15_concurrent_sessions.sql`      | harden | set DEFAULT profile `SESSIONS_PER_USER` to instance `SESSIONS` − headroom (SV-270495) — **sample** high per-user cap for the single-app-user case, review before use                                                                                                                                                                                |
| `16_profile_completion.sql`       | harden | after `15` and `60`, copy DEFAULT's reviewed numeric session cap to ORA_STIG_PROFILE and TEMPORARY_USERS; set ORA_STIG_PROFILE lifetime to 55 with its observed five-day grace (SV-270495/563). No changes to RDSADMIN or unidentified profiles.                                                                                                    |
| `20_users_roles_privileges.sql`   | harden | lock/expire Oracle **sample** accounts (does NOT modify roles/privileges — see note)                                                                                                                                                                                                                                                                |
| `30_audit_policies.sql`           | harden | create + enable `CG_AUDIT_POLICY` for events the RDS default policies miss (REVOKE, CHANGE PASSWORD, LOGOFF, CREATE SPFILE)                                                                                                                                                                                                                         |
| `40_public_grants_assess.sql`     | assess | **detect** a curated set of excessive PUBLIC EXECUTE grants (no revoke)                                                                                                                                                                                                                                                                             |
| `50_network_related_assess.sql`   | assess | report SQL-visible network params (sqlnet/listener are inherited)                                                                                                                                                                                                                                                                                   |
| `60_temporary_users.sql`          | harden | SAMPLE mechanism for SV-270547: create a distinctively named `TEMPORARY_USERS` profile + an hourly job that LOCKS accounts on it older than 72h (SV-270546 sibling) — assigning accounts to the profile is a per-account customer step                                                                                                              |
| `rollback/`                       | —      | reversal for the **reversible** hardening scripts (`10`, `11`, `12`, `15`, `30`, `60`; `20` is only partially reversible — see below)                                                                                                                                                                                                               |

> **`20` naming/scope:** the filename says `users_roles_privileges` but the script
> currently only **locks/expires sample accounts**. Role/privilege tightening is a
> planned addition, not yet implemented — do not assume it runs today.

> **`10` vs `11` (profile-lockout controls SV-270549/550/551):** `10_profiles.sql`
> hardens the **DEFAULT** profile (which on brokered RDS governs the app + master
> account). `11_ora_stig_profile.sql` uses the DISA-named, **Oracle-supplied**
> **`ORA_STIG_PROFILE`** — an Oracle-maintained profile that already
> carries the three lockout limits (`PASSWORD_LOCK_TIME UNLIMITED`,
> `FAILED_LOGIN_ATTEMPTS 3`, `INACTIVE_ACCOUNT_TIME 35`). Per the STIG the supplied
> profile supplies these lockout limits, so `11` does **not** create, modify, or verify it — it
> only **assigns** it, **detect-first**, to org-defined non-Oracle accounts
> (`DBA_USERS.ORACLE_MAINTAINED='N'`, excluding the operator/platform list and
> accounts on `TEMPORARY_USERS`, whose lifecycle profile must remain intact). The
> baseline checks assert these limits on **every user-assigned profile**, so run
> `11` if any account is on a profile other than a hardened DEFAULT. Run with
> `DEFINE assign_users = N` to report candidate accounts without changing their
> profile. Moving an app account onto a 3-strikes lockout profile can lock out its
> connection pool — review the candidate list first.

## Rollback coverage

- `rollback/10_profiles_rollback.sql` — resets DEFAULT profile to Oracle **19c
  vendor defaults** (not this DB's pre-hardening values; capture those from
  `01_inventory` first for a true restore).
- `rollback/11_ora_stig_profile_rollback.sql` — moves the accounts `11` assigned
  back to the **DEFAULT** profile (not each account's pre-hardening profile —
  capture from `01_inventory` for a true restore). Never drops `ORA_STIG_PROFILE`
  (it is Oracle-supplied). Reassigning to DEFAULT **re-opens**
  SV-270549/550/551 for those accounts unless DEFAULT was hardened by `10`.
- `rollback/12_password_verify_function_rollback.sql` — resets DEFAULT
  `PASSWORD_VERIFY_FUNCTION` to **NULL** (the Oracle out-of-the-box value), which
  **re-opens the SV-270561 finding** for accounts on the DEFAULT profile. Not this
  DB's pre-hardening value (capture from `01_inventory` for a true restore). Never
  drops the Oracle-supplied `ORA12C_STIG_VERIFY_FUNCTION` (`catpvf.sql` owns its
  lifecycle).
- `rollback/15_concurrent_sessions_rollback.sql` — resets DEFAULT
  `SESSIONS_PER_USER` to the Oracle **19c vendor default (`UNLIMITED`)**; this
  **re-opens the SV-270495 finding** and is not this DB's pre-hardening value
  (capture from `01_inventory` for a true restore).
- `rollback/20_users_rollback.sql` — **unlocks** the sample accounts, but
  **cannot un-expire** a password (Oracle limitation); owner must reset it.
- `rollback/30_audit_policies_rollback.sql` — `NOAUDIT` then `DROP` the tenant
  `CG_AUDIT_POLICY` (reduces posture; deliberate action only). Does not touch the
  RDS-default policies, which this script never enabled.
- `rollback/60_temporary_users_rollback.sql` — drops the `CG_LOCK_TEMP_USERS_72H`
  job and the `TEMPORARY_USERS` profile (reduces posture; deliberate action only).
  Does **not** unlock/drop accounts, and refuses to drop the profile while accounts
  are still assigned (reassign them first) — never CASCADEs.

## RDS caveats

- Live RDS testing on 2026-11-12 successfully changed ORA_STIG_PROFILE's session
  cap and password lifetime. Do not assume it is immutable or extend RDSADMIN's
  exception to it.
- SV-270561/587 accept only the AWS-managed RDSADMIN profile's literal NULL
  password function as the documented #77 exception; customer profiles still
  require resolved non-null functions, with approved-function enforcement for
  SV-270587 and source review. Do not attempt to harden RDSADMIN. Repeat the
  account-ownership review described in `../../docs/RESPONSIBILITY.md`; exception
  acceptance is not technical compliance or formal risk acceptance.
- Live RDS testing on 2026-11-12 successfully changed ORA_STIG_PROFILE's session
  cap and password lifetime. Do not assume it is immutable or extend RDSADMIN's
  exception to it. For script `16`, restore the captured pre-change profile limits
  with reviewed `ALTER PROFILE` statements; there is no generic rollback script.
  On that assessed instance the old session values were `DEFAULT` on both
  profiles, and ORA_STIG_PROFILE's old lifetime was 60 (grace 5). Restoring them
  reopens the findings. Script `15`'s rollback changes only DEFAULT.
- No `SYS`/`SYSDBA`; some `V$`/`DBA_` views and `ALTER SYSTEM` are restricted — the
  scripts guard these and skip with a reason rather than error.
- Parameter-level controls belong to the broker's RDS parameter group, not here.
- Local runs (aws-broker `local/`) are **development signal only** — never
  compliance evidence. Authoritative evidence requires a run against a real
  brokered GovCloud RDS instance.
