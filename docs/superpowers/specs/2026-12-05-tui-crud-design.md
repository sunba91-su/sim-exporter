# TUI Registry CRUD — Design

**Date:** 2026-12-05  
**Status:** Proposed — awaiting approval  
**Target:** SCA 0.3.0

## Intent

Make authorized CRUD usable from the Textual TUI for the standard files already in the
registry (MF/USIM/ISIM). The operator can select a file, edit decoded values or raw hex,
create a missing registry file, delete an existing registry file, and verify the result.

This builds on the v0.2 guarded write path. Normal analysis remains read-only.

## Goals

- Read decoded file contents (already present).
- Update existing transparent and record files.
- Create a missing registry file at its standard FID under a known application.
- Delete an existing registry file.
- Decoded editors for supported public files, with raw-hex fallback for all registry files.
- ADM authorization through an explicit hidden prompt.
- Preview old vs new content before commit.
- Local backup before update/delete.
- Read-back verification after update/create; absence verification after delete.
- TUI actions and modals that require `SCA_ENABLE_WRITES=1`, the exact phrase
  `I UNDERSTAND THE RISK`, and an ADM secret.
- Mock-backed full CRUD tests.

## Non-goals

- No arbitrary FID creation/deletion.
- No DF/ADF creation or deletion.
- No decoded editing of ICCID, IMSI, keys, private identities, or protected secrets.
- No PIN/ADM guessing, recovery, storage, logging, or automatic retry.
- No automatic rollback if a write succeeds but verification fails.
- No batch writes.

## Authorization model

Every CRUD mutation requires:

1. `SCA_ENABLE_WRITES=1` in the environment.
2. TUI launched with writes enabled (the environment is the TUI flag).
3. Exact confirmation phrase `I UNDERSTAND THE RISK`.
4. Hidden ADM entry in the operation modal. PIN1 may be selected explicitly, but ADM is
   the default for file administration.
5. A single operation confirmation; no background queue.

ADM verification uses VERIFY with the operator-selected key reference (default `0x0A`).
The secret is kept only in memory for that operation, never logged or written. `63CX`
aborts immediately; no retry.

## CRUD operations

### Update

- Select the application and file.
- Read the current file; store a local backup under `reports/backups/`.
- Build old/new raw bytes and decoded preview.
- Show diff + ADM prompt + confirmation.
- Send UPDATE BINARY or UPDATE RECORD commands as needed.
- Re-read and compare. A mismatch is reported; no silent success.

### Create

- Only for a registry definition whose current status is `NOT_FOUND`.
- Build a minimal FCP from the registry structure/size/record metadata.
- Verify ADM, send CREATE FILE, select the new file, read back FCP/data, and verify.
- No arbitrary FID entry field.

### Delete

- Only for a file currently `CONFIRMED`/`READABLE`/`RESTRICTED`.
- Back up current readable content when possible.
- Verify ADM, send DELETE FILE, then SELECT and require `6A82`.
- No deletion of an application/DF.

## Decoded editors

Supported decoded editors:

- EF.SPN: text and display flags
- EF.PNN: record list of network names
- EF.OPL: PLMN/LAC range/PNN record list
- EF.SPDI: PLMN list
- EF.PLMNwAcT / EF.HPLMNwAcT / EF.OPLMNwAcT: PLMN + access technologies
- EF.EHPLMN: PLMN list
- EF.UST / EF.EST / EF.IST: service bit toggles
- EF.LI: language list
- EF.DOMAIN: IMS domain text

All other registry files use a validated raw-hex editor. Unsupported/malformed decoded
JSON is rejected before any card operation.

## TUI flow

Filesystem Explorer gains actions:

- **Edit** — enabled for readable/confirmed files.
- **Create** — enabled for `NOT_FOUND` registry entries.
- **Delete** — enabled for present files.
- **Authenticate** — optional standalone ADM/PIN check.

Modals:

1. Editor modal with decoded JSON or raw hex, old/new preview, ADM field, phrase field.
2. Create modal with definition metadata, FCP preview, ADM field, phrase field.
3. Delete modal with path, warning, backup note, ADM field, phrase field.

Cancel/Escape sends nothing. The modal never displays the ADM after submission.

## Core interfaces

- `FileMutationPlan` (operation, path, fid, app, before, after, records, warnings)
- `CrudService(session, authorization)`:
  - `verify_secret(key_reference, secret) -> VerifyResult`
  - `update_file(definition, data_or_records, adm) -> MutationResult`
  - `create_file(definition, adm) -> MutationResult`
  - `delete_file(definition, adm) -> MutationResult`
- Encoders under `sim_analyzer/encoders/` for supported files.
- Backups under `reports/backups/` with sanitized names and timestamps.

## Error handling

- ADM failure: typed error with retry count from `63CX`; no retry.
- Access denied: no write attempted.
- Read-back mismatch: operation reported as unverified; no automatic rollback.
- Card removal/transport errors: typed, operation aborted.
- Malformed editor input: rejected before ADM prompt.

## Tests

- Encoder round-trips for every decoded editor.
- Mock CRUD: update transparent, update records, create missing file, delete file.
- ADM required; wrong ADM sends no write; 63CX does not retry.
- Backup created before update/delete.
- Read-back mismatch produces an error.
- Raw fallback works for unsupported files.
- TUI modal cancel sends nothing; confirmation performs exactly one operation.
- Existing read-only/raw tests remain green.

## Documentation and release

Update README, security, CLI/TUI, filesystem, testing, limitations, changelog, and
development status. Bump to `0.3.0`. No tag/merge/push without a separate request.

## Approaches considered

1. Registry CRUD with decoded editors and ADM — selected.
2. Arbitrary FID CRUD — rejected; too dangerous.
3. Raw editor forms only — rejected; user asked for easy CRUD.
4. Mock-only CRUD — rejected; user asked for real-card TUI CRUD.

## Approval required

This design performs real card mutations. It must be approved before implementation.
