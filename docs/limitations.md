# Known Limitations

## Live hardware verification blocker

At delivery, reader and ATR discovery were verified live, but the card was held by a
user-run `pySim-shell.py -p 0` process. SCA returned the correct typed sharing violation
`0x8010000B`. Full live APDU verification with SCA requires closing that client and
rerunning `sca doctor`. This is an environment conflict, not a code failure.

## Card-only scope

- The currently registered network cannot be determined from a standalone reader.
- Radio technology actually in use, signal quality, roaming state, and network
  authorization are not available from card files alone.
- VoLTE/VoWiFi/5G capability bits do not prove active service or authorization.
- IMEI/IMEISV are equipment data; SCA does not and cannot read them from the SIM.
- MSISDN may be absent or stale on modern cards.

## Registry CRUD

- TUI CRUD is limited to registry files under MF/USIM/ISIM.
- Create uses the registry FID/structure/size; arbitrary FIDs and DF/ADF creation are
  not supported.
- Decoded editors cover SPN, PNN, OPL, SPDI, PLMN/ACT, EHPLMN, UST/EST/IST, LI, and
  ISIM DOMAIN; other files use raw hex.
- ADM behavior is card-specific. `63CX` aborts with no retry.
- Backups are best-effort. Read-back verification failure is reported but SCA does not
  roll back automatically.
- Real-card CRUD is not validated on the current card because another PC/SC client holds
  it; all CRUD paths are covered against the deterministic mock.

## Guarded raw write editor

- `sca apdu send` can transmit any operator-supplied APDU, including CREATE, UPDATE,
  DELETE, VERIFY, authentication, termination, and admin commands.
- It has no backup, undo, decoded CRUD, or read-back verification.
- It sends one APDU per invocation and never automatically retries security failures.
- Write gates are environment + flag + exact phrase + TTY confirmation or `--yes`.
- Incorrect APDUs can brick a card. Use only with an authorized lab/test UICC.

## Filesystem coverage

- Discovery uses EF.DIR and three known standard AIDs. It does not enumerate arbitrary
  FIDs or ADFs.
- Optional/proprietary applications and files outside the registry are not analyzed.
- EF.IMSConfigData is shown as generic BER-TLV rather than a complete semantic decode.
- EF.P-CSCF is surfaced generically; full address interpretation depends on record
  encoding.
- Legacy SIM DF.GSM/DF.TELECOM analysis is limited to what the registry covers.
- Transparent reads are capped at 4096 bytes; record scans are capped at 64 records when
  FCP metadata is missing.
- Large PNN/network-name variants may include optional tags that are preserved but not
  semantically expanded.
- `--timeout` is advisory: PySCard does not expose a hard per-transmit timeout.
- Model-only entries are included for applications that are not selectable; they are
  never presented as physically verified.

## Security metadata

FCP security attributes are shown, but SCA does not infer read/update/admin permissions
from a successful read and does not attempt authorization.

## Hardware variability

The AU9540 advertises extended APDU and high clock rates; SCA does not assume those
advertised capabilities work until verified per card. The verified card uses T=0.

## TUI

- Requires an interactive terminal.
- TUI line coverage is excluded; behavior is covered by Textual integration tests.
- Very narrow terminals may truncate wide tables; use the CLI/report for full detail.

## Reports

- Redaction is default; `--no-redact` is an explicit local action.
- CSV is a normalized section/path/field/value table, not a multi-sheet workbook.
- JSON reports are schema `sca.report/v1`; future schema changes must remain versioned.

## pySim

The optional adapter is a lazy bridge, not a dependency. Normal decoder behavior does not
change based on pySim availability.
