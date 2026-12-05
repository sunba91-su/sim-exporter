# Security Model, Identity Model, and Redaction

## Safety commitments

Default analysis remains read-only at the APDU engine boundary. Version 0.3 adds
registry-scoped TUI CRUD and a deliberately gated raw APDU editor. Both send write-class
APDUs only after explicit authorization. The raw editor transmits an operator-supplied
APDU exactly once and can perform CREATE, UPDATE, DELETE, VERIFY, authentication,
applet/admin, termination, or any other card operation the operator constructs. That is
the accepted risk of the raw editor.

Normal analysis still does not implement:

- automatic PIN/ADM guessing, recovery, or credential changes
- automatic replay or retry after `63CX` security failures
- automatic applet installation/removal or GlobalPlatform privilege changes
- SIM cloning, equipment identity spoofing, or registry bypass
- extraction of Ki, OP/OPc, keys, private identities, or protected secrets
- arbitrary FID or DF/ADF creation/deletion
- decoded editing of ICCID, IMSI, keys, or protected identifiers

`CardSession.transmit()` remains allowlisted read-only. `transmit_raw_authorized()` is a
separate path requiring a valid `WriteAuthorization`; it never retries security errors.
CLI/TUI write gates are independent and explicit. TUI CRUD additionally requires a
hidden ADM1 (default) or PIN1 secret, writes a local backup before update/delete when
content is readable, and verifies update/create reads and delete absence. A successful
raw write is not backed up or reversible by SCA.

## Identifier model

| Identifier | Identifies | Where it lives |
|---|---|---|
| ICCID | The UICC/card subscription token | EF.ICCID on the UICC |
| IMSI | The subscriber identity in the mobile network | USIM/SIM protected subscriber data |
| MSISDN | A dialable subscriber number | Network/HLR and optional card records |
| IMEI | The mobile equipment | Mobile equipment, not the SIM |
| IMEISV | Equipment + software version | Mobile equipment |
| UICC | Physical smart-card platform | Card |
| USIM | 3GPP subscriber application | ADF.USIM on a UICC |
| ISIM | IMS subscriber application | ADF.ISIM on a UICC |

Subscriber identity and equipment identity are distinct. The SIM does not transmit the
IMEI. The mobile equipment/modem supplies equipment identity to the network. Standard
equipment-pairing metadata, where present, is not the source of the IMEI and cannot be
used by a read-only card analyzer to impersonate equipment.

The currently registered network is radio/modem/network state. A standalone card reader
observes configured PLMN lists and names, not live registration. SCA therefore reports
`registered_network_claim: "not_available_from_card_only"`.

## Redaction

Default redaction:

- traverses every Pydantic report section, nested model, dict, list, file field, and
  decoded structure
- masks ICCID/IMSI/MSISDN/IMPI/IMPU-style keys by name
- masks sensitive file names (`EF.ICCID`, `EF.IMSI`, `EF.MSISDN`, key/identity files),
  including raw and record data
- replaces APDU response payloads while retaining command, status word, timing, and
  policy decision
- sanitizes VERIFY/CHANGE/auth/key command payloads before they enter logs or
  CLI/TUI output
- records `redacted: true` in the report

Example: `8949440000001155314` → `89*************5314`.

`--no-redact` keeps public identifiers for local analysis. It does not expose protected
secrets because they are never read.

## Access metadata

FCP security attributes are displayed. SCA does not infer that a successful READ grants
UPDATE or administrative rights. `read_allowed`, `update_allowed`, and
`administrative_allowed` remain unknown unless a future standards-backed policy engine
can establish them without attempting authorization.

## Threat model

Protected against:

- accidental write transmission during normal analysis
- unconfirmed raw writes (environment + flag + phrase + operator confirmation)
- automatic retries after credential/security failures
- credential payloads in APDU logs and CLI/TUI output
- brute-force FID/noise generation
- logging protected card data
- network exfiltration/telemetry
- presenting model-only files as physical facts

Not in scope / accepted risk:

- an operator who deliberately confirms a destructive raw APDU
- physical bus sniffing, reader firmware, or malicious PC/SC daemon
- side-channel attacks on the card
- network-side subscriber analysis
- backup, rollback, or recovery of card state after a raw write
- decoded CRUD semantics: the raw editor sends exactly the bytes supplied

## Offline behavior

Normal analysis performs no HTTP requests, DNS lookups, telemetry, cloud calls, or
runtime downloads. Operator name lookup uses bundled JSON. Reports are local files.
pySim integration is optional and lazy; it is never required for analysis.
