# Security Model, Identity Model, and Redaction

## Safety commitments

Version 1 is read-only at the APDU engine boundary. It does not implement:

- file/card updates, creation, deletion, termination, or resize
- PIN/ADM verification, guessing, recovery, or credential changes
- authentication, key derivation, network security context extraction
- applet installation/removal or GlobalPlatform privilege changes
- SIM cloning, equipment identity spoofing, or registry bypass
- extraction of Ki, OP/OPc, keys, private identities, or protected secrets

There is no production code path that can transmit a mutating APDU. `APDUPolicy`
rejects it before the transport.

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

- accidental card mutation by UI/CLI bugs
- brute-force FID/noise generation
- credential guessing
- logging protected card data
- network exfiltration/telemetry
- presenting model-only files as physical facts

Not in scope:

- physical bus sniffing or reader firmware attacks
- malicious PC/SC daemon
- side-channel attacks on the card
- network-side subscriber analysis
- write-enabled lab programming (deliberately absent from v1)

## Offline behavior

Normal analysis performs no HTTP requests, DNS lookups, telemetry, cloud calls, or
runtime downloads. Operator name lookup uses bundled JSON. Reports are local files.
pySim integration is optional and lazy; it is never required for analysis.
