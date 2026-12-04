# Test Fixtures

Verified values are kept as inline constants in the tests that exercise them, so each
test shows the exact bytes it asserts. This directory documents their provenance.

## Hardware and APDU

- ATR: `3B 9F 96 80 1F 87 80 31 E0 73 FE 21 1B 67 4A 4C 75 30 37 02 59 BF`
- SELECT MF: `00 A4 00 04 02 3F 00`
- Card response: `61 2C`
- GET RESPONSE: `00 C0 00 00 2C`
- MF FCP:
  `62 2A 82 02 78 21 83 02 3F 00 A5 09 80 01 71 83 04 00 03 9E 98`
  `8A 01 05 8C 04 26 1A 00 00 C6 0C 90 01 60 83 01 01 83 01 81 83 01 0A`
- Lifecycle `05` = operational activated
- UICC characteristics `71`
- Available memory `237208` bytes

## Shatel network fixture

- SPDI: `A3 0B 80 09 34 F2 80 34 F2 02 34 F2 10` plus `FF` padding
  - `432-08`, `432-20`, `432-01`
- PNN records:
  - `smart SHATELmobile+`
  - `smart SHATELmobile`
  - `smart Shatel Mobile`
- OPL:
  - 432-20 → PNN 1, LAC 0000–FFFE
  - 432-11 → PNN 2
  - 432-35 → PNN 3
- EHPLMN: `432-20`
- ISIM domain: `ims.mnc008.mcc432.3gppnetwork.org`

The installable mock backend in `sim_analyzer.testing.mock_backend` encodes a synthetic
profile using these public network fixtures. Its ICCID is synthetic and redacted in
sample reports.

## Test doubles

PC/SC hardware is not required. `MockCardBackend` implements T=0-style `61XX` +
GET RESPONSE and supports card-removal injection. PC/SC wrapper tests replace the
`smartcard.scard` functions with deterministic fakes.
