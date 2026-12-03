# Standards References

SCA follows the relevant parts of:

- ISO/IEC 7816-3 — card/terminal electrical interface, ATR, protocols, TCK
- ISO/IEC 7816-4 — APDUs, status words, BER-TLV, files
- ETSI TS 102 221 — UICC terminal interface, FCP, filesystem
- ETSI TS 102 222 — administrative commands (implemented only as rejected policy cases)
- 3GPP TS 31.102 — USIM application and files
- 3GPP TS 31.103 — ISIM application and files
- 3GPP TS 31.111 — USAT (metadata awareness; no proactive command execution)
- 3GPP TS 23.003 — PLMN/IMEI/IMSI identifier structure
- 3GPP TS 23.038 — GSM 7-bit default alphabet
- 3GPP TS 24.008 — network name information element
- GlobalPlatform — security domain metadata awareness only

## Verified behavior vs assumptions

Verified from the supplied live fixtures and tests:

- ATR `3B 9F 96 80 1F 87 80 31 E0 73 FE 21 1B 67 4A 4C 75 30 37 02 59 BF`
- MF SELECT `00 A4 00 04 02 3F 00` → `61 2C`; GET RESPONSE returns the MF FCP
- FCP `7821`, FID `3F00`, lifecycle `05`, UICC characteristics `71`, memory `237208`
- SPDI `432-08`, `432-20`, `432-01`
- PNN and OPL Shatel records
- USIM/ISIM/ISD AIDs

Assumptions that SCA does **not** make:

- that every advertised APDU/clock capability works
- that a standard file exists on a card
- that a successful read grants update rights
- that service bits prove network authorization
- that card files reveal current registration
- that ATR bytes identify a chip vendor or operating system
