# APDU Engine and Read-Only Policy

## Command object

`CommandAPDU` models `CLA INS P1 P2 Lc Data Le` and supports short and explicit extended
encoding.

Verified master-file selection:

```text
00 A4 00 04 02 3F 00
```

GET RESPONSE:

```text
00 C0 00 00 2C
```

## Policy gate

`APDUPolicy.authorize()` runs inside the session lock, immediately before
`backend.transmit()`. Rejection happens before bytes reach the reader.

Allowed:

| INS | Command | Restriction |
|---|---|---|
| A4 | SELECT | P1=00 P2=00/04/0C, or P1=04 P2=00 |
| B0 | READ BINARY | no command data |
| B2 | READ RECORD | record mode P2 low bits 100b |
| C0 | GET RESPONSE | P1=00 P2=00 |
| F2 | STATUS | P1=00 P2=00 |

Allowed classes: `00`, `80`, `A0`.

Rejected examples: UPDATE BINARY/RECORD, DELETE, APPEND/STORE, VERIFY, CHANGE
REFERENCE DATA, DISABLE/ENABLE PIN, INTERNAL/EXTERNAL AUTHENTICATE, GET CHALLENGE,
MANAGE CHANNEL, GET DATA, PUT KEY, STORE DATA, TERMINATE DF/EF.

This is a hard safety boundary, not a UI preference.

## Response handling

`ResponseAPDU` decodes status words into distinct categories:

- `9000` success
- `61XX` more data; GET RESPONSE required
- `9FXX` more data / T=0 handling
- `6CXX` wrong length; retry once with corrected Le
- `6282` end of file
- `6982` security status not satisfied
- `6985` conditions of use not satisfied
- `6A82` file/application not found
- `6A86` incorrect P1/P2
- `6D00` instruction unsupported
- `6E00` class unsupported

Unknown status words remain explicit and are not collapsed into a generic failure.

## GET RESPONSE chaining

For `61XX`, the session issues GET RESPONSE using the command class and remaining length,
appends returned bytes, and repeats up to 16 hops. For `9FXX`, it uses class `00`.
The verified SELECT MF exchange is:

```text
TX 00 A4 00 04 02 3F 00
RX 61 2C
TX 00 C0 00 00 2C
RX 62 2A 82 02 78 21 83 02 3F 00 ... 90 00
```

## Logging

Every approved transmission records sequence, command, response data, SW, decoded SW
meaning, elapsed milliseconds, and policy reason. Report redaction replaces response
payloads by default while preserving command, SW, timing, and policy evidence.

## Timeouts and recovery

PySCard does not expose a per-transmit timeout through `CardConnection.transmit`.
`--timeout` is stored in configuration and used by higher-level orchestration boundaries.
Card removal, unpowered card, sharing violation, and protocol mismatch are translated
to typed errors; the session is marked disconnected after removal. There are no retries
for security/authentication operations because no such operation is allowed.

## Serialization

A single `threading.RLock` covers policy authorization, transmission, GET RESPONSE
chaining, and selection state. TUI worker threads and concurrent callers cannot
interleave a SELECT and READ.
