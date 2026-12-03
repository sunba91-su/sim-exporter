# Hardware Compatibility and Verification

## Verified reader

| Property | Value |
|---|---|
| Commercial name | SharkGSM |
| USB name | EMV Smartcard Reader |
| USB VID:PID | `058f:9540` |
| Chipset | Alcor Micro AU9540 |
| CCID | 1.10 |
| Protocols advertised | T=0, T=1 |
| Voltages | 1.8 V, 3 V, 5 V |
| PC/SC | confirmed |
| Fedora interface | pcsc-lite + pcsc-lite-ccid |

Verified live in this environment:

```text
PC/SC Readers
Index 0
Name  Alcor Micro AU9540 00 00
Card  present
USB   058F:9540
```

`sca readers list` reads card presence through `SCardGetStatusChange` and extracts the
ATR from the PC/SC reader state. USB identity is read from sysfs, without subprocesses.

## Verified ATR

```text
3B 9F 96 80 1F 87 80 31 E0 73 FE 21 1B 67 4A 4C 75 30 37 02 59 BF
```

Parsed attributes:

- Direct convention
- First protocol indicator T=0
- TA1 `96` → Fi=9, Di=6
- TD1 `80`, TD2 `1F`, TA3 `87`
- Historical bytes `8031E073FE211B674A4C7530370259`
- TCK `BF` (legacy T0..TCK XOR variant; warning is recorded)
- At the reader's 3.7 MHz clock, nominal factor-based bit rate is 231,250 bps; this is
  a computed value, not a claim that the card negotiated that rate.

## Live verification status at delivery

A user-run `pySim-shell.py -p 0` process holds the card. SCA correctly reports:

```json
{
  "category": "sharing",
  "message": "Unable to connect with protocol: T0 or T1. Sharing violation.: Sharing violation. (0x8010000B)",
  "hint": "Reader/card is in use by another PC/SC client",
  "scard_code": "0x8010000B"
}
```

`sca doctor` exits `3` and marks `card`/`atr` unavailable while still showing the reader
as healthy. This is the intended graceful behavior.

To complete live verification:

1. Exit any `pySim-shell`, `pcsc_scan`, OpenSC, or other PC/SC client holding the card.
2. Run `sca doctor`.
3. Run `sca card atr`, then `sca card info`.

No SCA code requires those steps to be automated, and SCA does not terminate other
processes or force exclusive card access.

## Card reset policy

By default SCA connects with `SCARD_LEAVE_CARD`: it does not reset the card or disturb a
shared PC/SC client's session/state. An active reset is available only by explicit
opt-in:

```bash
sca --reset-card card atr
```

Use it only when a card/reader combination genuinely needs a reset; it can invalidate
another client's selection/security state.

## Protocol mapping

PySCard returns integer `1` for T=0 and `2` for T=1. SCA normalizes:

```text
1 -> T=0
2 -> T=1
0 -> T=0
"t0"/"T=0" -> T=0
"auto" -> negotiate T=0 or T=1
```

Integer `1` is never interpreted as T=1.

## Known error handling

| SCARD error | SCA category |
|---|---|
| `0x8010000B` | sharing violation |
| `0x8010000C` | no card |
| `0x8010000F` | protocol mismatch |
| `0x80100017` | no reader |
| `0x80100067` | card unpowered |
| `0x80100069` | card removed |

Card removal during GET RESPONSE is identified and leaves the session disconnected.

## Other cards

The reader is standard PC/SC/CCID. Other T=0 or T=1 UICCs should work if PC/SC exposes
them. Capabilities such as extended APDU or maximum clock must be verified per card;
SCA does not assume advertised maxima are usable.
