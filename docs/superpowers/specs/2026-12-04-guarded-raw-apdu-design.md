# Guarded Raw APDU Editor — Design

**Date:** 2026-12-04  
**Status:** Proposed — awaiting approval  
**Target:** SCA 0.2.0

## Intent

Add a deliberate escape hatch that can send arbitrary ISO/IEC 7816 APDUs to a real or
mock card, so an authorized lab operator can perform CREATE/UPDATE/DELETE operations
that are not covered by the registry. Read/decode behavior remains unchanged.

The user selected **Raw APDU editor** over registry-scoped CRUD. This design therefore
does **not** invent file-editing semantics: the operator supplies the APDU bytes and
accepts responsibility. Decoded read workflows remain available.

## Goals

- Send one arbitrary APDU at a time to the selected reader/card.
- Show raw response, decoded status word, timing, and selected APDU context.
- Permit real-card writes only after independent explicit safety gates.
- Keep all existing read-only CLI/TUI behavior unchanged by default.
- Preserve APDU logs for the current session.
- Work against the deterministic mock backend.

## Non-goals

- No PIN/ADM guessing, recovery, or automatic authorization.
- No credential storage or logging.
- No automatic retries after security failures.
- No batch scripts, background writes, or unattended retry loops.
- No decoded CREATE/UPDATE semantics in this release.
- No protection against a determined operator sending a destructive APDU after
  confirmation; that is the accepted purpose of the feature.

## Safety gates

A write-class APDU requires all of the following:

1. `--enable-writes` on the command, and `SCA_ENABLE_WRITES=1` in the environment.
2. `--confirm-write "I UNDERSTAND THE RISK"` exactly.
3. An interactive TTY confirmation (default) or `--yes` for explicitly non-interactive
   automation.
4. A live reader/card session with `SCARD_LEAVE_CARD`.
5. A TUI modal confirmation if invoked from the TUI.

Read-only APDUs continue through the existing read-only policy without these gates.

APDU classification is conservative: SELECT/READ BINARY/READ RECORD/GET RESPONSE/STATUS
are read-only; anything else is write-class.

## Authentication

The operator can send VERIFY APDUs manually as part of the raw workflow. SCA does not
prompt for, store, derive, or automatically retry PIN/ADM credentials.

Security status words such as `63CX` are returned verbatim. SCA does not retry them.

## Interface

CLI:

```bash
sca apdu send \
  --raw "00D6000004DEADBEEF" \
  --enable-writes \
  --confirm-write "I UNDERSTAND THE RISK"
```

`sca apdu send` prints:

- transmitted APDU
- response bytes
- SW1/SW2 and meaning
- elapsed milliseconds
- whether the command was read-only or write-class

TUI:

- Add a guarded command input in the APDU Monitor pane.
- Read-only APDU: send immediately as today.
- Write-class APDU: show a modal with command, card identity, warning text, and a typed
  confirmation phrase. Cancel is the default.

## Core design

- Add `WriteAuthorization` (frozen model): enabled, confirmation token matched, operator
  confirmed, source (`cli`/`tui`).
- Add `UnsafeAPDUPolicy`: permits any structurally valid APDU only when a valid
  `WriteAuthorization` is attached to the current command invocation.
- `CardSession` gains an optional `write_authorization` parameter used only for one
  `transmit_raw_authorized()` call; the default session remains read-only.
- The write gate is evaluated in `CardSession` immediately before `backend.transmit`.
- The APDU log marks write-class entries as `unsafe-write-authorized` and records the
  confirmation source. No secrets are included.
- No global “writes permanently enabled” state.

## Error handling

- Malformed APDU hex: usage error, no card I/O.
- Missing gate: policy error, no card I/O.
- Card removal/sharing/protocol errors: existing typed errors.
- Security status: returned as card response, not retried.
- Card is never reset by the write command unless `--reset-card` is separately supplied.

## Tests

- Default policy rejects D6/DC/E0/E4 and zero backend transmissions occur.
- Wrong/missing confirmation phrase: zero transmissions.
- Correct gates: D6 reaches the mock backend and returns a response.
- Read-only APDU bypasses write confirmation and still uses the read-only policy.
- Command log marks authenticated raw writes distinctly.
- TUI modal cancellation sends nothing; confirmation sends once.
- Credentials are never included in command/response logs.
- Mock CRUD sequence (CREATE/UPDATE/DELETE) succeeds through raw APDUs; real hardware
  tests remain opt-in and require an explicit writable lab card.

## Documentation and rollback

- README, security model, CLI reference, TUI guide, limitations, and changelog get a
  prominent destructive-operation warning.
- Version becomes `0.2.0`; tag only after tests and review.
- Rollback is a code revert; no card state is recoverable by SCA.

## Approaches considered

1. Registry-scoped decoded CRUD — safer, but rejected by the user.
2. Raw APDU editor — selected; maximum flexibility, operator responsibility.
3. Mock-only raw editor — rejected because the user chose real-card writes.

## Approval required

This design deliberately permits destructive commands after explicit confirmation. It
must be approved before implementation.
