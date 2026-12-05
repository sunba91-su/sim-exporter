# Architecture

## Goals

1. Never write to a production card.
2. Keep card I/O serialized and observational.
3. Distinguish standard-model data from physically verified data.
4. Keep decoding pure, testable, and independent from PySCard.
5. Use one snapshot (`AnalysisReport`) for CLI, TUI, reports, and comparison.
6. Run fully offline and without telemetry.

## Layers

### Presentation

- `sim_analyzer.cli` — Typer commands, JSON/rich output, exit codes.
- `sim_analyzer.tui` — Textual app and 16 panes. Card scans run in a thread worker.
- `sim_analyzer.exporters` — JSON, CSV, Markdown, standalone HTML, report diff.

### Orchestration

- `sim_analyzer.applications.analyzer.CardAnalyzer` — connects if needed, parses ATR,
  discovers applications, scans files, builds network/service/security summaries, and
  assembles `AnalysisReport`.
- `sim_analyzer.filesystem` — registry, EF.DIR discovery, bounded browser, tree.
- `sim_analyzer.crud` — registry-scoped mutations, decoded encoders, ADM verification,
  local backups, and read-back verification.

### Card I/O

- `core.backend.PcscBackend` — lazy PySCard/PCSC wrapper and error translation.
- `testing.mock_backend.MockCardBackend` — deterministic T=0 card.
- `core.card_session.CardSession` — one re-entrant lock around policy checks,
  transmission, GET RESPONSE chaining, wrong-length retry, and APDU logging.
- `core.policy.APDUPolicy` — read-only allowlist enforced before backend transmission.
- `core.policy.UnsafeAPDUPolicy` — one-shot bypass used only by the explicit raw editor.
- `core.raw_apdu` — raw APDU parser, read-only classifier, credential-log sanitizer.
- `core.write_authorization` — environment/flag/phrase/operator confirmation state.
- `core.apdu` / `core.status_words` — structured APDU and SW decoding.

### Pure decoders and metadata

- `decoders.iccid` — nibble-swapped BCD and Luhn.
- `decoders.plmn` — 2/3-digit MNC, filler nibbles, ACT bits, offline operator hints.
- `decoders.network` — PNN, OPL, SPDI, SPN, IMS domain, correlation.
- `decoders.services` — SST/UST/EST/IST service maps from bundled JSON.
- `core.tlv` / `core.fcp` / `core.atr` — standards-aware parsers with warnings.

### Security

- `security.redaction` — recursive report/APDU redaction.
- `security.metadata` — read-only FCP security metadata; never infers update rights.
- `security.policy` — sensitive file names plus the APDU policy re-export.

## Data flow

```text
PC/SC or mock
   │  CommandAPDU
   ▼
APDUPolicy.authorize()  ── reject mutation/authentication ──► PolicyViolationError
   │
CardSession lock
   │  raw response
   ▼
ResponseAPDU + SW decoder + GET RESPONSE / 6C retry
   │
FilesystemBrowser (registry allowlist only)
   │  FileEntry status + raw + decoded
   ├── TUI CRUD ── ADM VERIFY ── backup ── UPDATE/CREATE/DELETE ── read-back verify
   ▼
Decoders + Network/Service/Security summaries
   │
AnalysisReport
   ├── CLI rich/JSON
   ├── TUI panes
   ├── exporters (redacted by default)
   └── report comparison
```

## Safety boundaries

- Default `CardSession.transmit()` has no write path.
- `APDUPolicy` rejects write, credential, channel, and authentication instructions before
  `backend.transmit` is called.
- `CardSession.transmit_raw_authorized()` is a separate one-shot path; it requires a
  valid `WriteAuthorization` for any non-read-only instruction. It performs no automatic
  6C retry and logs VERIFY/CHANGE/auth/key payloads with data redacted.
- The CLI/TUI gates combine environment, explicit flag, typed phrase, and operator
  confirmation before that method is called.
- The filesystem browser only selects standard-registry FIDs and AIDs discovered from
  EF.DIR or the three known standard AIDs. It does not enumerate FIDs.
- Secret-bearing files are not in the registry.
- A successful read does not imply UPDATE permission.
- The card-only report explicitly refuses to claim the registered network.

## Error model

All expected failures derive from `SCAError` with a category, optional hint, and optional
SCARD code. CLI exit codes:

| Code | Class |
|---:|---|
| 0 | success |
| 2 | usage/config/export |
| 3 | no reader/PCSC |
| 4 | no card/unpowered |
| 5 | card/protocol/communication |
| 6 | APDU policy violation |

## Design decisions

- **Python 3.14 native environment.** pyscard 2.2.2 and Textual 8.2.8 support it.
- **PySCard first.** No subprocess parsing; PC/SC errors are translated directly.
- **Single analysis snapshot.** Avoids divergent CLI/TUI/report behavior.
- **Mock backend ships in the package.** Hardware-free CI and demos use identical paths.
- **Registry over brute force.** Correctness and safety beat speculative discovery.
- **JSON schema v1.** Reports are versioned and comparable.
- **TUI excluded from coverage gate.** UI behavior is covered by Textual integration
  tests; measured core coverage is 86.54%.
