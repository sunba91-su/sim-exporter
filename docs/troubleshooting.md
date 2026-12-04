# Troubleshooting

## `SCARD_E_SHARING_VIOLATION` / `0x8010000B`

Another PC/SC client holds the card. In this environment a user-run
`pySim-shell.py -p 0` process was holding it.

Diagnose:

```bash
ps -eo pid,tty,args | grep -E 'pySim|pcsc_scan|opensc'
sca doctor
```

Close the other client in its own terminal, then rerun `sca doctor`. SCA does not kill
other processes or force exclusive access.

## No reader (`0x80100017`)

```bash
lsusb | grep -i 058f
pcsc_scan -r
systemctl status pcscd --no-pager
```

Ensure `pcsc-lite` and `pcsc-lite-ccid` are installed. Reconnect the reader. The AU9540
should appear as `058F:9540`.

## No card / unpowered (`0x8010000C`, `0x80100067`)

Reseat the card. Check that the reader LED/activity indicates a card. SCA translates
these to typed errors rather than tracebacks.

## Protocol mismatch (`0x8010000F`)

Use `--protocol T=0` or `--protocol T=1`. `auto` negotiates T=0 or T=1. Remember:
PySCard integer `1` means T=0, not T=1.

## Card removed during scan

The session is marked disconnected. Reinsert and press F5 in the TUI or rerun the CLI.
No stale selection state is reused across sessions.

## File restricted (6982/6985)

The file is present but access conditions are not satisfied. SCA reports `RESTRICTED`.
It does not attempt PIN/ADM recovery. This is intentional.

## File not found (6A82)

The card does not have the file or application. This is distinct from a registry
definition: the file may be in the standard model but absent on this card.

## Wrong length (6CXX)

SCA retries once with the corrected Le and logs both operations.

## `pcscd` inactive

Fedora socket-activates `pcscd`. It can become active only after the first PC/SC client.
Run `sca readers list` or `pcsc_scan`; if it still fails, inspect:

```bash
journalctl -u pcscd --no-pager -n 50
```

## TUI appears blank / terminal issues

Use a modern terminal with a TTY. `sca tui` requires an interactive terminal. For CI or
pipes use the CLI. Set `TERM=xterm-256color` if needed.

## Python import error for `smartcard`

The virtual environment cannot see the distro PySCard. Recreate with:

```bash
rm -rf .venv
python3 -m venv --system-site-packages .venv
.venv/bin/python -m pip install -e ".[dev]"
```

Or install `pyscard` inside the venv.

## Report contains masked values

That is the default. Use `--no-redact` for local analysis of public identifiers. Never
expect SCA to reveal protected secrets.
