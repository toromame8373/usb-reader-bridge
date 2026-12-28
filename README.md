# usb-reader-bridge

Use an RW-5100 USB smart-card reader (VID `04DD`, PID `9259`) from a
Windows application without a kernel driver for the reader itself, and
without turning off Memory Integrity (HVCI).

The reader's USB interface is bound to Microsoft's WinUSB driver, and a
user-mode proxy `winscard.dll` placed next to the target application
talks to it directly. Every other reader is forwarded unchanged to the
real `%SystemRoot%\System32\winscard.dll`, loaded by absolute path, so
existing readers keep working. The system-wide PC/SC stack is not
modified; only applications with the proxy DLL beside them see the
virtual reader.

## Status (verified range)

Verified on real hardware, 2026-12-28, Windows 11 x64 with HVCI on and
the reader bound to WinUSB:

- Virtual reader appears in `SCardListReadersW`.
- `SCardConnectW` succeeds (recovery → STATUS → 500 ms wait → cold
  reset → GET_ATR → protocol select), T=1, IFSC 124.
- `SCardStatusW` returns state, protocol and ATR.
- Card-absent connect fails cleanly with `SCARD_E_NO_SMARTCARD`.
- Forwarding path: with `EnableVirtualReader=0` the virtual reader
  disappears and the call reaches the real System32 `winscard.dll`
  (on a machine with no other reader attached it answered
  `SCARD_E_NO_SERVICE`, the real stack's response with the Smart Card
  service stopped).
- APDU transmit (`SCardTransmit`) round-trip: SELECT MF
  `00 A4 00 00 02 3F 00` first drew a device NAK frame; the proxy
  answered with a T=1 R(other-error) retransmit request, accepted the
  R-block reply (raw reply header `0x25`, nibble-swapped `0x52`),
  retransmitted the I-block, and received the card response
  `6E 00` (SW=6E00, class byte not supported by that card — a normal
  card answer proving the transmit path, not a proxy error).

Not yet verified:

- Other readers actually attached: listing them through the proxy,
  and alongside the virtual reader.
- Use from a real target application folder (for example TVTest).

## Layout

- `crates/rw5100-core` — protocol framing and parsing (pure logic,
  unit-tested, including real-hardware reply vectors).
- `crates/winscard-proxy` — the proxy `winscard.dll` (x64).
- `crates/rw5100-test` — verification tool: loads the proxy DLL from
  its own folder and walks EstablishContext → ListReaders → Connect →
  Status/ATR → one harmless SELECT MF APDU → Disconnect. It reads no
  card ID or personal data.
- `crates/rw5100-diag` — read-only device enumeration diagnostic.
- `winscard-proxy.ini.example` — configuration sample. Copy it next to
  the proxy DLL as `winscard-proxy.ini`.

## Build

```text
cargo test -p rw5100-core
cargo build --release --target x86_64-pc-windows-gnu -p winscard-proxy -p rw5100-test -p rw5100-diag
```

## Use

1. Bind the reader's USB interface to WinUSB (for example with Zadig,
   or a signed INF package that includes `winusb.inf`). The device
   does not report a WinUSB compatible ID, so this step is required;
   the only kernel driver involved afterwards is Microsoft's signed
   `winusb.sys`, which is why HVCI can stay on.
2. Put `winscard.dll` and `winscard-proxy.ini` next to the target
   application's executable, matching its bitness (currently x64
   only). Start with `EnableVirtualReader=0` to verify pure forwarding,
   then set it to `1` to advertise the virtual reader.
3. To roll back, delete those two files from the application folder.
   Nothing in System32 is changed.

### Forwarding check (verification tool)

With the proxy DLL, ini and `rw5100-test.exe` in one folder, set
`EnableVirtualReader=0` in the ini and run:

```powershell
.\rw5100-test.exe forward
```

The virtual RW-5100 must not appear; any other readers listed come
from the real System32 `winscard.dll` through the proxy. If no other
reader is attached, `SCARD_E_NO_READERS_AVAILABLE` or
`SCARD_E_NO_SERVICE` (Smart Card service stopped) are also valid
forwarding results. Set `EnableVirtualReader=1` again afterwards and
run `.\rw5100-test.exe` for the virtual-reader check; other readers
should then be listed alongside the virtual one.

### Target application folder (e.g. TVTest)

1. First run both checks above in a test folder.
2. Copy `winscard.dll` and `winscard-proxy.ini`
   (`EnableVirtualReader=1`, logging off, diagnostics off) into the
   application folder, next to its x64 executable. Do not overwrite
   anything in System32.
3. Start the application and confirm the virtual reader can be
   selected and that existing readers still work.
4. Roll back by deleting those two files from the application folder.

Optional debug logging: set `LogFile=rw5100-proxy.log` in the ini.
USB frames are dumped in hex; APDU payloads are not logged (lengths
only), the ATR is logged. `DiagnosticCandidates=1` enables a
bring-up sweep of reset-sequence variants; leave it at `0` normally.

## Notes

- x64 only for now; a 32-bit application needs a 32-bit build.
- The proxy DLL is unsigned, so security software may warn about a
  same-named DLL next to an application. The forwarding target is
  fixed to the absolute System32 path and there is no hooking or
  injection.
- This is an original implementation written from observed device
  behaviour. It contains no third-party driver code or binaries.

## License

MIT. See [LICENSE](LICENSE).
