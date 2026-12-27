# Timing Windows card insertion

Measure from the PC/SC notification to a usable client authentication
certificate. Record the first DVV result separately. A published entry
alone does not prove that the browser saw it or signed successfully.

## Capture

Use a development build on a test machine. For release-equivalent Rust
optimization, enable debug assertions only for `refineid-dev-errors` in
a local Cargo configuration. Never ship this configuration. Install the
matching minidriver and per-user agent. Check the process ID of
`CertPropSvc` and the interactive user's agent before each capture.

Run an elevated PowerShell session with a fresh file name.

```powershell
$provider = '{73257fc0-7c6d-48ef-b203-cda8df506467}'
$trace = Join-Path $env:TEMP ('insertion-' + [guid]::NewGuid() + '.etl')
logman.exe start RefineIDInsertion -p $provider 0xffffffffffffffff 5 -o $trace -ets
```

Open DVV authentication in Firefox Private with the main process running.
Record the first attempt after removing the card for five seconds and
reinserting it. Keep PIN entry local. Run another capture without browser
traffic for comparison. Stop the trace after the watcher returns to its wait.

```powershell
logman.exe stop RefineIDInsertion -ets
Get-WinEvent -Path $trace -Oldest |
    Where-Object ProviderId -eq ([guid]$provider) |
    Select-Object TimeCreated, ProcessId, ThreadId, Id
```

## Interpretation

[Stage IDs](../crates/refineid-dev-errors/src/insertion.rs) carry no payload.
Use PID to distinguish Windows propagation from the watcher's independent
provider query. Timings are wall clock and include scheduling and tracing.
Keep ETL files local. Standard ETW metadata still identifies processes.

- Use the wake after the empty inventory as the insertion origin. Check it
  against an independent PC/SC observer that sends no card commands.
- Compare channel entry to read completion with the sum of exchange to
  response intervals. These include USB, reader, card, VM and transport work.
- Compare the first provider acquisition, live container, issuer publication,
  authentication entry and signing entry separately. Windows can win the
  store race. Observe the user's Personal store independently for that case.
- Verify that the client authentication certificate and private key association
  match the reader after timing. A diagnostic provider query during the
  timed interval competes with the browser and changes the measurement.
- Report browser version, elapsed time and the first result. Keep certificate
  fields, reader identifiers, session URLs and credentials out of reports.

## Separate authentication from signing discovery

For a ready contact card with a stable insertion counter, time acquisition
(19 to 23) separately from the qualified certificate read (40 to 41).
The latter can happen after acquisition. A full container map needs the
real signing algorithm and key size, even if the caller only plans to
authenticate. Count how often Windows actually requests that map.

To isolate the cost, alternate the installed DLL and the candidate in a
read-only Card Module harness. Use a fresh shared PC/SC connection and a
new context each time, with the same card left in place. Compare these
two orders using `CardReadFile` under `mscp`.

1. Read `ksc00`, then `ksc01`, then `cmapfile`, then `ksc01` again.
2. Read `cmapfile`, then `ksc00`, then `ksc01` twice.

Check each certificate against its expected key usage and linked Personal
entry without printing certificate data. Only the first signing or full
map request should require a signing read within an unchanged context.
Close the context and connection after each sample. No PIN is needed.
Report acquisition and time to the first requested file separately.
Repeat the authentication-first sequence with a second shared handle
to the same insertion before reading `ksc01`. Check both roles and the
second signing read. Reject a different reader or insertion counter even
when the certificate matches.

These measurements exclude physical insertion, Windows propagation and
browser selection.

## Returning cards and handle changes

Time receipt (28) from the service write (38). The watcher polls the
local pipe alone, then checks the inventory (44) before publication.
Distinguish timeout (42), rejected message (43) and lost insertion (46).
A first encounter or a different document can require full discovery.

Include the first scheduled reconciliation after the browser pause in the
trace. With only authentication linked, expect one Core discovery
(10 to 11), no KSP query (5) and no qualified read (40). An existing
signing entry needs its own proof, even when both entry counts match.
Check for one read on first reconciliation and reuse while the reader,
insertion count and authentication leaf match. A missing signing entry
alone never triggers a read.
Keep the Windows propagation service and watcher process IDs separate.
During an isolated recovery test a named authentication query (5) may
itself trigger a Windows request for complete container metadata.

Count physical qualified reads (40 to 41) separately from reuse (45)
per process and insertion. The ten-second reuse window starts at the
successful physical read. A replacement handle still requires a live
authentication observation. A matching qualified leaf can then serve
the new context without importing the earlier handle's CSP overrides.
Compare readers with the same card, transport and build. Keep each
reader's first observation separate from its timed reinsertions.

To check module lifetime, use an isolated process and release the DLL
after each context. Repeat immediately, then wait beyond the ten-second
window. Verify that the second request uses the parsed qualified leaf,
that a hit does not renew the timer and that Windows unloads the DLL once
the timer releases the final reference. Check the two roles again after
reloading. The test only reads public files.

For USB attachment, disconnect the reader with the card still seated.
After the Personal entries disappear, load the test page and attach the
reader to Windows. Measure USB interface arrival, PC/SC presence, listener
creation, service confirmation and linked authentication separately.
Record the first click and a same-page retry after publication. A TCP
connection timestamp alone cannot identify a click or a TLS handshake.

On a system with Windows Hello for Business, leave its virtual slot
present throughout. With just one contact card, verify listener creation
(37), service notification (38), confirmation (28) and a fresh inventory
(44) before publication. Check both removal and reinsertion with the USB
reader attached. A second physical card must prevent the single-card
shortcut. Report Windows store timing separately from Firefox PKCS#11.

## ARM64 contact measurement before the equal-count swap fix

With an activated organizational test card and USB kept attached, an
independent PC/SC observer saw the linked authentication entry after
667 ms. The previous installation measured 669 ms on reader attachment.
These are individual observations with different starting conditions.
The observer polls every 10 ms.

On the timed reinsertion Windows began qualified discovery at 724 ms,
finished at 974 ms and reused it once. Both links were visible at
3,086 ms. The watcher made no qualified read and no provider query in
the follow-up pass. An earlier trace on this reader showed a separate
248 ms qualified read in that pass. The isolated named-key test still
triggered one qualified read within the provider. No browser or PIN
was involved in these timings.
