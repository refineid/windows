<!-- Copyright 2026 Petri Koistinen
     SPDX-License-Identifier: Apache-2.0 -->
# Browser client certificate selection

Use this Windows development tool to investigate [#99](https://github.com/refineid/windows/issues/99).
It isolates three ways of reaching an authentication endpoint after card insertion.
It uses the installed browsers and their usual certificate providers. It does not open a
reader or implement an alternative card stack.

| Treatment | With the reader empty | After insertion |
| --- | --- | --- |
| Keep | Request an optional client certificate and keep the anonymous connection open | Request the same origin again |
| Close | Same request, reply with HTTP `Connection: close` | Request the same origin on a new connection |
| Cold | Leave a third port untouched | Make the first request to that origin |

The page uses credentialed fetches from a fourth localhost port. Only the exact page
origin can read the replies. Kestrel listens on IPv4 loopback, uses HTTP/1.1 with a single TLS version,
and disables TLS resumption and renegotiation. These settings separate persistent
connections from resumed sessions. See [HTTP persistence](https://www.rfc-editor.org/rfc/rfc9112.html#section-9.3)
and the client certificate requests in [TLS 1.2](https://www.rfc-editor.org/rfc/rfc5246.html#section-7.4.4)
and [TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.3.2).
The lab uses initial handshake authentication only. It never requests TLS 1.3
post-handshake authentication.

## Run

Use the .NET 10 SDK and a current ASP.NET Core HTTPS development certificate.
Run `dotnet dev-certs https --check --trust` to check the browser trust setup.
The tool never installs a certificate or changes trust settings. Use a test VM.
Do not trust a DVV test root to run the experiment.

```powershell
dotnet run --project tests/BrowserTls -c Release -- --self-test
dotnet run --project tests/BrowserTls -c Release
dotnet run --project tests/BrowserTls -c Release -- --server-only-warmup
```

TLS 1.2 is the default. To repeat a run with TLS 1.3, put `--tls13` first
after the argument separator. For example, run
`dotnet run --project tests/BrowserTls -c Release -- --tls13 --self-test`.
Use a host supporting the selected version. The server checks the negotiated
version on each measurement and refuses a mismatch.

The self-test uses a disposable software client key to check the real TLS paths.
For a browser run, start the server with the activated organizational test card inserted.
It selects exactly one current DVV TEST G5R leaf with client authentication and digital
signature usage in the current user's Personal store. It pins the SHA-256 fingerprint
for this run. The server never uses the card's private key. The pin is a lab identity
check and provides no production trust or revocation decision.

Run the commands separately. The default experiment reproduces late insertion.
The last command is a separate control. It asks for no certificate on the first two
connections even with the card in the reader, then requests one on new handshakes
for those ports. Each browser gets its own three endpoint ports. Use a dedicated clean browser profile and the matching browser URL for
each run. Ports do not isolate cookies. Credentialed fetches can carry unrelated
localhost cookies. Do not browse other localhost apps in these profiles. The
server ignores cookies, never sets one and logs no request headers.

1. For the default run, remove the card and wait for its Windows entries to
   disappear. For the server-only warmup, keep it inserted throughout.
2. Open one printed URL in the corresponding browser. Use Firefox Private with the
   RefineID PKCS#11 module for the original reproduction. Record the browser mode.
   Do not load multiple copies or reload the page. A new process gives fresh ports.
3. If an empty reader still triggers a chooser, cancel it and record that fact.
   Never select another identity. Wait for both initial rows to show Anonymous.
4. In the default run insert the same card and wait ten seconds. Click Authenticate once. Respond only
   to native prompts for the test card. Avoid delays that let the idle connection expire.
5. Each row makes a probe and an immediate repeat. The arrow separates
   the two observations on screen. The server compares each connection ID to
   the preceding request for the same browser and treatment.
6. Save only the result rows. Stop with Ctrl+C. The lab also expires after 30 minutes.

## Interpretation

Compare the connection IDs within each row's browser and treatment. `Reused` means
the same Kestrel connection actually served both requests. `Reconnected` means a
different connection served the probe, including if the browser closed a keep-alive
socket on its own. A different socket whose handshake started before the warm
request completed is marked `Preconnected`. Treat that as inconclusive. The
`request` field records the TLS client certificate policy at handshake start.
`FirstContact` means the first measured request at the third port.
`Anonymous` is a completed TLS connection without a client certificate. `Matched`
requires the pinned test certificate and TLS proof of key possession. A failed fetch
or an absent observation is inconclusive.

A warm connection can stay anonymous after the card becomes available. A negative
result after reconnecting may also reflect browser certificate selection, a cancelled
chooser, or provider state. A cold success checks that the same browser can use the card.
These observations cannot establish which connection a different site uses.
