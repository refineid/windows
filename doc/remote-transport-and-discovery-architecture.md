# Phone readers on Windows

Windows initiates both [RAPP transports](../core/Documentation/protocols/rapp-transport-and-discovery-hierarchy.md).
A phone can advertise on the local network and over Bluetooth LE at the
same time. Neither an advertisement nor a Bluetooth address identifies
the selected document.

```mermaid
flowchart TD
    UI[WinUI] --> FFI[RAPP bridge]
    FF[Firefox PKCS#11] --> Phone
    Web[Windows key provider] --> Agent[User agent]
    FFI --> Phone
    Agent --> Phone
    Phone[Windows phone connector] --> IP[DNS-SD and TCP]
    Phone --> BLE[Bluetooth LE and GATT]
    IP --> Session[One authenticated RAPP session]
    BLE --> Session
    Session --> Device[Phone reader]
```

## Pairing

1. WinUI accepts a code from the phone. The requester collects network
   and Bluetooth candidates. It tracks offers across connections, visits
   other candidates when one is busy and respects the phone's retry delay.
2. The requester saves the pending record under the user's DPAPI protection.
   The writer holds `pairing-confirmation.lock` while awaiting the peer's
   `pairing.stored`. A notification can wake the agent during this interval.
   A reader may still use earlier confirmed pairings.
3. Confirmation promotes the pending record. Failure rolls it back.
   Process exit releases ownership, so the next load can discard an
   abandoned record. `pairing-set.lock` serializes short changes to the set.
   Readers skip repairs when another writer owns it or the snapshot changed.

## Using a paired reader

The connector scans for Bluetooth services while looking for a matching
network service. It prefers the network and can establish a session over
GATT when the network is unavailable. A phone may refuse a session
preamble intended for another nearby phone. An unsuccessful route alone
does not revoke the saved pairing.

Windows shares a GATT subscription across processes. The app, agent and
browser module take turns using it. A waiting foreground request can
ask an idle holder to yield. An operation stays on the session on which
the user started it. Transport failure never replays a signing request.

Pairing and session transport are independent. A phone that offers
pairing only on the local network can still serve a paired computer
over Bluetooth. A successful session alone does not establish that the
phone accepts Bluetooth pairing.

Core's document registry gives a local insertion precedence. The agent
publishes an eligible phone identity for browsers only after checking
the local slots and the live phone report. A change of source invalidates
the selection. Passport details and images are separate, explicit WinUI
requests. They do not create browser credentials.

## Opening a Bluetooth link

One Windows client at a time owns the Bluetooth channel. After checking
the negotiated MTU, the owner tries to clear any stale subscription.
It waits for that call to return and checks for cancellation. It then
attaches the receive handler and enables indications. Only a successful
enable permits the first routing write. The phone needs the subscription
to send a reply.

See [connection setup](../crates/refineid-rapp-ble/src/gatt.rs) and
[hardware checks](stpa-windows-ble-requester.md#6-hardware-verification).

## Boundaries

- `refineid-rapp-ble` owns WinRT scanning, GATT and transport selection.
- `refineid-rapp-core` manages the requester and the network transport
  using Core's RAPP types. `refineid-rapp-cli` is the development client.
- `refineid-windows-credential-store` owns Windows persistence. Discovery
  hints authorize neither a session nor a signature.
- PIN, PUK and CAN stay on the device operating the physical reader.
  Keep credentials, pairing codes and document contents out of logs.

See [Windows safety constraints](stpa-windows-ble-requester.md) and
[the remote card bridge](remote-card-bridge.md).
