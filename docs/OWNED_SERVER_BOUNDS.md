# Dedicated TLS server resource bounds (S2)

This delta applies on the matching, previously verified S1 tree, not on the
upstream project or a different version. Standard owned TLS clients do not
need a protocol update. Existing certificate trust, identity and session
authentication checks, record crypto, stream framing, and original server
socket admission defaults are unchanged. Legacy, H2, QUIC and other listeners
do not inherit these new controls. Use a separate source tree and retain S1
for rollback. Do not assume this is broad resistance to an attacker.

## Two explicit bounds after authentication

The dedicated TLS listener defaults to 64 active target relay workers per
authenticated session (`-tls-max-session-relays`) and 512 across that listener
(`-tls-max-relays`). The legal ranges are 1–1024 and 1–4096 respectively, and
the session limit cannot exceed the listener limit. These flags require the
dedicated TLS listener. A relay can hold a socket or still be dialing or
cleaning up; its capacity does not return until the work and its UDP reader
stop. Pending accepted stream entries additionally use the original bounded
session queue. Counts are not aggregate memory or bytes-in-flight limits.

At capacity, a new stream is refused with the existing stream-close control,
which does not negotiate a new protocol or send an application-level status
reason. Some clients acknowledge a local SOCKS request before its remote
target is established; in that case a new stream's transfer ends without a
reply. If the carrier cannot enqueue its ordinary close, it is retired rather
than blocking or silently losing ordered control state. Such saturation can
end other streams on this same carrier. Pick caps compatible with allowed
workload and host capacity; don't expect caps alone to make every request
available. Custom split routes are not accepted on this dedicated server path. Standard SOCKS
TCP and SOCKS UDP destinations retain ordinary resolution and routing.
There is no new allow-list, rule for outside targets or automated service.

## Absolute setup and cleanup

The listener still allows 10 seconds for the existing authentication
sequence; its absolute clock now starts immediately after socket acceptance,
not when a worker is scheduled. The deadline is cleared only after successful
TLS and CDT setup. It doesn't constrain established application transfers.
Listener shutdown closes its admitted raw sockets and waits for their owned
handlers and child work. The TCP bridge retains ordinary directional
half-close handling. A pending target dial has a 10-second bound and is
cancelled if its owning session closes; the owned UDP reader is joined
before its relay releases capacity. When the standalone process runs only the
dedicated TLS listener, SIGINT and SIGTERM now use that cleanup path before
exiting normally. Mixed-listener configurations retain the previous behavior.
Active application flows end at shutdown; the existing client can open new
flows after the service is back.

For actual capacity protection, separately configure network ACLs, process
file descriptors and host resource limits, isolate egress as required, and
protect and rotate authentication material. This additive patch does not
address a compromised endpoint/key, an overloaded TCP/IP stack, or
distributed saturation of trusted network infrastructure.
