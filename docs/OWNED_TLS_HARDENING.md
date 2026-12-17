# Owned TLS defensive guardrails (S1)

Apply only the S1 patch for your exact source variant. The old RC2 and optional
M1 files remain usable for rollback. There is no wire change and no automatic
install or migration. The owned TLS certificate pin, certificate name and
validity, TLS and application authentication are unchanged.

## Storage and rotation
On the owned TLS entry points, specify one usable primary source. Prefer
`-secret-file`, a stable regular file owned by the service account and restricted
to it (for example mode 0600 on Linux). A trusted link to a regular file is
accepted. Store a high-entropy secret (the program's explicit key-generation
command produces 32 random bytes encoded as hex); length alone is not entropy.
Never pass secrets on shared command lines or paste them into support logs.
Existing ordinary RC2 retains inline `-secret` alone for compatibility; M1 still
requires a file. Files are capped at 4096 raw bytes, and blank/short keys fail
before listeners start. Any listed previous manual key must be valid. Up to 16
previous key files are supported. Errors name the config category or previous
key index, not the value or location.

Choose either a manual overlap list (`-secret-old-file`) or clock rotation
(`-rotate-period`, with a window of 0–8). They cannot be combined. To rotate
manually between compatible clients, make both intended keys available on the
server during an explicitly planned migration, update clients, then remove the
old key. Keep the overlap brief and authorized. A clock-derived round does not
recover from compromise of its master, and a key-file change is not automatic
revocation of an already-established session. If compromise is suspected, rotate
to independent credentials and revoke affected running sessions as well. Keep
the certificate private key protected, verify the new leaf pin out-of-band for
a certificate rotation, and coordinate trusted changes on both endpoints.
Intentional RC2 dual listeners still share their credential source; strict
validation applies when explicitly using a dedicated owned TLS listener.
Legacy-only configuration is unchanged.

## Local SOCKS admission
In `-transport tls`, pending local SOCKS setup is limited to 64 sockets, each
with a single 10-second read/write deadline from admission. The slot is released
and deadline removed after parsing a valid request and any local authentication,
before opening a remote stream or doing any data work. This does not limit
established transfers, sessions or active SOCKS work admitted after setup. The
kernel listen backlog and OS descriptors are separate limits. The server's
original active, pending and per-IP admission (and TLS setup deadline) remain.

Omit both SOCKS username and password only when local no-auth is deliberate.
When configured, both must contain 1 to 255 bytes. Keep SOCKS on loopback or
otherwise under independently authenticated local access control. SOCKS
authentication alone does not encrypt that local connection. Do not expose the
SOCKS listener to an untrusted network.

No defense here is a guarantee against a capable attacker. Protect endpoints,
access to the credential store and environment, pinned certificate management,
network policy, host limits and operating system updates. This patch does not
cover compromise of the host or authenticate control of an outside network.
