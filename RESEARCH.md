# Research notes

This file keeps the measurements, the handshake method, the version details, and the sources. The short guide is [README.md](README.md). The Spanish short guide is [README.es.md](README.es.md). Rollout steps are in [MIGRATION.md](MIGRATION.md) and [MIGRATION.es.md](MIGRATION.es.md). The local page is [below](#local-demo).

`pqscan` connects to a TLS 1.3 or SSH server and reports which key exchange the handshake used. For TLS the question is whether the server agreed on the hybrid group X25519MLKEM768, or on a classical group such as X25519 or P-256. For SSH it is whether the server negotiated `mlkem768x25519-sha256`, or a classical algorithm such as `curve25519-sha256`.

It also prints the TLS version, the cipher suite, and the signature and public-key algorithm of the leaf certificate. Those last two are there so you can see that the certificate is usually still classical. Turning on a hybrid key exchange does not replace the signature.

TLS uses the standard library. SSH uses [`golang.org/x/crypto/ssh`](https://pkg.go.dev/golang.org/x/crypto/ssh). The module needs Go 1.26 or newer.

```sh
pqscan [tls] [flags] host[:port] ...
pqscan ssh [flags] host[:port] ...
pqscan pubkey [public-key line]
```

`tls` is the default. A missing port means 443 for TLS and 22 for SSH. `pubkey` reads one public key and does not dial anything.

## Why the key exchange is the part to change first

TLS does two different public-key jobs.

The key exchange is how the browser and the server agree on the secret that encrypts the session. With X25519 or P-256, that agreement is elliptic-curve Diffie-Hellman. Someone who records the handshake today cannot read it with a normal computer. A cryptographically relevant quantum computer, running Shor's algorithm, is expected to be able to recover that secret later from the recorded handshake. Traffic saved now could be decrypted then. People call this harvest-now-decrypt-later, or store-now-decrypt-later. [OpenSSH's post-quantum page](https://www.openssh.com/pq.html) describes the same problem for SSH.

The signature is how you know you reached the right server. Forging a classical signature (RSA, ECDSA, Ed25519) would let someone impersonate that server in the future. It does not open a recording of a session that already happened. OpenSSH's page says there is no equivalent store-now-decrypt-later problem for signatures, and that the practical deadline for signatures is to retire classical signature keys before such a quantum computer exists.

So the change that protects data you send today is the key exchange. Signatures matter, and they are a larger operational job. They are not the first switch.

The symmetric cipher, here usually `TLS_AES_128_GCM_SHA256`, is a third thing again. AES with a 256-bit key is what national-security guidance still wants for the bulk encryption. The cipher is not what `pqscan` is measuring. A row that says `TLS_AES_128_GCM_SHA256` can still be a classical key exchange, or a hybrid one.

## What the December 2026 statements actually say

On 2 December 2026, [Amazon, Anthropic, Apple, Cloudflare, Google, Meta, Microsoft, OpenAI, and Oracle](https://www.anthropic.com/news/joint-statement-post-quantum-cryptography) published a short joint statement. They support US government guidance to move to the NIST post-quantum standards and to speed that migration up. The statement itself does not name an algorithm, and it does not describe an attack.

The guidance they point at is the [joint statement from the Office of the National Cyber Director, NSA, and CISA](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/), also 2 December 2026 (the [CISA copy](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities) is the same text). It says American companies have disclosed discoveries that affect the security of some cryptography in use. It also says, in consultation with those companies, that recent advances "do not present an immediate and widespread threat" to that cryptography. It tells industry and government to speed up the upgrade anyway.

A companion NSA note, [Immediate Actions to Push Toward Post-Quantum](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF), is more concrete about what to inventory. It tells operators to record algorithms that are not in CNSA 2.0 or CNSA 1.0, and the examples include elliptic curves other than P-384 and P-521, and EdDSA. It does not publish a break of Curve25519 or P-256, and it does not say those curves fail today. For TLS it says to move services to TLS 1.3 and, when a hybrid key exchange is wanted, to configure it according to [RFC 10024](https://datatracker.ietf.org/doc/rfc10024/). [Filippo Valsorda's note](https://words.filippo.io/nsa-advisory/) reads that inventory list as implicating P-256 and Curve25519. That is his reading of what the list leaves out. It is not a sentence the NSA printed.

Separately, on 30 November 2026, Anthropic published four papers on lattice cryptography, found by an internal research model, with a Lean formalization: [anthropics/formal-math, `lattices`](https://github.com/anthropics/formal-math/tree/main/lattices). The repository says the results are asymptotic, and that the algorithms are not practical for the parameter sets of ML-KEM and ML-DSA. ML-KEM and ML-DSA are built on structured lattices. A result that is not practical against those parameter sets is not a reason to turn the hybrid off. It is a reason to keep the classical half of the hybrid, so a later break of the lattice half does not, by itself, expose the session.

NIST's standards, published 13 August 2024:

- [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), ML-KEM. A key-encapsulation mechanism. This is the post-quantum half of the key exchange.
- [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), ML-DSA. Signatures. This is the later migration.
- [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final), SLH-DSA. Hash-based signatures, a different family, with larger signatures.

CNSA 2.0, the suite NSA specifies for national security systems, is stricter than what the public web is turning on. The same NSA note's table lists ML-KEM-1024 for key establishment and ML-DSA-87 for signatures, for all classification levels. X25519MLKEM768 is ML-KEM-768 combined with X25519. It is the hybrid Go, OpenSSL 3.5, and OpenSSH 10 actually deploy, and it is the one this tool tests. It is not the CNSA 2.0 parameter set. Using only ML-KEM-1024 on a public website would refuse ordinary clients. For a normal service, the step you can take now is to offer X25519MLKEM768 and still allow a classical group for clients that do not have it.

## What the hybrid does, and what it does not

X25519MLKEM768 runs X25519 and ML-KEM-768 and combines the two results. The design goal of that combination is: the session stays confidential if at least one of the two halves is sound. OpenSSH, writing about its own hybrid `mlkem768x25519-sha256`, says the combination is no worse than X25519 even if the post-quantum half is completely broken. The other direction is why you enable it. If X25519 is the half that fails and ML-KEM-768 holds, the recorded session stays protected. If both halves fail, the hybrid does not save you.

Go has implemented this in the standard library since Go 1.24, in [`crypto/mlkem`](https://pkg.go.dev/crypto/mlkem), and `crypto/tls` uses it. The constant is [`tls.X25519MLKEM768`](https://pkg.go.dev/crypto/tls#X25519MLKEM768), IANA group 4588. `pqscan` does not reimplement the cryptography. It only reports what the handshake selected.

Two details that are easy to get wrong, both from the Go 1.27 `crypto/tls` documentation and source:

- Since Go 1.24 the default `CurvePreferences` already include X25519MLKEM768. `GODEBUG=tlsmlkem=0` restores the older default. An explicit `CurvePreferences` list overrides that setting.
- Go ignores the order of `CurvePreferences`. It re-sorts with its own preference, and hybrid groups rank above classical ones. Putting X25519 first and X25519MLKEM768 second still negotiates the hybrid. To stay classical, leave the hybrid group out of the list.

From Go 1.26 the default also includes SecP256r1MLKEM768 (4587) and SecP384r1MLKEM1024 (4589). X25519MLKEM768 is still preferred when the server supports it. Go 1.27 adds a pure ML-KEM-1024 group (514); it is not on by default. `pqscan`'s HYBRID column is specifically "this server completed a handshake when the only group offered was X25519MLKEM768". It is not "any post-quantum group".

`ConnectionState.CurveID`, the field the TLS scan reads, was added in Go 1.25. The group constant exists in Go 1.24, but a program built with Go 1.24 cannot ask the connection which group was chosen. The module requires Go 1.26 because `golang.org/x/crypto` v0.59.0, which performs the SSH key exchange, declares `go 1.26.0`.

## Version matrix

Every row below is restated from the sections around it, or from the OpenSSH and local-demo notes further down. `pqscan`'s HYBRID column is only "a handshake completed when the sole TLS group offered was X25519MLKEM768", or, for SSH, "`mlkem768x25519-sha256` was negotiated". It is not "any post-quantum algorithm".

| Stack | What changed | What this tool does with it |
| --- | --- | --- |
| Go 1.23 and older | Cannot offer X25519MLKEM768. | A scan built with that toolchain cannot see the hybrid. |
| Go 1.24 | `crypto/mlkem`. Default `CurvePreferences` include X25519MLKEM768 (IANA 4588). `GODEBUG=tlsmlkem=0` restores the older default. An explicit list overrides that setting. Go ignores the order of `CurvePreferences` and ranks hybrids above classical groups. | The default TLS probe prefers the hybrid unless that `GODEBUG` is set. |
| Go 1.25 | `ConnectionState.CurveID`. | The TLS scan reads the negotiated group from that field. The group constant exists in 1.24, but a 1.24 build cannot ask which group was chosen. |
| Go 1.26 | Default also includes SecP256r1MLKEM768 (4587) and SecP384r1MLKEM1024 (4589). X25519MLKEM768 is still preferred when the server supports it. `golang.org/x/crypto` v0.59.0 declares `go 1.26.0`. | This module requires Go 1.26. The HYBRID column stays specific to X25519MLKEM768. |
| Go 1.27 | Adds a pure ML-KEM-1024 group (514). It is not on by default. | The 4 December 2026 runs below were made with Go 1.27.4. |
| OpenSSL 3.5 | Adds `X25519MLKEM768`, `SecP256r1MLKEM768`, and `SecP384r1MLKEM1024`. | nginx needs a build that shows OpenSSL 3.5 or newer in `nginx -V`. Older OpenSSL does not know the group name and nginx will not start. |
| OpenSSH 9.0 (April 2022) | `sntrup761x25519-sha512` becomes the default key exchange. | This client does not run it. The SNTRUP column says `advertised` when the name, or `sntrup761x25519-sha512@openssh.com`, is in KEXINIT. |
| OpenSSH 9.9 | Adds `mlkem768x25519-sha256`. | That is the SSH name of the same pair as TLS `X25519MLKEM768`. |
| OpenSSH 10.0 (April 2025) | Makes `mlkem768x25519-sha256` the default. | `HYBRID` = `yes` only when that algorithm was negotiated on the hybrid-only probe. |
| OpenSSH 10.1 and later | Warns when a connection does not use a post-quantum key exchange. | The warning is about the connection, not a `pqscan` column. |
| OpenSSH 10.6 | `ssh-mldsa44-ed25519` is the composite host key. `ssh-mldsa44-ed25519@openssh.com` is the experimental name from before 10.6. Those keys have to be regenerated. | PQ HOST KEY is an advertisement. This Go SSH library cannot select the composite host key. A key just generated with `ssh-keygen -t mldsa44-ed25519` on 10.6p2 is a pubkey `yes`. |
| CNSA 2.0 | ML-KEM-1024 for key establishment and ML-DSA-87 for signatures, all classification levels. | X25519MLKEM768 is ML-KEM-768 with X25519. It is what Go, OpenSSL 3.5, and OpenSSH 10 deploy, and what this tool tests. It is not the CNSA 2.0 parameter set. |

## Signatures are a later step

The leaf columns exist to make that gap visible. In the runs below, every leaf is ECDSA with SHA-256. `post_quantum` in the JSON is false. Replacing those signatures means new certificate chains (ML-DSA, FIPS 204), clients and trust stores that accept them, and larger handshakes. CNSA 2.0 asks national security systems for ML-DSA-87. Doing that badly, for example by serving only a post-quantum certificate to clients that cannot verify it, takes the site offline. `pqscan` will report a post-quantum leaf when Go recognizes one. It does not issue certificates, and it does not tell you that your chain is ready.

## Build it

Install [Go 1.26 or newer](https://go.dev/dl/). From a checkout of this repository:

```sh
go build -o pqscan ./cmd/pqscan
./pqscan cloudflare.com google.com github.com
./pqscan ssh github.com gitlab.com
```

Once the module is public, this also works:

```sh
go install github.com/markcial/pqscan/cmd/pqscan@latest
```

Other ways to pass hosts. A missing port means 443. Blank lines and `#` comments in a file are ignored. `-` reads stdin.

```sh
./pqscan -f examples/hosts.txt
./pqscan -json cloudflare.com
printf '%s\n' cloudflare.com google.com | ./pqscan
./pqscan -timeout 8s -v cloudflare.com
```

Each host gets three TLS 1.3 handshakes, one after another, each limited by `-timeout` (default 5s):

| Probe | What the client offers |
| --- | --- |
| default | Go's default groups. Since Go 1.24 that prefers X25519MLKEM768, unless `GODEBUG=tlsmlkem=0`. |
| hybrid | Only X25519MLKEM768. This is the support test. It still succeeds if the server supports the hybrid and the client would otherwise have preferred a classical group. |
| classical | Only X25519, P-256, P-384, and P-521. This shows the fallback, and it shows that omitting the hybrid really does negotiate a classical group. |

Certificate verification is on. For the local example server, which uses a self-signed certificate, pass `-insecure`. Do not pass `-insecure` against a host you do not trust. `-servername` overrides the name used for SNI and for verification.

`-require-hybrid` exits 1 if any host that answered does not support X25519MLKEM768. A host that could not be scanned also exits 1. Bad flags or no hosts exit 2.

## How to read a row

This is a real run, on 4 December 2026, with Go 1.27.4. The command was `pqscan -timeout 8s cloudflare.com google.com github.com`. The leaf on cloudflare.com was issued by Google Trust Services (see the JSON below), so this path was talking to Cloudflare and not to a TLS-intercepting proxy. Run it yourself. Servers change, and a proxy on your network will show you the proxy.

```
client: go1.27.4
NEGOTIATED uses this client's default groups (X25519MLKEM768 is preferred since Go 1.24, unless GODEBUG=tlsmlkem=0).
HYBRID is a second handshake that offers only X25519MLKEM768. CLASSICAL offers only X25519, P-256, P-384 and P-521.
LEAF SIG / LEAF KEY are the server certificate. Classical signatures are still the common case.

HOST                TLS      NEGOTIATED      KIND       HYBRID  CLASSICAL  CIPHER                  LEAF SIG      LEAF KEY
cloudflare.com:443  TLS 1.3  X25519MLKEM768  hybrid     yes     X25519     TLS_AES_128_GCM_SHA256  ECDSA-SHA256  ECDSA
google.com:443      TLS 1.3  X25519MLKEM768  hybrid     yes     X25519     TLS_AES_128_GCM_SHA256  ECDSA-SHA256  ECDSA
github.com:443      TLS 1.3  X25519          classical  no      X25519     TLS_AES_128_GCM_SHA256  ECDSA-SHA256  ECDSA

3 hosts, 3 reached, 2 support X25519MLKEM768.
```

Reading github.com, which is the interesting row:

- `TLS 1.3` is the protocol version. `pqscan` refuses anything older, because the hybrid group exists only in TLS 1.3.
- `NEGOTIATED` is the group a stock Go 1.27 client got. `X25519` means Curve25519, classical. `KIND` is `classical`.
- `HYBRID` is `no`. The second handshake, which offered only X25519MLKEM768, was refused. `no` means a TLS refusal. `error` would mean a timeout, a DNS failure, or a certificate problem. `yes` means the server completed the handshake on that group.
- `CLASSICAL` is the group from the third handshake. Here it is also X25519, which matches the default. On a hybrid server this column is still X25519: the server can do both, and a classical client still gets the classical group.
- `CIPHER` is the symmetric suite. It is the same on all three rows. It does not tell you whether the key exchange was hybrid.
- `LEAF SIG` and `LEAF KEY` are the certificate. ECDSA with SHA-256 is classical. Cloudflare and Google negotiated a hybrid key exchange and still presented a classical certificate. That is the normal state in late 2026.

`CurveP256` in a cell is NIST P-256. `CurveP384` and `CurveP521` are the other two NIST curves Go offers in the classical probe.

`-json` prints one document. `default_groups: true` means the probe left `CurvePreferences` empty. `group_id` 4588 is X25519MLKEM768 and 29 is X25519. This is `pqscan -json -timeout 8s cloudflare.com` from the same day and the same Go version:

```json
{
  "client": "go1.27.4",
  "results": [
    {
      "host": "cloudflare.com",
      "address": "cloudflare.com:443",
      "server_name": "cloudflare.com",
      "hybrid_supported": true,
      "negotiated": "X25519MLKEM768",
      "negotiated_kind": "hybrid",
      "classical_group": "X25519",
      "tls_version": "TLS 1.3",
      "cipher_suite": "TLS_AES_128_GCM_SHA256",
      "leaf": {
        "subject": "CN=cloudflare.com",
        "issuer": "CN=WE1,O=Google Trust Services,C=US",
        "signature_algorithm": "ECDSA-SHA256",
        "public_key_algorithm": "ECDSA",
        "post_quantum": false
      },
      "probes": [
        {
          "name": "default",
          "default_groups": true,
          "ok": true,
          "negotiated": "X25519MLKEM768",
          "group_id": 4588,
          "kind": "hybrid",
          "tls_version": "TLS 1.3",
          "cipher_suite": "TLS_AES_128_GCM_SHA256"
        },
        {
          "name": "hybrid",
          "default_groups": false,
          "groups": [
            "X25519MLKEM768"
          ],
          "ok": true,
          "negotiated": "X25519MLKEM768",
          "group_id": 4588,
          "kind": "hybrid",
          "tls_version": "TLS 1.3",
          "cipher_suite": "TLS_AES_128_GCM_SHA256"
        },
        {
          "name": "classical",
          "default_groups": false,
          "groups": [
            "X25519",
            "CurveP256",
            "CurveP384",
            "CurveP521"
          ],
          "ok": true,
          "negotiated": "X25519",
          "group_id": 29,
          "kind": "classical",
          "tls_version": "TLS 1.3",
          "cipher_suite": "TLS_AES_128_GCM_SHA256"
        }
      ]
    }
  ]
}
```

A host that is not accepting connections is an error, not a "no". This was `pqscan -timeout 2s 127.0.0.1:1`. The process exited 1.

```
HOST         TLS  NEGOTIATED  KIND  HYBRID  CLASSICAL  CIPHER  LEAF SIG  LEAF KEY
127.0.0.1:1  -    -           -     error   error      -       -         -

127.0.0.1:1: dial tcp 127.0.0.1:1: connect: connection refused

1 host, 0 reached, 0 support X25519MLKEM768.
```

## See both modes on your own machine

`examples/server` is a TLS 1.3 server with two modes. The certificate is a self-signed ECDSA P-256 certificate, generated in memory, so the signature stays classical on purpose. Nothing listens on the public internet.

The whole difference is which groups are listed:

```go
func configFor(mode string, cert tls.Certificate) (*tls.Config, error) {
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	}
	switch mode {
	case "hybrid":
		cfg.CurvePreferences = []tls.CurveID{
			tls.X25519MLKEM768,
			tls.X25519,
			tls.CurveP256,
		}
	case "classical":
		cfg.CurvePreferences = []tls.CurveID{
			tls.X25519,
			tls.CurveP256,
		}
	default:
		return nil, fmt.Errorf("unknown mode %q (want hybrid or classical)", mode)
	}
	return cfg, nil
}
```

Terminal one, hybrid. Terminal two, classical. Then scan both. `-insecure` is only because the certificate is self-signed.

```sh
go run ./examples/server -mode hybrid -addr 127.0.0.1:8443
go run ./examples/server -mode classical -addr 127.0.0.1:8444
./pqscan -insecure -v 127.0.0.1:8443 127.0.0.1:8444
```

This is a real run of that pair, on ports 18443 and 18444, same Go version, same day. `-v` prints the groups each probe offered. The classical server's hybrid probe fails with `remote error: tls: handshake failure`, and the table shows `no` rather than treating that refusal as a broken scan.

```
HOST             TLS      NEGOTIATED      KIND       HYBRID  CLASSICAL  CIPHER                  LEAF SIG      LEAF KEY
127.0.0.1:18443  TLS 1.3  X25519MLKEM768  hybrid     yes     X25519     TLS_AES_128_GCM_SHA256  ECDSA-SHA256  ECDSA
127.0.0.1:18444  TLS 1.3  X25519          classical  no      X25519     TLS_AES_128_GCM_SHA256  ECDSA-SHA256  ECDSA

127.0.0.1:18443
  default    X25519MLKEM768    offered: go default
  hybrid     X25519MLKEM768    offered: X25519MLKEM768
  classical  X25519            offered: X25519,CurveP256,CurveP384,CurveP521
  leaf       ECDSA-SHA256  ECDSA  (classical signature)
  subject    CN=pqscan example
127.0.0.1:18444
  default    X25519            offered: go default
  hybrid     -                 offered: X25519MLKEM768
             remote error: tls: handshake failure
  classical  X25519            offered: X25519,CurveP256,CurveP384,CurveP521
  leaf       ECDSA-SHA256  ECDSA  (classical signature)
  subject    CN=pqscan example

2 hosts, 2 reached, 1 supports X25519MLKEM768.
```

The first row is the point of the three probes. The server supports the hybrid, the default client selects it, and a client that offers only classical groups still gets X25519. The second row is a server that never lists the hybrid. The default client, which would have preferred the hybrid, lands on X25519, and the hybrid-only probe is refused.

Since Go 1.24, an empty `CurvePreferences` on a server is already the hybrid mode. The example lists the groups so the two modes are visible next to each other.

## Enable it in Go

For a server you already have, set the minimum version and the groups. Keeping X25519 and P-256 in the list leaves a path for older clients. Go will still prefer the hybrid whenever the client offers it.

```go
srv := &http.Server{
	Addr: ":443",
	TLSConfig: &tls.Config{
		MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.X25519,
			tls.CurveP256,
		},
	},
}
```

Do not "prefer classical" by writing `[]tls.CurveID{tls.X25519, tls.X25519MLKEM768}`. Go reorders that list and still selects the hybrid. To disable the hybrid, omit it, or set `GODEBUG=tlsmlkem=0` for the process and leave `CurvePreferences` empty. Check the result with `pqscan` rather than by reading the source. A client built with Go 1.23 or older cannot offer the group, so scan from a current toolchain.

A Go client does not need a code change. The default client since Go 1.24 offers the hybrid first. `pqscan` is that client, plus the two restricted probes.

## Enable it in nginx (OpenSSL 3.5 or newer)

OpenSSL 3.5 added three hybrid groups: `X25519MLKEM768`, `SecP256r1MLKEM768`, and `SecP384r1MLKEM1024`. The manual for [`SSL_CTX_set1_groups_list`](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/) describes how a server picks one. This was not run against nginx in this repository. Check the library you actually have:

```sh
nginx -V
openssl version
openssl list -tls1_3 -tls-groups | tr ':' '\n' | grep -i mlkem
```

`nginx -V` has to show OpenSSL 3.5 or newer. On older OpenSSL the group name is unknown and nginx will not start.

The list syntax matters. A colon separates groups that OpenSSL treats as the same priority. Inside one of those groups, a key share the client already sent wins, so a client that leads with X25519 can stay on X25519 even if it also supports the hybrid. A slash starts a new, lower priority. The server then asks again, with a HelloRetryRequest, when the client supports the higher group but did not send a key share for it.

```nginx
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ecdh_curve X25519MLKEM768/X25519:prime256v1;
```

Read that line as: prefer X25519MLKEM768, and if the client does not support it, allow X25519 or P-256. TLS 1.2 ignores the ML-KEM group, because the group only exists in TLS 1.3, so this does not by itself turn TLS 1.2 off.

Do not set the list to `X25519MLKEM768` alone on a public listener. Clients without the hybrid cannot connect. After a reload, scan the site with `pqscan`. You want `HYBRID` = `yes` and `CLASSICAL` = a real group, not `no`.

OpenSSL's manual also warns that the hybrid key share makes the first ClientHello larger, and that a broken firewall can drop a handshake that no longer fits in one packet. If that happens, their documented workaround is to keep the group but not predict that key share (`?X25519MLKEM768` in the OpenSSL list). Fixing the firewall is the better outcome. `pqscan` will show a timeout or a refusal if the handshake never finishes. It cannot tell you that a firewall was the cause.

## Check an SSH server

`pqscan ssh` does for SSH what the default command does for TLS. It opens four connections. One reads the server's `SSH_MSG_KEXINIT` and stops. The other three perform a key exchange with [`golang.org/x/crypto/ssh`](https://pkg.go.dev/golang.org/x/crypto/ssh) v0.59.0 and then disconnect.

That library implements `mlkem768x25519-sha256`, `curve25519-sha256`, and `ecdh-sha2-nistp256`, `ecdh-sha2-nistp384`, and `ecdh-sha2-nistp521`. Those results are negotiated: both sides ran the exchange, and the host key signed it. The library checks that signature. It does not compare the key with `known_hosts`, because this is a scan, not a login.

It does not implement `sntrup761x25519-sha512`. When that name (or `sntrup761x25519-sha512@openssh.com`) is present, the SNTRUP column says `advertised`. That means the name was in the server's KEXINIT list. This client did not run that exchange. `-require-hybrid` ignores it. The flag is true only when `mlkem768x25519-sha256` was negotiated on the hybrid-only probe.

No user authentication is attempted. The client sends the SSH `none` method, which carries no credentials, and disconnects as soon as the key exchange is done. `none` is how a client learns that a real login would be required. On a server that allows `none`, the connection succeeds and is closed immediately.

This is a real run on 4 December 2026 with Go 1.27.4. The command was `pqscan ssh -timeout 8s github.com gitlab.com`.

```
HOST           SERVER               NEGOTIATED             KIND    HYBRID  CLASSICAL          HOST KEY             SNTRUP      PQ HOST KEY
github.com:22  SSH-2.0-91c8027f     mlkem768x25519-sha256  hybrid  yes     curve25519-sha256  ecdsa-sha2-nistp256  advertised  no
gitlab.com:22  SSH-2.0-GitLab-SSHD  mlkem768x25519-sha256  hybrid  yes     curve25519-sha256  ecdsa-sha2-nistp256  no          no

2 hosts, 2 reached, 2 negotiated mlkem768x25519-sha256.
```

Reading github.com:

- `NEGOTIATED` is `mlkem768x25519-sha256`. That exchange completed. `KIND` is `hybrid`. `HYBRID` is `yes` because a second connection that offered only that algorithm also completed.
- `CLASSICAL` is `curve25519-sha256`, from a third connection that did not offer the hybrid. The server can do both.
- `HOST KEY` is `ecdsa-sha2-nistp256`, a classical signature. GitHub's KEXINIT lists `ssh-ed25519` first and also lists `rsa-sha2-512`, `rsa-sha2-256`, and `ssh-rsa`. This client prefers `ecdsa-sha2-nistp256` over `ssh-ed25519`, so that is the one negotiated. None of those names is ML-DSA. The JSON field `host_key_kind` is `classical`.
- `SNTRUP` is `advertised`. GitHub lists both `sntrup761x25519-sha512` and `sntrup761x25519-sha512@openssh.com`. gitlab.com does not, so its cell is `no`. Both servers still negotiated the ML-KEM hybrid.
- `PQ HOST KEY` is `no` on both. Neither server listed `ssh-mldsa44-ed25519`. That column is an advertisement, same as SNTRUP, because this Go SSH library cannot select the composite host key. `-require-pq-hostkey` would exit 1 for these two hosts.

`pqscan ssh -json -timeout 8s github.com` from the same run:

```json
{
  "client": "go1.27.4",
  "results": [
    {
      "host": "github.com",
      "address": "github.com:22",
      "server_name": "github.com",
      "protocol": "ssh",
      "hybrid_supported": true,
      "negotiated": "mlkem768x25519-sha256",
      "negotiated_kind": "hybrid",
      "classical_group": "curve25519-sha256",
      "server_version": "SSH-2.0-91c8027f",
      "host_key_algorithm": "ecdsa-sha2-nistp256",
      "host_key_kind": "classical",
      "advertised": {
        "source": "ssh_msg_kexinit",
        "kex": [
          "mlkem768x25519-sha256",
          "sntrup761x25519-sha512",
          "sntrup761x25519-sha512@openssh.com",
          "curve25519-sha256",
          "curve25519-sha256@libssh.org",
          "ecdh-sha2-nistp256",
          "ecdh-sha2-nistp384",
          "ecdh-sha2-nistp521",
          "diffie-hellman-group-exchange-sha256",
          "kex-strict-s-v00@openssh.com"
        ],
        "host_keys": [
          "ssh-ed25519",
          "ecdsa-sha2-nistp256",
          "rsa-sha2-512",
          "rsa-sha2-256",
          "ssh-rsa"
        ],
        "sntrup761x25519": true,
        "ssh_mldsa44_ed25519": false
      },
      "probes": [
        {
          "name": "default",
          "default_groups": false,
          "groups": [
            "mlkem768x25519-sha256",
            "curve25519-sha256",
            "ecdh-sha2-nistp256",
            "ecdh-sha2-nistp384",
            "ecdh-sha2-nistp521",
            "diffie-hellman-group14-sha256",
            "diffie-hellman-group16-sha512",
            "diffie-hellman-group-exchange-sha256"
          ],
          "ok": true,
          "negotiated": "mlkem768x25519-sha256",
          "kind": "hybrid",
          "source": "negotiated"
        },
        {
          "name": "hybrid",
          "default_groups": false,
          "groups": [
            "mlkem768x25519-sha256"
          ],
          "ok": true,
          "negotiated": "mlkem768x25519-sha256",
          "kind": "hybrid",
          "source": "negotiated"
        },
        {
          "name": "classical",
          "default_groups": false,
          "groups": [
            "curve25519-sha256",
            "ecdh-sha2-nistp256",
            "ecdh-sha2-nistp384",
            "ecdh-sha2-nistp521"
          ],
          "ok": true,
          "negotiated": "curve25519-sha256",
          "kind": "classical",
          "source": "negotiated"
        }
      ]
    }
  ]
}
```

`source` on a probe is `negotiated`. `advertised.source` is `ssh_msg_kexinit`. `kex-strict-s-v00@openssh.com` is in the name list and is not a key exchange this client runs.

## Enable it in OpenSSH 10

[OpenSSH's post-quantum page](https://www.openssh.com/pq.html) says `sntrup761x25519-sha512` has been the default key exchange since OpenSSH 9.0 (April 2022), that `mlkem768x25519-sha256` was added in OpenSSH 9.9, and that OpenSSH 10.0 (April 2025) made `mlkem768x25519-sha256` the default. The ML-KEM hybrid is the NIST one (FIPS 203, ML-KEM-768, combined with X25519). The sntrup hybrid is the older one. It is still a hybrid, and it is not ML-KEM. The SSH algorithm `mlkem768x25519-sha256` is the same pair as TLS `X25519MLKEM768`, with a different name.

On OpenSSH 10 you usually change nothing, unless `KexAlgorithms` in `sshd_config` has already replaced the default. An explicit list that keeps the NIST hybrid first, the older hybrid second, and a classical fallback for old clients:

```
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256
```

Reload sshd, then scan it:

```sh
pqscan ssh host
```

You want `NEGOTIATED` = `mlkem768x25519-sha256` and `HYBRID` = `yes`. `SNTRUP` = `advertised` if you left that algorithm in the list. Removing `curve25519-sha256` will lock out clients that cannot do a hybrid. Do that only when you know every client is new enough.

If `pqscan` is not the tool you have on that machine, OpenSSH's own client still shows the negotiated algorithm:

```sh
ssh -v user@host
```

Look for `kex: algorithm: mlkem768x25519-sha256`. `sshd -T | grep ^kexalgorithms` shows what the server is configured to offer, which is the advertisement, not the algorithm a particular client negotiated.

OpenSSH 10.1 and later warn when a connection does not use a post-quantum key exchange. The page explains how to silence that per host, and asks you not to treat the warning as optional on a server you can upgrade.

Host keys are signatures, not the key exchange. A session can use `mlkem768x25519-sha256` and still authenticate the server with an ECDSA or Ed25519 host key, which is what the sample above shows. OpenSSH's page, as fetched for the TLS half of this tutorial, described post-quantum host-key signatures as later work. Check `ssh -Q key-sig` on the version you have before assuming a release lacks them. `pqscan` labels a host key `post-quantum` when the algorithm name contains ML-DSA or SLH-DSA, and `hybrid` when the name also contains a classical algorithm such as Ed25519.

For a server written with `golang.org/x/crypto/ssh`, the switch is the same shape as the TLS one. The library ignores names it cannot run, so putting `sntrup761x25519-sha512` in this list does not advertise it:

```go
cfg := &ssh.ServerConfig{NoClientAuth: false}
cfg.KeyExchanges = []string{
    ssh.KeyExchangeMLKEM768X25519,
    ssh.KeyExchangeCurve25519,
}
```

Leave `KeyExchanges` empty and the library's default already prefers `mlkem768x25519-sha256`. To stay classical, set the list to `ssh.KeyExchangeCurve25519` and the NIST ECDH names, with the hybrid left out.

## Local demo

One page, served by this repository. Nothing here is deployed.

```sh
go run ./cmd/pqscan-web
```

Open [http://localhost:8080](http://localhost:8080) and paste one input. The page answers post-quantum: yes, partial, or no.

- A hostname or an `https://` URL is a TLS scan. You get the negotiated group, whether a handshake with only X25519MLKEM768 succeeded, and the leaf signature.
- `ssh://host` or `host:22` is an SSH scan. You get the negotiated key exchange, the host key that was selected, and whether `ssh-mldsa44-ed25519` is advertised. A port other than 22 needs the `ssh://` form.
- An OpenSSH public key, including an `authorized_keys` line with options and a comment, is parsed in this process. It is not uploaded and it is not written to disk. `ssh-mldsa44-ed25519` is a post-quantum hybrid. `ssh-mldsa44-ed25519@openssh.com` is the experimental name from before OpenSSH 10.6, and those keys have to be regenerated. Every other type is classical. Anything that looks like a private key is refused, and the key material is not copied into the result.

The same key check on the command line:

```sh
pqscan pubkey "$(cat ~/.ssh/id_ed25519.pub)"
pqscan pubkey -f ~/.ssh/id_ed25519.pub
```

By default the server dials only port 443 and port 22. It refuses a loopback, private, or link-local address, including a name that resolves to one, and it connects to the address it already checked so a later DNS answer cannot move the dial. `--allow-private` is the switch for `examples/server` on this machine. That mode also skips TLS verification, because the example certificate is self-signed. Each client address gets thirty checks a minute, and four checks run at a time.

This is a real run from that page on 4 December 2026.

| Input | Verdict | What came back |
| --- | --- | --- |
| `cloudflare.com` | partial | Negotiated X25519MLKEM768. Classical fallback X25519. Leaf ECDSA-SHA256, subject `CN=cloudflare.com`. |
| `github.com` | no | Negotiated X25519. The X25519MLKEM768 handshake did not complete. Leaf ECDSA-SHA256, subject `CN=github.com`. |
| `ssh://github.com` | partial | Banner `SSH-2.0-91c8027f`. Negotiated `mlkem768x25519-sha256`, classical fallback `curve25519-sha256`, host key `ecdsa-sha2-nistp256`. `sntrup761` advertised. PQ host key no. |

A public key just generated with OpenSSH 10.6p2, `ssh-keygen -t mldsa44-ed25519`, is **yes**. `pqscan pubkey` prints a 1344-byte composite (ML-DSA-44 is 1312 bytes, Ed25519 is 32) and fingerprint `SHA256:470+C+r2oX5z9KhyCfUHdS5b7rZkMmCAceSDKDANS4o`. OpenSSH's own `ssh-keygen -l` prints that same fingerprint. The `512` it prints next to the fingerprint is the private-key size recorded for this type, not the public key.

A public key just generated with `ssh-keygen -t ed25519` is **no**: 256-bit Ed25519, fingerprint `SHA256:WDSUHArOGOL9nft6iKy9kIT1f+Gbw5XxBxlL8ka2JDU`, which matches `ssh-keygen -l`.

![cloudflare.com checked in the local demo: partial, hybrid key exchange, classical leaf](docs/local-demo.png)

## What this tool does not do

- It does not audit a certificate chain, a trust store, or when a certificate expires. The TLS scan reports the leaf's algorithms. The SSH scan reports the host-key algorithm and does not pin it to `known_hosts`.
- It does not prove a server is safe. For TLS, `yes` means one handshake selected X25519MLKEM768 when that was the only group offered. For SSH, `yes` means `mlkem768x25519-sha256` was negotiated. `advertised` is not that.
- A middlebox, a load balancer, or a TLS-intercepting proxy can answer instead of the origin. Read the leaf subject and issuer, or the SSH banner.
- TLS opens three connections per host. SSH opens four. That is fine for a handful of names. It is not a polite way to sweep the internet.
- Tests in this repository talk to `127.0.0.1` only. They do not need a network.

## Develop

```sh
go test ./...
go vet ./...
go build ./...
```

CI runs those three on Go 1.26 and on the current stable Go. One test builds this CLI and points it at `examples/server` in both TLS modes. Another builds it and points `pqscan ssh` at an in-process SSH server in hybrid and classical modes. The demo tests post to `/api/check` against that example TLS server and an in-process SSH server.

## Verified on

4 December 2026, from the official tarballs, after checking the published checksum and the PGP signature:

- OpenSSL 3.5.10 (1 Dec 2026). SHA-256 `809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03` matches openssl.org. The signature is the OpenSSL key `B146 647E 45A7 B339 47AB 226B 2A2C 87D1 6169 2D40`.
- nginx 1.30.8, linked to that OpenSSL (`nginx -V` reports OpenSSL 3.5.10). The signature is Sergey Kandaurov's key published at nginx.org (`D678 6CE3 03D9 A902 2998 DC6C C846 4D54 9AF7 5C0A`).
- OpenSSH 10.6p2, built against that OpenSSL (`OpenSSH_10.6p2, OpenSSL 3.5.10`). The base64 SHA-256 matches the 10.6p2 release note (`muRIcgkM8vBrPPn/FH5/FvMJZxNAdj7S+ZJIOYrinVs=`). The signature is Damien Miller's key from `https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/RELEASE_KEY.asc`.

`nginx -t` accepted `ssl_ecdh_curve X25519MLKEM768/X25519:prime256v1`. On `127.0.0.1:18448`, `pqscan -insecure` reported TLS 1.3, `X25519MLKEM768`, hybrid `yes`, classical fallback `X25519`. `openssl s_client -groups X25519 -tls1_3` negotiated TLS 1.3 with peer temp key `X25519`.

`sshd -t` accepted `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256`. `pqscan ssh 127.0.0.1:2229` negotiated `mlkem768x25519-sha256` (hybrid `yes`, classical `curve25519-sha256`). `ssh-keygen -t mldsa44-ed25519` and `pqscan pubkey -f` on the `.pub` printed `post-quantum: yes`. With that key as a host key, `pqscan ssh -require-pq-hostkey` exited 0 and the `PQ HOST KEY` column was `advertised`.

## License

MIT. Copyright 2026 Marc Garcia Sastre.

## Sources

- [Joint statement on transition to post-quantum cryptography](https://www.anthropic.com/news/joint-statement-post-quantum-cryptography), Amazon, Anthropic, Apple, Cloudflare, Google, Meta, Microsoft, OpenAI, and Oracle, 2 December 2026.
- [Joint statement from ONCD, NSA, and CISA](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/), 2 December 2026. [CISA copy](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities).
- [Immediate Actions to Push Toward Post-Quantum](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF), NSA cybersecurity advisory.
- [RFC 10024](https://datatracker.ietf.org/doc/rfc10024/), the hybrid TLS key-agreement document that advisory points to.
- [FIPS 203, ML-KEM](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204, ML-DSA](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 205, SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final). NIST, 13 August 2024.
- [Four papers on lattices](https://github.com/anthropics/formal-math/tree/main/lattices), Anthropic, commit dated 30 November 2026. The README states that the algorithms are not practical for the ML-KEM and ML-DSA parameter sets.
- [What to Make of the NSA Advisory](https://words.filippo.io/nsa-advisory/), Filippo Valsorda. An interpretation of the advisory, not a government text.
- [`crypto/tls`](https://pkg.go.dev/crypto/tls) and [`crypto/mlkem`](https://pkg.go.dev/crypto/mlkem). X25519MLKEM768 since Go 1.24. `ConnectionState.CurveID` since Go 1.25.
- [`golang.org/x/crypto/ssh`](https://pkg.go.dev/golang.org/x/crypto/ssh) v0.59.0. Negotiates `mlkem768x25519-sha256`. Does not implement `sntrup761x25519-sha512`.
- [SSL_CTX_set1_groups_list](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/), OpenSSL 3.5. Hybrid groups and the `:` / `/` list syntax.
- [OpenSSH: Post-Quantum Cryptography](https://www.openssh.com/pq.html). `mlkem768x25519-sha256` default since OpenSSH 10.0.
