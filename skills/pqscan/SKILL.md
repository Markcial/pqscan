---
name: pqscan
description: Use when checking whether a TLS or SSH endpoint negotiated a hybrid post-quantum key exchange, auditing a project or host for that readiness, or changing nginx, HAProxy, OpenSSH, Go, Node, or Java config toward X25519MLKEM768 while a classical fallback stays in place.
---

# pqscan

Module path is `github.com/markcial/pqscan` (lowercase). `github.com/Markcial/pqscan` does not build: `go.mod` declares the lowercase path. `@latest` is the latest tag. Until `v0.1.0` exists, pass a commit SHA instead of `@latest`. Needs Go 1.26 or newer. Facts below are in [MIGRATION.md](../../MIGRATION.md) and [RESEARCH.md](../../RESEARCH.md). Do not invent a stack snippet those files do not contain.

## Run

No clone. The web demo listens on `localhost:8080` and prints `http://localhost:8080`. The page is embedded.

```bash
go run github.com/markcial/pqscan/cmd/pqscan-web@latest
go run github.com/markcial/pqscan/cmd/pqscan@latest -json -timeout 8s cloudflare.com
go run github.com/markcial/pqscan/cmd/pqscan@latest ssh -json -timeout 8s github.com
go run github.com/markcial/pqscan/cmd/pqscan@latest pubkey -f ~/.ssh/id_ed25519.pub
```

CI, only for hosts you control. A job that dials the public internet is flaky. See MIGRATION.md §5.

```bash
go run github.com/markcial/pqscan/cmd/pqscan@latest -require-hybrid -timeout 8s -f tls-hosts.txt
go run github.com/markcial/pqscan/cmd/pqscan@latest ssh -require-hybrid -timeout 8s -f ssh-hosts.txt
go run github.com/markcial/pqscan/cmd/pqscan@latest ssh -require-pq-hostkey -timeout 8s host
```

A missing port is 443 for TLS and 22 for SSH. In a `-f` file, blank lines and `#` comments are ignored. TLS opens three handshakes (default groups, hybrid only, classical only). SSH reads `SSH_MSG_KEXINIT`, runs three key exchanges, and disconnects. It does not authenticate a user.

Exit 0: every host was reached and the required probe succeeded. Exit 1: a host was down, the handshake failed, or the hybrid was not negotiated. For SSH, an advertised sntrup name does not satisfy `-require-hybrid`. `-require-pq-hostkey` wants `ssh-mldsa44-ed25519`. The experimental `@openssh.com` name does not count. The pqscan binary exits 2 on a bad command line or no hosts; `go run` prints `exit status 2` and its own status is 1.

Never pass a private key. `pubkey` refuses one and does not store the material. Scan public keys only (a `.pub` file or an `authorized_keys` line).

## Verdicts

The web page and `pubkey` say `yes`, `partial`, or `no`.

| | TLS | SSH | Public key |
| --- | --- | --- | --- |
| yes | Hybrid key exchange and a post-quantum leaf | Negotiated `mlkem768x25519-sha256` and a post-quantum host key | Stable `ssh-mldsa44-ed25519` |
| partial | Hybrid key exchange, leaf still classical | Hybrid key exchange with a classical host key, or a classical exchange while `ssh-mldsa44-ed25519` is advertised | `ssh-mldsa44-ed25519@openssh.com` (regenerate; OpenSSH 10.6) |
| no | No completed handshake that offered only `X25519MLKEM768` | Did not negotiate `mlkem768x25519-sha256` | Classical (Ed25519, ECDSA, RSA, …) |

`advertised` is a name on the server's list, not a finished exchange. This client does not run `sntrup761x25519-sha512`. `hybrid_supported` is the hybrid-only probe. AES-GCM is the symmetric cipher, not the key exchange. On 4 December 2026, `cloudflare.com:443` was partial (X25519MLKEM768, ECDSA-SHA256 leaf, classical fallback X25519). That is one hostname.

## Audit

Write down every place a handshake terminates: the load balancer, the CDN, `sshd`, and the library inside the process. Record the library version, then scan that listener. A product version is not proof.

- Go: 1.24 and newer offer `X25519MLKEM768` when `CurvePreferences` is nil. 1.23 cannot. Go ignores list order. A Kyber setting is the old draft, not this hybrid.
- OpenSSL: 3.5 has `X25519MLKEM768`. OpenSSL 3.0.13 on the machine that wrote the guide does not. Check `openssl version` and `nginx -V`.
- nginx: `ssl_ecdh_curve` is handed to the linked OpenSSL. OpenSSL 3.0 rejects the hybrid name. TLS 1.2 ignores ML-KEM groups.
- HAProxy: Community 3.3+ and Enterprise 3.2+ AWS-LC builds, per HAProxy's article. Their list uses colons, not OpenSSL's `/`. An older build linked to OpenSSL 3.0 does not gain the feature because the line looks similar.
- OpenSSH: `ssh -V` and `sshd -T | grep ^kexalgorithms`. 9.9 added `mlkem768x25519-sha256`. 10.0 makes it the client default. An explicit old `KexAlgorithms` is not fixed by upgrading. The guide's OpenSSH 9.6 offers sntrup and `curve25519-sha256`, not ML-KEM.
- Node: read `process.versions.openssl`. The guide's Node 22 binary did not reveal the group. Scan the server Node terminates.
- Java: JDK 21's ML-KEM lines in `java.security` are PKCS#8 storage, not a TLS group. The JDK 27 note says JDK 27 enables `X25519MLKEM768` by default. Do not assume an earlier JDK does.

Details and the commands: [MIGRATION.md](../../MIGRATION.md). How a row is read: [RESEARCH.md](../../RESEARCH.md).

## Migrate

One change: session keys with X25519 and ML-KEM-768, and a classical algorithm still offered. TLS name `X25519MLKEM768` (IANA 4588). SSH name `mlkem768x25519-sha256`. They are the same pair. If both halves fail, the hybrid does not save the session.

Ask the human before editing a production config or reloading a live listener. Do one hop, reload, then scan from outside. Keep the previous JSON. You want `hybrid_supported: true` and `classical_group` still a real algorithm, not an error. Compare JSON, not only the exit code. A timeout can be a firewall dropping a large ClientHello. Turning the hybrid off is the rollback, not the design.

Copy the snippet from [MIGRATION.md](../../MIGRATION.md) for that stack. Go lists `X25519MLKEM768` with `X25519` and P-256. nginx on OpenSSL 3.5 uses `ssl_ecdh_curve X25519MLKEM768/X25519:prime256v1`. OpenSSH keeps `curve25519-sha256` beside `mlkem768x25519-sha256`. HAProxy keeps the article's colon list. Do not invent an Envoy `ecdh_curves` value. Do not ship a hybrid-only list on a public name.

A browser can be hybrid with Cloudflare while the origin hop is still classical. Scan both names.

Host keys and user keys are later ([MIGRATION.md](../../MIGRATION.md) §7). Keep Ed25519 until both ends are OpenSSH 10.6 or newer. Regenerate experimental `@openssh.com` keys. GitHub and GitLab docs checked for the guide do not list `ssh-mldsa44-ed25519`. Do not upload that key there and expect it to work.

Rollback is the previous list, then a scan. The classical probe should still succeed ([MIGRATION.md](../../MIGRATION.md) §6).

## Report

One row per endpoint. Mark a guide claim as tested or from docs, matching that file.

| Endpoint | Stack | Verdict | Negotiated | Fallback | Leaf or host key | Next |
| --- | --- | --- | --- | --- | --- | --- |
| name:443 | what terminates TLS | yes, partial, or no | group or kex | classical algorithm, or error | algorithm | scan again, or ask before a reload |
