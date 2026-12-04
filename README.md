<div align="center">

# 🔐 pqscan

**Ask a TLS or SSH server whether the handshake was hybrid post-quantum, or still classical.**

[![ci](https://github.com/Markcial/pqscan/actions/workflows/ci.yml/badge.svg)](https://github.com/Markcial/pqscan/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/github/license/Markcial/pqscan)](LICENSE)
![Go](https://img.shields.io/badge/Go-1.26+-00ADD8?logo=go&logoColor=white)

[Español](README.es.md)

</div>

Someone who records today's handshake can try to decrypt it later, once a quantum computer can run Shor's algorithm on the elliptic-curve exchange. That is harvest-now-decrypt-later. The certificate signature is a different job: forging it would let someone impersonate the server later, and it does not open a recording you already have. Plenty of hosts still finish on a classical group, X25519 or P-256 for TLS and `curve25519-sha256` for SSH, and the leaf is usually still ECDSA.

`pqscan` connects and reports which one you got. The hybrid it looks for is X25519 with ML-KEM-768: `X25519MLKEM768` on TLS, `mlkem768x25519-sha256` on SSH.

## 📦 Install

[Go 1.26](https://go.dev/dl/) or newer. TLS uses the standard library. SSH uses [`golang.org/x/crypto/ssh`](https://pkg.go.dev/golang.org/x/crypto/ssh).

No clone. `@latest` is the latest tag.

```bash
go run github.com/markcial/pqscan/cmd/pqscan-web@latest
go run github.com/markcial/pqscan/cmd/pqscan@latest cloudflare.com
```

From a checkout: `go run ./cmd/pqscan-web`. A missing port means 443 for TLS and 22 for SSH.

## 🚀 Try it

Three TLS handshakes per host. This run is from 4 December 2026, Go 1.27.4. Cloudflare and Google took the hybrid. GitHub stayed on X25519. Every leaf was still classical.

```bash
pqscan -timeout 8s cloudflare.com google.com github.com
```

```text
HOST                TLS      NEGOTIATED      KIND       HYBRID  CLASSICAL  CIPHER                  LEAF SIG      LEAF KEY
cloudflare.com:443  TLS 1.3  X25519MLKEM768  hybrid     yes     X25519     TLS_AES_128_GCM_SHA256  ECDSA-SHA256  ECDSA
google.com:443      TLS 1.3  X25519MLKEM768  hybrid     yes     X25519     TLS_AES_128_GCM_SHA256  ECDSA-SHA256  ECDSA
github.com:443      TLS 1.3  X25519          classical  no      X25519     TLS_AES_128_GCM_SHA256  ECDSA-SHA256  ECDSA

3 hosts, 3 reached, 2 support X25519MLKEM768.
```

SSH, same day. Both negotiated the ML-KEM hybrid. GitHub only advertises the older sntrup exchange. This client does not run it.

```bash
pqscan ssh -timeout 8s github.com gitlab.com
```

```text
HOST           SERVER               NEGOTIATED             KIND    HYBRID  CLASSICAL          HOST KEY             SNTRUP      PQ HOST KEY
github.com:22  SSH-2.0-91c8027f     mlkem768x25519-sha256  hybrid  yes     curve25519-sha256  ecdsa-sha2-nistp256  advertised  no
gitlab.com:22  SSH-2.0-GitLab-SSHD  mlkem768x25519-sha256  hybrid  yes     curve25519-sha256  ecdsa-sha2-nistp256  no          no

2 hosts, 2 reached, 2 negotiated mlkem768x25519-sha256.
```

A public key, with no network. `post-quantum: yes` is an OpenSSH 10.6 `mldsa44-ed25519` key. A plain Ed25519 key is `no`.

```bash
pqscan pubkey -f ~/.ssh/id_ed25519.pub
```

`HYBRID` = `yes` means a second handshake that offered only the hybrid actually completed. `advertised` is not that.

## 🛡️ How to mitigate

Keep a classical algorithm for clients that do not have the hybrid yet. Do not offer the hybrid alone on a public listener. Scan again after the reload. The rollout, stack by stack, is [MIGRATION.md](MIGRATION.md).

- **Go.** TLS 1.3, and list `X25519MLKEM768` together with `X25519` and P-256. Go reorders that list and still prefers the hybrid. Since Go 1.24 an empty list already does. For SSH, leave the key-exchange list empty, or put `mlkem768x25519-sha256` first.
- **nginx (OpenSSL 3.5+).** `ssl_ecdh_curve X25519MLKEM768/X25519:prime256v1;` The slash is what makes the hybrid win over a client that already sent X25519.
- **OpenSSH 10.** Usually nothing: `mlkem768x25519-sha256` has been the default since 10.0. If you set `KexAlgorithms`, keep that name first and leave `curve25519-sha256` for old clients.

## 📖 The long version

Handshake method, the December 2026 runs, the version matrix, caveats, and sources: [RESEARCH.md](RESEARCH.md). Agents: [skills/pqscan/SKILL.md](skills/pqscan/SKILL.md).

## 📄 License

[MIT](LICENSE) © 2026 Marc Garcia Sastre

---

<div align="center">

Made by **Marc Garcia** · [marcgarcia.dev](https://marcgarcia.dev) · [@marc_garcia on X](https://x.com/marc_garcia) · [GitHub](https://github.com/Markcial)

</div>
