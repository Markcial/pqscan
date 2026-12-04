<div align="center">

# 🔐 pqscan

**Pregunta a un servidor TLS o SSH si el handshake fue híbrido post-cuántico, o si sigue siendo clásico.**

[![ci](https://github.com/Markcial/pqscan/actions/workflows/ci.yml/badge.svg)](https://github.com/Markcial/pqscan/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/github/license/Markcial/pqscan)](LICENSE)
![Go](https://img.shields.io/badge/Go-1.26+-00ADD8?logo=go&logoColor=white)

[English](README.md)

</div>

Quien grabe el handshake de hoy puede intentar descifrarlo más adelante, cuando un ordenador cuántico ejecute el algoritmo de Shor sobre el intercambio de curva elíptica. En inglés se llama *harvest now, decrypt later*. La firma del certificado es otro trabajo: falsificarla permitiría suplantar al servidor en el futuro, y no abre una grabación que ya existe. Muchos servidores siguen cerrando en un grupo clásico, X25519 o P-256 en TLS y `curve25519-sha256` en SSH, y la hoja suele seguir siendo ECDSA.

`pqscan` se conecta y dice cuál te tocó. El híbrido que busca es X25519 con ML-KEM-768: `X25519MLKEM768` en TLS, `mlkem768x25519-sha256` en SSH.

## 📦 Instalar

[Go 1.26](https://go.dev/dl/) o posterior. TLS usa la biblioteca estándar. SSH usa [`golang.org/x/crypto/ssh`](https://pkg.go.dev/golang.org/x/crypto/ssh).

Sin clonar. `@latest` es la última etiqueta.

```bash
go run github.com/markcial/pqscan/cmd/pqscan-web@latest
go run github.com/markcial/pqscan/cmd/pqscan@latest cloudflare.com
```

Desde una copia: `go run ./cmd/pqscan-web`. Si falta el puerto, es 443 en TLS y 22 en SSH.

## 🚀 Probarlo

Tres handshakes TLS por host. Esta pasada es del 4 de diciembre de 2026, con Go 1.27.4. Cloudflare y Google aceptaron el híbrido. GitHub se quedó en X25519. Las tres hojas seguían siendo clásicas.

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

SSH, el mismo día. Los dos negociaron el híbrido ML-KEM. GitHub solo anuncia el intercambio sntrup anterior. Este cliente no lo ejecuta.

```bash
pqscan ssh -timeout 8s github.com gitlab.com
```

```text
HOST           SERVER               NEGOTIATED             KIND    HYBRID  CLASSICAL          HOST KEY             SNTRUP      PQ HOST KEY
github.com:22  SSH-2.0-91c8027f     mlkem768x25519-sha256  hybrid  yes     curve25519-sha256  ecdsa-sha2-nistp256  advertised  no
gitlab.com:22  SSH-2.0-GitLab-SSHD  mlkem768x25519-sha256  hybrid  yes     curve25519-sha256  ecdsa-sha2-nistp256  no          no

2 hosts, 2 reached, 2 negotiated mlkem768x25519-sha256.
```

Una clave pública, sin red. `post-quantum: yes` es una clave `mldsa44-ed25519` de OpenSSH 10.6. Una Ed25519 normal es `no`.

```bash
pqscan pubkey -f ~/.ssh/id_ed25519.pub
```

`HYBRID` = `yes` significa que un segundo handshake, ofreciendo solo el híbrido, terminó de verdad. `advertised` no es eso.

## 🛡️ Cómo mitigarlo

Deja un algoritmo clásico para los clientes que aún no tienen el híbrido. No ofrezcas solo el híbrido en un servidor público. Vuelve a escanear después de recargar. El despliegue, pila por pila, está en [MIGRATION.es.md](MIGRATION.es.md).

- **Go.** TLS 1.3, y lista `X25519MLKEM768` junto con `X25519` y P-256. Go reordena esa lista y sigue prefiriendo el híbrido. Desde Go 1.24 una lista vacía ya lo hace. En SSH, deja vacía la lista de intercambios o pon `mlkem768x25519-sha256` primero.
- **nginx (OpenSSL 3.5+).** `ssl_ecdh_curve X25519MLKEM768/X25519:prime256v1;` La barra es lo que hace ganar al híbrido frente a un cliente que ya envió X25519.
- **OpenSSH 10.** Normalmente nada: `mlkem768x25519-sha256` es el defecto desde la 10.0. Si fijas `KexAlgorithms`, deja ese nombre el primero y conserva `curve25519-sha256` para los clientes viejos.

## 📖 La versión larga

El método de los handshakes, las pasadas de diciembre de 2026, la matriz de versiones, las cautelas y las fuentes están en [RESEARCH.md](RESEARCH.md). Agentes: [skills/pqscan/SKILL.md](skills/pqscan/SKILL.md).

## 📄 Licencia

[MIT](LICENSE) © 2026 Marc Garcia Sastre

---

<div align="center">

Hecho por **Marc Garcia** · [marcgarcia.dev](https://marcgarcia.dev) · [@marc_garcia en X](https://x.com/marc_garcia) · [GitHub](https://github.com/Markcial)

</div>
