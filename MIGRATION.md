# Migrating TLS and SSH to a hybrid key exchange

This is a rollout guide for one change: agree session keys with a hybrid of X25519 and ML-KEM-768, and keep a classical algorithm available for clients that do not have the hybrid yet.

On TLS the group name is `X25519MLKEM768` ([IANA 4588, `0x11ec`](https://developers.cloudflare.com/ssl/post-quantum-cryptography/#hybrid-key-agreement)). On SSH the algorithm name is `mlkem768x25519-sha256`. They are the same pair. ML-KEM is [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final). The hybrid is there so the session stays protected if either half fails. If both fail, it does not.

Each section is marked **tested** or **from docs**. Tested means the command was run on the machine that produced this file. From docs means the sentence comes from the linked page and was not run here.

A shorter Spanish copy is [MIGRATION.es.md](MIGRATION.es.md). How to read `pqscan` output is in [RESEARCH.md](RESEARCH.md). The short guide is [README.md](README.md).

## 1. Inventory

**Status: tested** for the `pqscan` commands and the local OpenSSH and OpenSSL probes below. Finding every endpoint in your own estate is your job. The tool only reports the hosts you give it.

Write down every place a TLS or SSH handshake terminates. That is often not the application. It is the load balancer, the CDN, `sshd` on the bastion, and the library inside the process.

A hosts file is one name per line. A missing port means 443 for `pqscan` and 22 for `pqscan ssh`. Blank lines and `#` comments are ignored.

```
# tls-hosts.txt
www.example.com
api.example.com:8443

# ssh-hosts.txt
bastion.example.com
git.example.com:22
```

Baseline both protocols. Keep the JSON. It is the before picture.

```sh
pqscan -json -timeout 8s -f tls-hosts.txt > tls-before.json
pqscan ssh -json -timeout 8s -f ssh-hosts.txt > ssh-before.json
```

On a TLS row, `hybrid_supported: true` means a handshake that offered only `X25519MLKEM768` completed. `negotiated` is what this Go client got with its default groups. `leaf.post_quantum: false` means the certificate is still classical. On an SSH row, `source: "negotiated"` is a finished key exchange. `advertised.source` is `ssh_msg_kexinit`: a name list, not a finished exchange. `sntrup761x25519: true` means the server listed `sntrup761x25519-sha512` or the older `@openssh.com` name. This copy of `pqscan` cannot run that exchange. [golang.org/x/crypto/ssh](https://pkg.go.dev/golang.org/x/crypto/ssh) v0.59.0 does not implement it.

While you build the list, record the software on each hop: `openssl version`, `nginx -V`, `ssh -V`, `caddy version`, the JDK, and `python3 -c 'import ssl; print(ssl.OPENSSL_VERSION)'`. The library version matters more than the product name. nginx and Python do not implement ML-KEM themselves. They call whatever OpenSSL they were linked against.

Two probes on this machine, 4 December 2026:

```
$ openssl version
OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)
$ openssl list -tls-groups
list: Unknown option: -tls-groups
$ openssl list -kem-algorithms
  { 1.2.840.113549.1.1.1, 2.5.8.1.1, RSA, rsaEncryption } @ default

$ ssh -V
OpenSSH_9.6p1 Ubuntu-3ubuntu13.20, OpenSSL 3.0.13 30 Jan 2024
$ ssh -Q kex | grep -E 'mlkem|sntrup|curve25519'
curve25519-sha256
curve25519-sha256@libssh.org
sntrup761x25519-sha512@openssh.com
```

OpenSSL 3.0.13 on this machine has no ML-KEM KEM and no TLS groups list flag. OpenSSH 9.6p1 offers the older sntrup name only. It does not offer `mlkem768x25519-sha256`, and it does not offer the IANA name `sntrup761x25519-sha512` (that alias arrived in OpenSSH 9.9).

## 2. Minimum versions

Do not turn the hybrid on until the stack in front of the application is new enough. A flag in an old binary usually makes the process refuse to start, or it is ignored.

### Go

**Status: tested** for the server switch in `examples/server`, and for `pqscan` against that server. The version history is **from docs**.

[Go 1.24](https://go.dev/doc/go1.24#cryptotlspkgcryptotls) (February 2025) added `crypto/mlkem` for ML-KEM-768 and ML-KEM-1024, as specified in [FIPS 203](https://doi.org/10.6028/NIST.FIPS.203). The same notes say `X25519MLKEM768` is enabled by default when `Config.CurvePreferences` is nil, and that `GODEBUG=tlsmlkem=0` restores the previous default. They also say the order of `CurvePreferences` is ignored. The list only chooses which groups exist. Go 1.24 removed the experimental `X25519Kyber768Draft00` group and the Go 1.23 `tlskyber` setting. If a config or a dashboard still mentions Kyber, it is the draft, not this hybrid.

`ConnectionState.CurveID`, which `pqscan` reads, is the Go 1.25 field ([`crypto/tls.ConnectionState`](https://pkg.go.dev/crypto/tls#ConnectionState)). [Go 1.26](https://go.dev/doc/godebug#go-126) also enables `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` unless `GODEBUG=tlssecpmlkem=0`. `X25519MLKEM768` stays the one to turn on for the public web. The secp hybrids are a second choice, not a replacement.

Server, with a classical fallback. This is the config in `examples/server` under `-mode hybrid`.

```go
cfg := &tls.Config{
    MinVersion: tls.VersionTLS13,
    CurvePreferences: []tls.CurveID{
        tls.X25519MLKEM768,
        tls.X25519,
        tls.CurveP256,
    },
}
```

A client built with Go 1.24 or newer already offers the hybrid when `CurvePreferences` is nil. You do not need a client code change for that. A client built with Go 1.23 or older cannot offer `X25519MLKEM768`. Scan from a current toolchain.

To turn it back off without deleting the binary, set `GODEBUG=tlsmlkem=0` and leave `CurvePreferences` empty, or set `CurvePreferences` to a list that does not contain the hybrid. Putting `tls.X25519` first and `tls.X25519MLKEM768` second does not prefer classical. Go reorders that list.

### OpenSSL 3.5

**Status: from docs** for 3.5 behaviour. **Tested** above: OpenSSL 3.0.13 does not have the feature.

The OpenSSL project announcement of 8 April 2025 says 3.5 adds ML-KEM, ML-DSA, and SLH-DSA, and support for multiple TLS key shares ([announcement](https://groups.google.com/a/openssl.org/g/openssl-project/c/9ZYdIaExmIA)). 3.5 is a long-term support release. The group names and the list syntax are in [`SSL_CTX_set1_groups_list`](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/) for OpenSSL 3.5. That page names `X25519MLKEM768`, `SecP256r1MLKEM768`, and `SecP384r1MLKEM1024`. A colon separates groups of equal priority. A slash starts a lower priority. Inside one colon-group, a key share the client already sent wins, so `X25519MLKEM768:X25519` can leave a client on X25519. `X25519MLKEM768/X25519:prime256v1` asks for the hybrid first, including a HelloRetryRequest when the client supports it but did not send that share, and still accepts X25519 or P-256.

```
openssl version
openssl list -tls1_3 -tls-groups
```

On 3.0.13 the second command is an unknown option, which is what happened here. After you are on 3.5 or newer, the list should contain `X25519MLKEM768`. The same manual says the hybrid share makes the ClientHello larger, and that a broken firewall can drop a handshake that no longer fits in one packet. Go 1.24's notes point at the same failure mode ([tldr.fail](https://tldr.fail/), linked from the [Go 1.24 tls section](https://go.dev/doc/go1.24#cryptotlspkgcryptotls)).

### BoringSSL

**Status: from docs.** BoringSSL is not installed here, and it does not publish numbered releases.

The change ["Implement X25519MLKEM768 for TLS"](https://boringssl.googlesource.com/boringssl/+/7fb4d3da5082225c7180267e9daad291887ce982) adds the TLS code point from the ML-KEM draft and notes that, unlike the older Kyber hybrid, ML-KEM comes first. Confirm the binary you ship contains that change or a descendant, then scan it. Do not copy a version number. BoringSSL does not have one.

### nginx

**Status: from docs.** `nginx` is not installed here.

[`ssl_ecdh_curve`](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_ecdh_curve) takes a curve list and, since nginx 1.11.0 with OpenSSL 1.0.2 or newer, more than one name separated by colons. The default is `auto`, which means the list built into the linked OpenSSL. The nginx page does not mention `X25519MLKEM768`. The names come from OpenSSL. nginx linked to OpenSSL 3.0 will reject the hybrid name. nginx linked to OpenSSL 3.5 can take the 3.5 list syntax, including `/`, because the string is handed to OpenSSL.

```nginx
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ecdh_curve X25519MLKEM768/X25519:prime256v1;
```

Check the build, not the nginx version alone:

```sh
nginx -V
```

The [same module](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#var_ssl_curve) documents `$ssl_curve` (nginx 1.21.5, OpenSSL 3.0 or newer) as the negotiated group. That is a server log. `pqscan` is the outside check. TLS 1.2 ignores ML-KEM groups, so this line does not by itself disable TLS 1.2.

### Caddy

**Status: from docs.** Caddy is not installed here, and this pass did not find a Caddyfile key whose documented meaning is "enable X25519MLKEM768".

Caddy terminates TLS with Go's `crypto/tls`. `caddy version` prints the Go version it was built with. If that Go is 1.24 or newer and Caddy has not replaced the default curve list, the [Go 1.24 notes](https://go.dev/doc/go1.24#cryptotlspkgcryptotls) say the hybrid is already on. Do not assume that from the Caddy version number. Scan the listener.

### HAProxy

**Status: from docs.** HAProxy is not installed here.

HAProxy's own article, [How to enable post-quantum cryptography and TLS termination with HAProxy](https://www.haproxy.com/blog/how-to-enable-post-quantum-cryptography-and-tls-termination-with-haproxy), says Community 3.3 and newer and Enterprise 3.2 and newer ship AWS-LC builds that provide `X25519MLKEM768` and `SecP256r1MLKEM768`. The article's global settings use:

```
ssl-default-bind-curves X25519MLKEM768:SecP256r1MLKEM768:X25519:P-384:P-256
ssl-default-server-curves X25519MLKEM768:SecP256r1MLKEM768:X25519:P-384:P-256
```

That is their published list, with colons. It is not the OpenSSL `/` form. HAProxy is applying the list inside AWS-LC, not necessarily inside OpenSSL 3.5. Keep their snippet if you are on those HAProxy builds, then check the result with `pqscan`. An older HAProxy linked to OpenSSL 3.0 will not grow this feature because the config line looks similar.

### Envoy

**Status: from docs, and the doc was not found.**

This pass did not find an Envoy proxy document that says `X25519MLKEM768` is an accepted value of a TLS config field. Envoy often uses BoringSSL, so a new enough build may offer the group, and an old build will not. Do not invent an `ecdh_curves` value. Scan the listener. If the scan says the hybrid is missing, upgrade Envoy and scan again before editing config you cannot cite.

### Node.js

**Status: tested** for one binary, and that test did not show the group.

Node.js v22.23.5 on this machine reports `process.versions.openssl` as `3.5.9`. A `tls.connect` to `cloudflare.com:443` completed with protocol `TLSv1.3` and cipher `TLS_AES_256_GCM_SHA384`. `TLSSocket.getEphemeralKeyInfo()` returned `{}`. Node's socket API did not say which group was negotiated, so this is not evidence that Node offered or selected `X25519MLKEM768`. OpenSSL 3.5 is a line that has the algorithm. Whether this Node build offers it, and in what order, was not visible. Point `pqscan` at a server Node is terminating. Do not read the cipher suite as a substitute. AES-GCM is the symmetric cipher, not the key exchange.

### Java

**Status: tested** for JDK 21 on this machine. **From docs** for JDK 27.

OpenJDK 21.0.13's `java.security` contains commented properties `jdk.mlkem.pkcs8.encoding` and `jdk.mldsa.pkcs8.encoding`. The comment above them says they select how SunJCE and SUN encode an ML-KEM or ML-DSA private key (`seed`, `expandedKey`, or `both`). That is key storage. It is not a TLS named group. The file has no `X25519MLKEM768` TLS setting.

The JDK 27 note [Post-Quantum Hybrid Key Exchange for TLS 1.3](https://inside.java/2026/05/17/quality-heads-up/) says JDK 27 enables `X25519MLKEM768` by default, with a classical `x25519` share as well, and shows `SSLParameters.setNamedGroups`:

```java
params.setNamedGroups(new String[] {
    "SecP384r1MLKEM1024",
    "X25519MLKEM768",
    "secp384r1",
    "x25519"
});
```

No JDK between 21 and 27 was installed here. Read that JDK's release notes before assuming an earlier release already does this. A JDK 21 client will not offer the hybrid just because the PKCS#8 comment mentions ML-KEM.

### Python

**Status: tested** for the interpreter on this machine.

Python 3.12.3 reports `ssl.OPENSSL_VERSION` as `OpenSSL 3.0.13 30 Jan 2024`. `hasattr(ssl.SSLContext, "set_groups")` is false. Python's `ssl` module uses the OpenSSL it was linked against. This one cannot offer ML-KEM. A newer Python wheel or distro package linked to OpenSSL 3.5 may. Check `ssl.OPENSSL_VERSION` in the same interpreter that serves traffic, then scan the server with `pqscan`. There is no Python flag to copy until that interpreter grows one.

### OpenSSH 9.9 and 10

**Status: from docs** for 9.9 and 10.0. **Tested** for the 9.6 client above.

[OpenSSH 9.9](https://www.openssh.com/txt/release-9.9) (19 September 2024) added `mlkem768x25519-sha256`, "available by default", described as ML-KEM from FIPS 203 combined with X25519. The same release added the IANA name `sntrup761x25519-sha512` next to the existing `sntrup761x25519-sha512@openssh.com`. [OpenSSH 10.0](https://www.openssh.com/txt/release-10.0) (9 April 2025) says the client now uses `mlkem768x25519-sha256` by default, and that it is no less strong than `curve25519-sha256`. The same release removes finite-field Diffie-Hellman from `sshd`'s default `KexAlgorithms`. The client still offers those methods. [OpenSSH's post-quantum page](https://www.openssh.com/pq.html) matches this history: sntrup hybrid by default since 9.0 (April 2022), ML-KEM hybrid added in 9.9, default in 10.0.

If `sshd_config` already sets `KexAlgorithms`, an upgrade does not repair that line. Set it explicitly when you need to see the policy in the file:

```
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256
```

Then `pqscan ssh host`. You want `negotiated` = `mlkem768x25519-sha256` and `hybrid_supported` = true. Leaving sntrup in the list is fine. `pqscan` will show it as advertised. Removing `curve25519-sha256` locks out clients older than 9.9, including the OpenSSH 9.6 on this machine.

If `pqscan` is not installed on that host, `ssh -v user@host` still prints `kex: algorithm: ...`. That is a negotiated algorithm for that one client. `sshd -T | grep ^kexalgorithms` is the server's configured list, which is an advertisement.

### Dropbear

**Status: from docs, and the doc was not found.** Dropbear is not installed here.

A search of Dropbear's public notes did not turn up `mlkem768x25519-sha256` or `sntrup761x25519-sha512`. Treat a Dropbear server as classical until its own changelog says otherwise, and confirm with `pqscan ssh`. There is no Dropbear config line in this guide because none was found to copy.

### Cloudflare, and AWS edges

**Status: from docs.** The earlier `pqscan` run in [README.md](README.md) did negotiate `X25519MLKEM768` with `cloudflare.com:443` on 4 December 2026. That is one hostname, not a guarantee about every Cloudflare product.

[Cloudflare's PQC document](https://developers.cloudflare.com/ssl/post-quantum-cryptography/) says that since October 2022 every site served through Cloudflare over TLS 1.3 supports hybrid key agreement, and that the connection is hybrid only when the client also supports it. The recommended group is `X25519MLKEM768` (`0x11ec`). `X25519Kyber768Draft00` is marked obsolete. The same page says hybrid key agreement to your origin depends on the origin. [Post-quantum between Cloudflare and origin servers](https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-to-origin/) is the page for that hop. Scan the name clients use, and scan the origin name separately if Cloudflare connects to it.

AWS documents hybrid post-quantum TLS for API endpoints, not for a generic load balancer. [AWS KMS](https://docs.aws.amazon.com/kms/latest/developerguide/pqtls.html) says KMS supports a hybrid of ECDH and ML-KEM and tells you to look for `X25519MLKEM768` when you verify. [Secrets Manager](https://docs.aws.amazon.com/secretsmanager/latest/userguide/pqtls.html) and the S3 pages linked from it describe the same kind of API-endpoint option. [AWS Transfer Family](https://docs.aws.amazon.com/transfer/latest/userguide/post-quantum-security-policies.html) documents SSH key exchange names `mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, and `mlkem1024nistp384-sha384`, and shows an `sftp -o KexAlgorithms=mlkem768x25519-sha256` check. This pass did not find an AWS page that says Application Load Balancer or CloudFront terminates visitor TLS with `X25519MLKEM768`. Scan the hostname the client actually opens. If that name is a CloudFront or ALB name, the scan is the answer. The KMS feature does not move with it.

## 3. Client and server are different jobs

**Status: from docs**, using the Go, OpenSSH, and Cloudflare pages above.

The server must offer the hybrid. The client must offer it too. Cloudflare's document says the visitor connection is hybrid only when both sides support it. OpenSSH 10.0 changed the client default. `sshd` still has to accept the algorithm, which it does when the default `KexAlgorithms` is in force, and it does not when an old explicit list is still in the file.

A new client against an old server negotiates `curve25519-sha256` or `ecdh-sha2-nistp256` and keeps working. That is what `pqscan`'s classical column is for. An old client against a server that offers only the hybrid fails. Do not ship a hybrid-only list on a public name. Go's default, OpenSSL's `X25519MLKEM768/X25519:prime256v1`, OpenSSH's default in 10.0, and the HAProxy article's list all keep a classical algorithm beside the hybrid.

Clients you do not control (browsers, Git, phones, CI images) move on their own schedule. Scan from a client you know is new, which is what `pqscan` is, and also try one old client you still have to support. The OpenSSH 9.6 binary on this machine is a concrete old client: it can do `sntrup761x25519-sha512@openssh.com` and `curve25519-sha256`, and it cannot offer `mlkem768x25519-sha256`.

## 4. Rollout

**Status: from docs** for the failure modes. **Tested** only in the sense that `pqscan` can show hybrid `yes` and classical still negotiated, which is the shape you want during the rollout. No middlebox was reproduced here.

1. Baseline with the JSON commands in section 1. Keep the files.
2. Upgrade the terminator (OpenSSL, sshd, Go, HAProxy), not only the application image behind it.
3. Turn the hybrid on with a classical algorithm still in the list. Reload, do not replace the whole fleet in one step.
4. Scan again from outside the machine. `hybrid_supported` should become true. `classical_group` should still be a real algorithm, not an error.
5. Watch handshake failure rate and timeouts for a day, not only the successful `pqscan` row. A client that cannot parse a large ClientHello often shows up as a timeout, not as a clean TLS alert. Go 1.24 and the OpenSSL 3.5 manual both call this out. If a path breaks only for some networks, a firewall is a likely cause. The fix is the firewall, or, for OpenSSL, the manual's option to keep the group but not predict that key share. Turning the hybrid off is the rollback, not the design.
6. Move the next tier (origin behind Cloudflare, the bastion, the Git SSH endpoint) only after the one in front of it is stable.

Internal hops matter. A browser can negotiate the hybrid with Cloudflare while Cloudflare's connection to your origin is still classical. Scan both names.

## 5. Verification, including a CI gate

**Status: tested** for `-require-hybrid` against the local example servers. The public samples in the README were real runs. A CI job that dials the public internet is not wired into this repository, because those hosts change and the job would be flaky. The command below is what you add for your own hosts.

```sh
pqscan -require-hybrid -timeout 8s -f tls-hosts.txt
pqscan ssh -require-hybrid -timeout 8s -f ssh-hosts.txt
```

Exit 0 means every host was reached and the hybrid probe negotiated. Exit 1 means a host was down, the TLS handshake failed, or the hybrid was not negotiated. For SSH, an advertised sntrup name does not satisfy the flag. Exit 2 means the command line was wrong.

A minimal workflow, aimed at a hosts file you control:

```yaml
name: hybrid-kex
on:
  schedule:
    - cron: "0 6 * * 1"
  workflow_dispatch:
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version: "1.26"
      - run: go build -o pqscan ./cmd/pqscan
      - run: ./pqscan -require-hybrid -timeout 8s -f tls-hosts.txt
      - run: ./pqscan ssh -require-hybrid -timeout 8s -f ssh-hosts.txt
```

Run it on a schedule or by hand. Do not make a pull request depend on a third party's SSH banner unless you mean to.

Compare JSON after the change, not only the exit code. You want `negotiated` to move to the hybrid name, `classical_group` to stay a classical name, and the leaf or host key to stay whatever it was. A change in the host-key algorithm is a different migration.

## 6. Rollback

**Status: from docs**, except the Go `CurvePreferences` behaviour, which the tests in this repository exercise.

Keep the previous config in version control. Rollback is putting that list back and reloading.

- Go server: remove `tls.X25519MLKEM768` from `CurvePreferences`, or set `GODEBUG=tlsmlkem=0` and leave the field nil ([Go 1.24 notes](https://go.dev/doc/go1.24#cryptotlspkgcryptotls)).
- OpenSSL and nginx: set `ssl_ecdh_curve` back to `auto`, or to `X25519:prime256v1`, and reload.
- HAProxy: remove the hybrid names from `ssl-default-bind-curves` and `ssl-default-server-curves`.
- OpenSSH: put the previous `KexAlgorithms` back. On 9.6-class servers that list never contained `mlkem768x25519-sha256`.
- JDK 27: set the named groups back to the classical list from the same [JDK 27 note](https://inside.java/2026/05/17/quality-heads-up/).

Scan after the reload. `hybrid_supported` should be false again, and the classical probe should still succeed. If the classical probe fails too, the rollback did more than remove the hybrid.

## 7. SSH user keys and host keys

**Status: tested** on a local build of OpenSSH 10.6p2 (the portable tarball from 5 November 2026). The version history is **from docs**. GitHub and GitLab were scanned; neither listed this host key.

[OpenSSH 10.4](https://www.openssh.com/txt/release-10.4) (6 July 2026) added experimental support for a composite of ML-DSA-44 and Ed25519, as specified in `draft-miller-sshm-mldsa44-ed25519-composite-sigs`. It was not enabled by default. Keys were created with `ssh-keygen -t mldsa44-ed25519`. [OpenSSH 10.6](https://www.openssh.com/txt/release-10.6) (6 October 2026) enables `ssh-mldsa44-ed25519` and says this no longer uses the `@openssh.com` suffix of the experimental implementation. Keys from that experimental support must be regenerated and the old ones removed. The 10.5 release notes do not mention the algorithm. [OpenSSH 10.6p2](https://www.openssh.com/txt/release-10.6p2) (5 November 2026) allows `ssh-mldsa44-ed25519` as a CA signature algorithm. ML-DSA-44 is the smallest parameter set in [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final). The composite keeps Ed25519 beside it, the same idea as the hybrid key exchange.

Both ends need OpenSSH 10.6 or newer for the stable name. A 10.4 or 10.5 peer still has the experimental form, and 10.6 will not treat those keys as the stable algorithm. OpenSSH 9.6, which is what this machine's system `ssh` is, has neither.

The installed `ssh-keygen` from that 10.6p2 build, with an empty passphrase, wrote a public key whose first token is `ssh-mldsa44-ed25519`. The `.pub` file was 1863 bytes. `ssh-keygen(1)` in the 10.6p2 source says `-t mldsa44-ed25519` and that the default files are `~/.ssh/id_mldsa44_ed25519` and `~/.ssh/id_mldsa44_ed25519.pub`. `ssh-keygen -A` generates host keys of the default types, which that man page lists as rsa, ecdsa, mldsa44-ed25519, and ed25519, at the usual `/etc/ssh/ssh_host_*` paths. `-f` is a prefix for `-A`. The host public key produced here was also 1863 bytes. The source defines the raw public key as ML-DSA-44's 1312 bytes plus Ed25519's 32 bytes (`MLDSA44_ED25519_PK_SZ` in `crypto_api.h`). The file is larger because it is the OpenSSH text line: algorithm name, base64, and a comment.

```sh
ssh-keygen -t mldsa44-ed25519
ssh-keygen -A
```

`sshd_config(5)` in that source lists the default `HostKey` files as `/etc/ssh/ssh_host_ecdsa_key`, `/etc/ssh/ssh_host_ed25519_key`, `/etc/ssh/ssh_host_mldsa44_ed25519_key`, and `/etc/ssh/ssh_host_rsa_key`. If your `sshd_config` has explicit `HostKey` lines, a new file on disk is not used until you add it:

```
HostKey /etc/ssh/ssh_host_ed25519_key
HostKey /etc/ssh/ssh_host_mldsa44_ed25519_key
```

The default `HostKeyAlgorithms` list in that man page offers `ssh-ed25519` and the ECDSA names before `ssh-mldsa44-ed25519`. A client and server that both have an Ed25519 host key will still select Ed25519. That is what happened here. With both host keys loaded, `ssh -v` printed:

```
debug1: kex: algorithm: mlkem768x25519-sha256
debug1: Server host key: ssh-ed25519 SHA256:eq3xQNg6tOjA3QFT6wPVhVErtXYaZnHu9/CIOV9tWJ8
Authenticated to 127.0.0.1 ([127.0.0.1]:2229) using "publickey".
```

The same login with `-o HostKeyAlgorithms=ssh-mldsa44-ed25519` printed `Server host key: ssh-mldsa44-ed25519`, still with `kex: algorithm: mlkem768x25519-sha256`, and `sshd` logged `Accepted publickey` for `MLDSA44-ED25519`. To prefer the composite without dropping the old key, put it first in the client's `HostKeyAlgorithms` and leave `ssh-ed25519` on the list. Do the same on the server only when every client you care about is 10.6 or newer. Until then, keep both host keys and let old clients use Ed25519.

User keys go in `authorized_keys` as a normal line. Keep the existing Ed25519 line. Add the new `.pub` line beside it. A 10.6 client with `IdentitiesOnly` and `-i ~/.ssh/id_mldsa44_ed25519` will offer the new key. An older client ignores a private key type it does not know, which is why the old key has to stay until those clients are gone.

`pqscan ssh` cannot select this host key. [golang.org/x/crypto/ssh](https://pkg.go.dev/golang.org/x/crypto/ssh) v0.59.0 knows pure `ssh-mldsa-44`, not the composite `ssh-mldsa44-ed25519`. The new column `PQ HOST KEY` says `advertised` when the server's KEXINIT lists the stable name, and `no` otherwise. The experimental `@openssh.com` name is reported in JSON as `ssh_mldsa44_ed25519_experimental` and does not satisfy `-require-pq-hostkey`. On 4 December 2026, `pqscan ssh github.com gitlab.com` printed `PQ HOST KEY` `no` for both. GitHub's advertised host keys were `ssh-ed25519`, `ecdsa-sha2-nistp256`, `rsa-sha2-512`, `rsa-sha2-256`, and `ssh-rsa`.

GitHub's own pages do not say they accept this key. [Generating a new SSH key](https://docs.github.com/en/authentication/connecting-to-github-with-ssh/generating-a-new-ssh-key-and-adding-it-to-the-ssh-agent) shows `ed25519` and the `sk` types. [GitHub's SSH key fingerprints](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/githubs-ssh-key-fingerprints) lists RSA, ECDSA, and Ed25519 only. No GitLab document found in this pass names `ssh-mldsa44-ed25519`. Do not upload the new key to either and expect it to work until their docs say so. `authorized_keys` on a host you run is a different question. That one was tested.

Rollback is deleting the new `HostKey` line, or moving `ssh-mldsa44-ed25519` out of `HostKeyAlgorithms`, and removing the new `authorized_keys` line. Leave the Ed25519 key in place. Old clients then see what they saw before.

A public key of about 1.8 KB is larger than an Ed25519 line and smaller than a certificate chain. `authorized_keys` and `known_hosts` have no special limit called out in the 10.6 notes for this size. Very small embedded clients may still refuse a long line. If one does, that client keeps using Ed25519.

## 8. What this does not finish

**Status: from docs.**

Key exchange is the part that protects traffic recorded today. Signatures are how you know you reached the right server later. [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) is ML-DSA. [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) is SLH-DSA, the hash-based signature family, with larger signatures. [OpenSSH's post-quantum page](https://www.openssh.com/pq.html) says there is no store-now-decrypt-later equivalent for signatures, and that the deadline is to retire classical signature keys before a cryptographically relevant quantum computer exists. Cloudflare's document says the same split: symmetric ciphers are already treated as post-quantum safe, key agreement is the urgent migration, and signatures are the other one. Cloudflare's page says ML-DSA on the visitor-facing edge was still under development when that page was written. Origin authentication is the part they document as deployed.

A sane order:

1. Hybrid key exchange on TLS, with a classical fallback. This guide.
2. The same for SSH (`mlkem768x25519-sha256`), still with `curve25519-sha256` for old clients.
3. Inventory certificate algorithms and SSH host-key algorithms. `pqscan` already prints them. Expect RSA, ECDSA, and Ed25519.
4. ML-DSA certificates only where both the server and the clients can verify them. A server that presents only an ML-DSA certificate to a client that cannot parse it is offline. [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) is the algorithm. The Web PKI, the client trust store, and the CA have to move together.
5. SSH host keys and user keys, on hosts you administer, once both ends are OpenSSH 10.6 or newer. Section 7. Keep Ed25519 until every client is that new. GitHub's and GitLab's documented key types, as checked for this guide, do not include `ssh-mldsa44-ed25519`. Web PKI certificates are still a later step. ML-DSA there needs the CA and the relying parties, not only OpenSSH.
6. National-security profiles are stricter than this hybrid. The NSA's [Immediate Actions](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF) table lists ML-KEM-1024 and ML-DSA-87 for those systems. `X25519MLKEM768` is the public-web hybrid, not that profile.

SLH-DSA is a backup signature family, not the next key-exchange step. Do not block the hybrid key exchange on it.
