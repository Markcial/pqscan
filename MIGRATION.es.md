# Migrar TLS y SSH a un intercambio de claves híbrido

Esta guía cubre un solo cambio: acordar la clave de sesión con un híbrido de X25519 y ML-KEM-768, y dejar un algoritmo clásico para los clientes que todavía no tienen el híbrido.

En TLS el grupo se llama `X25519MLKEM768` ([IANA 4588, `0x11ec`](https://developers.cloudflare.com/ssl/post-quantum-cryptography/#hybrid-key-agreement)). En SSH el algoritmo se llama `mlkem768x25519-sha256`. Es la misma pareja. ML-KEM es [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final). El híbrido protege la sesión si aguanta una de las dos mitades. Si fallan las dos, no protege nada.

Cada apartado dice **probado** o **según la documentación**. Probado significa que el comando se ejecutó en la máquina que escribió este archivo. Según la documentación significa que la frase sale de la página enlazada y aquí no se ejecutó.

La versión en inglés es [MIGRATION.md](MIGRATION.md). Cómo leer la salida de `pqscan` está en [RESEARCH.md](RESEARCH.md). La guía corta en español es [README.es.md](README.es.md).

## 1. Inventario

**Probado** para los comandos de `pqscan` y para las pruebas locales de OpenSSH y OpenSSL de abajo. Encontrar todos los extremos de tu red es trabajo tuyo. La herramienta solo informa de los hosts que le pasas.

Anota cada sitio donde termina un handshake TLS o SSH. A menudo no es la aplicación. Es el balanceador, la CDN, el `sshd` del bastión y la biblioteca dentro del proceso.

Un fichero de hosts lleva un nombre por línea. Si falta el puerto, `pqscan` usa el 443 y `pqscan ssh` usa el 22. Se ignoran las líneas en blanco y las que empiezan por `#`.

```
# tls-hosts.txt
www.example.com
api.example.com:8443

# ssh-hosts.txt
bastion.example.com
git.example.com:22
```

Saca una línea base de los dos protocolos y guarda el JSON. Es la foto de antes.

```sh
pqscan -json -timeout 8s -f tls-hosts.txt > tls-before.json
pqscan ssh -json -timeout 8s -f ssh-hosts.txt > ssh-before.json
```

En una fila TLS, `hybrid_supported: true` significa que terminó un handshake que solo ofrecía `X25519MLKEM768`. `negotiated` es lo que obtuvo este cliente Go con sus grupos por defecto. `leaf.post_quantum: false` significa que el certificado sigue siendo clásico. En una fila SSH, `source: "negotiated"` es un intercambio terminado. `advertised.source` es `ssh_msg_kexinit`: una lista de nombres, no un intercambio terminado. `sntrup761x25519: true` significa que el servidor anunció `sntrup761x25519-sha512` o el nombre antiguo `@openssh.com`. Esta copia de `pqscan` no puede ejecutar ese intercambio. [golang.org/x/crypto/ssh](https://pkg.go.dev/golang.org/x/crypto/ssh) v0.59.0 no lo implementa.

Mientras haces la lista, anota el programa de cada salto: `openssl version`, `nginx -V`, `ssh -V`, `caddy version`, el JDK y `python3 -c 'import ssl; print(ssl.OPENSSL_VERSION)'`. Importa más la biblioteca que el nombre del producto. nginx y Python no implementan ML-KEM. Llaman al OpenSSL con el que se compilaron.

Dos pruebas en esta máquina, el 4 de diciembre de 2026:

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

OpenSSL 3.0.13 no tiene un KEM ML-KEM ni la opción de listar grupos TLS. OpenSSH 9.6p1 solo ofrece el nombre antiguo de sntrup. No ofrece `mlkem768x25519-sha256` ni el nombre IANA `sntrup761x25519-sha512` (ese alias llegó en OpenSSH 9.9).

## 2. Versiones mínimas

No actives el híbrido hasta que la pieza que termina el handshake sea lo bastante nueva. Un flag en un binario viejo suele impedir el arranque, o se ignora.

### Go

**Probado** el interruptor del servidor en `examples/server` y `pqscan` contra ese servidor. El historial de versiones es **según la documentación**.

[Go 1.24](https://go.dev/doc/go1.24#cryptotlspkgcryptotls) (febrero de 2025) añadió `crypto/mlkem` para ML-KEM-768 y ML-KEM-1024, como los define [FIPS 203](https://doi.org/10.6028/NIST.FIPS.203). Las mismas notas dicen que `X25519MLKEM768` está activo por defecto cuando `Config.CurvePreferences` es nil, y que `GODEBUG=tlsmlkem=0` vuelve al defecto anterior. También dicen que el orden de `CurvePreferences` se ignora. La lista solo elige qué grupos existen. Go 1.24 quitó el grupo experimental `X25519Kyber768Draft00` y el ajuste `tlskyber` de Go 1.23. Si una configuración todavía dice Kyber, es el borrador, no este híbrido.

`ConnectionState.CurveID`, que lee `pqscan`, es el campo de Go 1.25 ([`crypto/tls.ConnectionState`](https://pkg.go.dev/crypto/tls#ConnectionState)). [Go 1.26](https://go.dev/doc/godebug#go-126) activa además `SecP256r1MLKEM768` y `SecP384r1MLKEM1024` salvo `GODEBUG=tlssecpmlkem=0`. Para la web pública el grupo que hay que encender es `X25519MLKEM768`. Los híbridos sobre secp son una segunda opción.

Servidor, con alternativa clásica. Es la configuración de `examples/server` con `-mode hybrid`.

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

Un cliente compilado con Go 1.24 o posterior ya ofrece el híbrido si `CurvePreferences` es nil. No hace falta cambiar el cliente por eso. Un cliente de Go 1.23 o anterior no puede ofrecer `X25519MLKEM768`. Escanea con una toolchain actual.

Para apagarlo sin borrar el binario, `GODEBUG=tlsmlkem=0` y `CurvePreferences` vacío, o una lista que no contenga el híbrido. Poner `tls.X25519` primero y `tls.X25519MLKEM768` después no prefiere lo clásico. Go reordena esa lista.

### OpenSSL 3.5

**Según la documentación** para el comportamiento de 3.5. **Probado** arriba: OpenSSL 3.0.13 no tiene la función.

El anuncio del proyecto OpenSSL del 8 de abril de 2025 dice que 3.5 añade ML-KEM, ML-DSA y SLH-DSA, y varias key shares de TLS ([anuncio](https://groups.google.com/a/openssl.org/g/openssl-project/c/9ZYdIaExmIA)). 3.5 es una versión de soporte largo. Los nombres y la sintaxis están en [`SSL_CTX_set1_groups_list`](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/) de OpenSSL 3.5. Esa página nombra `X25519MLKEM768`, `SecP256r1MLKEM768` y `SecP384r1MLKEM1024`. Los dos puntos separan grupos de la misma prioridad. La barra empieza una prioridad menor. Dentro de un grupo separado por dos puntos gana una key share que el cliente ya envió, así que `X25519MLKEM768:X25519` puede dejar al cliente en X25519. `X25519MLKEM768/X25519:prime256v1` pide el híbrido primero, con HelloRetryRequest si el cliente lo soporta pero no envió esa share, y sigue aceptando X25519 o P-256.

```
openssl version
openssl list -tls1_3 -tls-groups
```

En 3.0.13 el segundo comando es una opción desconocida. Eso es lo que pasó aquí. En 3.5 o posterior la lista debe contener `X25519MLKEM768`. El mismo manual dice que la share híbrida agranda el ClientHello y que un cortafuegos defectuoso puede cortar un handshake que ya no cabe en un paquete. Las notas de Go 1.24 apuntan al mismo fallo ([tldr.fail](https://tldr.fail/), enlazado desde la [sección tls de Go 1.24](https://go.dev/doc/go1.24#cryptotlspkgcryptotls)).

### BoringSSL

**Según la documentación.** BoringSSL no está instalado aquí y no publica versiones numeradas.

El cambio ["Implement X25519MLKEM768 for TLS"](https://boringssl.googlesource.com/boringssl/+/7fb4d3da5082225c7180267e9daad291887ce982) añade el code point TLS y dice que, a diferencia del híbrido Kyber anterior, ML-KEM va primero. Confirma que el binario que despliegas contiene ese cambio o uno posterior, y escanéalo. No copies un número de versión. BoringSSL no tiene.

### nginx

**Según la documentación.** `nginx` no está instalado aquí.

[`ssl_ecdh_curve`](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_ecdh_curve) toma una lista de curvas y, desde nginx 1.11.0 con OpenSSL 1.0.2 o posterior, más de un nombre separado por dos puntos. El defecto es `auto`, la lista compilada en el OpenSSL enlazado. La página de nginx no menciona `X25519MLKEM768`. Los nombres salen de OpenSSL. nginx enlazado con OpenSSL 3.0 rechazará el nombre híbrido. nginx enlazado con OpenSSL 3.5 puede tomar la sintaxis de 3.5, incluida `/`, porque la cadena se pasa a OpenSSL.

```nginx
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ecdh_curve X25519MLKEM768/X25519:prime256v1;
```

Mira la compilación, no solo la versión de nginx:

```sh
nginx -V
```

El [mismo módulo](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#var_ssl_curve) documenta `$ssl_curve` (nginx 1.21.5, OpenSSL 3.0 o posterior) como el grupo negociado. Eso es un log del servidor. `pqscan` es la comprobación desde fuera. TLS 1.2 ignora los grupos ML-KEM, así que esta línea no desactiva TLS 1.2 por sí sola.

### Caddy

**Según la documentación.** Caddy no está instalado, y en esta pasada no apareció una clave de Caddyfile cuyo significado documentado sea «activar X25519MLKEM768».

Caddy termina TLS con el `crypto/tls` de Go. `caddy version` imprime la versión de Go con la que se compiló. Si ese Go es 1.24 o posterior y Caddy no ha sustituido la lista de curvas por defecto, las [notas de Go 1.24](https://go.dev/doc/go1.24#cryptotlspkgcryptotls) dicen que el híbrido ya está activo. No lo des por hecho a partir del número de versión de Caddy. Escanea el listener.

### HAProxy

**Según la documentación.** HAProxy no está instalado aquí.

El artículo de HAProxy [How to enable post-quantum cryptography and TLS termination with HAProxy](https://www.haproxy.com/blog/how-to-enable-post-quantum-cryptography-and-tls-termination-with-haproxy) dice que Community 3.3 o posterior y Enterprise 3.2 o posterior traen compilaciones con AWS-LC que ofrecen `X25519MLKEM768` y `SecP256r1MLKEM768`. Los ajustes globales del artículo son:

```
ssl-default-bind-curves X25519MLKEM768:SecP256r1MLKEM768:X25519:P-384:P-256
ssl-default-server-curves X25519MLKEM768:SecP256r1MLKEM768:X25519:P-384:P-256
```

Es su lista publicada, con dos puntos. No es la forma `/` de OpenSSL. HAProxy aplica la lista dentro de AWS-LC, no necesariamente dentro de OpenSSL 3.5. Si estás en esas compilaciones, conserva su fragmento y comprueba el resultado con `pqscan`. Un HAProxy viejo enlazado con OpenSSL 3.0 no gana esta función porque la línea se parezca.

### Envoy

**Según la documentación, y el documento no apareció.**

Esta pasada no encontró un documento de Envoy que diga que `X25519MLKEM768` es un valor aceptado de un campo TLS. Envoy suele usar BoringSSL, así que una compilación nueva puede ofrecer el grupo y una vieja no. No inventes un valor de `ecdh_curves`. Escanea el listener. Si el escaneo dice que falta el híbrido, actualiza Envoy y vuelve a escanear antes de editar una configuración que no puedas citar.

### Node.js

**Probado** en un binario, y esa prueba no mostró el grupo.

Node.js v22.23.5 en esta máquina informa `process.versions.openssl` como `3.5.9`. Un `tls.connect` a `cloudflare.com:443` terminó con protocolo `TLSv1.3` y cifrado `TLS_AES_256_GCM_SHA384`. `TLSSocket.getEphemeralKeyInfo()` devolvió `{}`. La API del socket no dijo qué grupo se negoció, así que esto no demuestra que Node ofreciera o eligiera `X25519MLKEM768`. OpenSSL 3.5 es una línea que tiene el algoritmo. Si esta compilación de Node lo ofrece, y en qué orden, no se vio. Apunta `pqscan` al servidor que termina Node. No leas la suite de cifrado como sustituto. AES-GCM es el cifrado simétrico, no el intercambio de claves.

### Java

**Probado** para el JDK 21 de esta máquina. **Según la documentación** para JDK 27.

El `java.security` de OpenJDK 21.0.13 contiene, comentadas, las propiedades `jdk.mlkem.pkcs8.encoding` y `jdk.mldsa.pkcs8.encoding`. El comentario dice que eligen cómo SunJCE y SUN codifican una clave privada ML-KEM o ML-DSA (`seed`, `expandedKey` o `both`). Eso es almacenamiento de claves. No es un grupo con nombre de TLS. El fichero no tiene un ajuste TLS `X25519MLKEM768`.

La nota de JDK 27 [Post-Quantum Hybrid Key Exchange for TLS 1.3](https://inside.java/2026/05/17/quality-heads-up/) dice que JDK 27 activa `X25519MLKEM768` por defecto, junto con una share clásica `x25519`, y muestra `SSLParameters.setNamedGroups`:

```java
params.setNamedGroups(new String[] {
    "SecP384r1MLKEM1024",
    "X25519MLKEM768",
    "secp384r1",
    "x25519"
});
```

Aquí no había ningún JDK entre 21 y 27. Lee las notas de esa versión antes de suponer que una release anterior ya lo hace. Un cliente JDK 21 no ofrece el híbrido solo porque el comentario de PKCS#8 mencione ML-KEM.

### Python

**Probado** para el intérprete de esta máquina.

Python 3.12.3 informa `ssl.OPENSSL_VERSION` como `OpenSSL 3.0.13 30 Jan 2024`. `hasattr(ssl.SSLContext, "set_groups")` es falso. El módulo `ssl` de Python usa el OpenSSL con el que se enlazó. Este no puede ofrecer ML-KEM. Un paquete más nuevo enlazado con OpenSSL 3.5 quizá sí. Mira `ssl.OPENSSL_VERSION` en el mismo intérprete que atiende el tráfico y luego escanea el servidor con `pqscan`. No hay un flag de Python que copiar hasta que ese intérprete tenga uno.

### OpenSSH 9.9 y 10

**Según la documentación** para 9.9 y 10.0. **Probado** para el cliente 9.6 de arriba.

[OpenSSH 9.9](https://www.openssh.com/txt/release-9.9) (19 de septiembre de 2024) añadió `mlkem768x25519-sha256`, «available by default», descrito como ML-KEM de FIPS 203 combinado con X25519. La misma release añadió el nombre IANA `sntrup761x25519-sha512` junto al `sntrup761x25519-sha512@openssh.com` que ya existía. [OpenSSH 10.0](https://www.openssh.com/txt/release-10.0) (9 de abril de 2025) dice que el cliente usa `mlkem768x25519-sha256` por defecto y que no es más débil que `curve25519-sha256`. La misma release quita el Diffie-Hellman de cuerpo finito de la `KexAlgorithms` por defecto de `sshd`. El cliente sigue ofreciendo esos métodos. La [página post-cuántica de OpenSSH](https://www.openssh.com/pq.html) coincide: híbrido sntrup por defecto desde 9.0 (abril de 2022), híbrido ML-KEM añadido en 9.9 y por defecto en 10.0.

Si `sshd_config` ya fija `KexAlgorithms`, una actualización no repara esa línea. Fíjala cuando quieras ver la política en el fichero:

```
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256
```

Después, `pqscan ssh host`. Quieres `negotiated` = `mlkem768x25519-sha256` y `hybrid_supported` = true. Dejar sntrup en la lista está bien. `pqscan` lo mostrará como anunciado. Quitar `curve25519-sha256` deja fuera a los clientes anteriores a 9.9, incluido el OpenSSH 9.6 de esta máquina.

Si `pqscan` no está instalado en ese host, `ssh -v usuario@host` sigue imprimiendo `kex: algorithm: ...`. Eso es el algoritmo negociado por ese cliente. `sshd -T | grep ^kexalgorithms` es la lista configurada del servidor, un anuncio.

### Dropbear

**Según la documentación, y el documento no apareció.** Dropbear no está instalado aquí.

Una búsqueda en las notas públicas de Dropbear no encontró `mlkem768x25519-sha256` ni `sntrup761x25519-sha512`. Trata un servidor Dropbear como clásico hasta que su propio changelog diga otra cosa, y confírmalo con `pqscan ssh`. Esta guía no trae una línea de configuración de Dropbear porque no hubo ninguna que copiar.

### Cloudflare y los bordes de AWS

**Según la documentación.** La ejecución anterior de `pqscan` en [README.md](README.md) sí negoció `X25519MLKEM768` con `cloudflare.com:443` el 4 de diciembre de 2026. Es un nombre, no una garantía sobre todos los productos de Cloudflare.

El [documento PQC de Cloudflare](https://developers.cloudflare.com/ssl/post-quantum-cryptography/) dice que desde octubre de 2022 todo sitio servido por Cloudflare sobre TLS 1.3 soporta el acuerdo híbrido, y que la conexión es híbrida solo si el cliente también lo soporta. El grupo recomendado es `X25519MLKEM768` (`0x11ec`). `X25519Kyber768Draft00` está marcado como obsoleto. La misma página dice que el acuerdo híbrido hacia tu origen depende del origen. [Post-quantum between Cloudflare and origin servers](https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-to-origin/) es la página de ese salto. Escanea el nombre que usan los clientes y, si Cloudflare se conecta a un origen, escanea ese nombre aparte.

AWS documenta TLS post-cuántico híbrido para extremos de API, no para un balanceador genérico. [AWS KMS](https://docs.aws.amazon.com/kms/latest/developerguide/pqtls.html) dice que KMS soporta un híbrido de ECDH y ML-KEM y que al verificar busques `X25519MLKEM768`. [Secrets Manager](https://docs.aws.amazon.com/secretsmanager/latest/userguide/pqtls.html) y las páginas de S3 enlazadas desde ahí describen el mismo tipo de opción en el extremo de API. [AWS Transfer Family](https://docs.aws.amazon.com/transfer/latest/userguide/post-quantum-security-policies.html) documenta los intercambios SSH `mlkem768x25519-sha256`, `mlkem768nistp256-sha256` y `mlkem1024nistp384-sha384`, y muestra una comprobación `sftp -o KexAlgorithms=mlkem768x25519-sha256`. Esta pasada no encontró una página de AWS que diga que Application Load Balancer o CloudFront terminan el TLS del visitante con `X25519MLKEM768`. Escanea el nombre que abre el cliente de verdad. Si ese nombre es de CloudFront o de un ALB, el escaneo es la respuesta. La función de KMS no se muda con él.

## 3. El cliente y el servidor son trabajos distintos

**Según la documentación**, con las páginas de Go, OpenSSH y Cloudflare de arriba.

El servidor tiene que ofrecer el híbrido. El cliente también. El documento de Cloudflare dice que la conexión del visitante es híbrida solo cuando los dos lados lo soportan. OpenSSH 10.0 cambió el defecto del cliente. `sshd` tiene que aceptar el algoritmo, cosa que hace cuando vale la `KexAlgorithms` por defecto, y que no hace cuando sigue en el fichero una lista explícita antigua.

Un cliente nuevo contra un servidor viejo negocia `curve25519-sha256` o `ecdh-sha2-nistp256` y sigue funcionando. Para eso está la columna clásica de `pqscan`. Un cliente viejo contra un servidor que solo ofrece el híbrido falla. No publiques una lista solo híbrida en un nombre público. El defecto de Go, la línea `X25519MLKEM768/X25519:prime256v1` de OpenSSL, el defecto de OpenSSH 10.0 y la lista del artículo de HAProxy dejan un algoritmo clásico al lado del híbrido.

Los clientes que no controlas (navegadores, Git, teléfonos, imágenes de CI) se mueven a su ritmo. Escanea desde un cliente que sepas nuevo, que es lo que es `pqscan`, y prueba también un cliente viejo que todavía tengas que soportar. El OpenSSH 9.6 de esta máquina es un cliente viejo concreto: sabe `sntrup761x25519-sha512@openssh.com` y `curve25519-sha256`, y no puede ofrecer `mlkem768x25519-sha256`.

## 4. Despliegue

**Según la documentación** para los modos de fallo. **Probado** solo en que `pqscan` puede mostrar el híbrido en `yes` y el clásico todavía negociado, que es la forma que quieres durante el despliegue. Aquí no se reprodujo un middlebox.

1. Línea base con los comandos JSON de la sección 1. Guarda los ficheros.
2. Actualiza quien termina el handshake (OpenSSL, sshd, Go, HAProxy), no solo la imagen de la aplicación que hay detrás.
3. Activa el híbrido con un algoritmo clásico todavía en la lista. Recarga. No cambies toda la flota de una vez.
4. Vuelve a escanear desde fuera de la máquina. `hybrid_supported` debería pasar a true. `classical_group` debería seguir siendo un algoritmo real, no un error.
5. Mira durante un día la tasa de fallos y de tiempos agotados del handshake, no solo la fila correcta de `pqscan`. Un cliente que no sabe leer un ClientHello grande suele aparecer como un timeout, no como una alerta TLS limpia. Go 1.24 y el manual de OpenSSL 3.5 lo dicen. Si un camino se rompe solo en algunas redes, un cortafuegos es una causa probable. El arreglo es el cortafuegos o, en OpenSSL, la opción del manual de conservar el grupo pero no predecir esa key share. Apagar el híbrido es la marcha atrás, no el diseño.
6. Pasa al siguiente tramo (el origen detrás de Cloudflare, el bastión, el SSH de Git) solo cuando el de delante esté estable.

Los saltos internos importan. Un navegador puede negociar el híbrido con Cloudflare mientras la conexión de Cloudflare a tu origen sigue siendo clásica. Escanea los dos nombres.

## 5. Verificación, incluida una compuerta de CI

**Probado** para `-require-hybrid` contra los servidores de ejemplo locales. Las muestras públicas del README fueron ejecuciones reales. Este repositorio no lleva un job de CI que marque la internet pública, porque esos hosts cambian y el job sería inestable. El comando de abajo es el que añades para tus hosts.

```sh
pqscan -require-hybrid -timeout 8s -f tls-hosts.txt
pqscan ssh -require-hybrid -timeout 8s -f ssh-hosts.txt
```

Salir con 0 significa que cada host respondió y la prueba híbrida negoció. Salir con 1 significa que un host estaba caído, que el handshake TLS falló o que el híbrido no se negoció. En SSH, un sntrup anunciado no cumple el flag. Salir con 2 significa que la línea de comandos era incorrecta.

Un workflow mínimo, apuntando a un fichero de hosts que controlas:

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

Lánzalo con calendario o a mano. No hagas que un pull request dependa del banner SSH de un tercero salvo que sea eso lo que quieres.

Compara el JSON después del cambio, no solo el código de salida. Quieres que `negotiated` pase al nombre híbrido, que `classical_group` siga siendo un nombre clásico y que la hoja o la clave de host sigan como estaban. Un cambio en el algoritmo de la clave de host es otra migración.

## 6. Marcha atrás

**Según la documentación**, salvo el comportamiento de `CurvePreferences` en Go, que ejercitan los tests de este repositorio.

Guarda la configuración anterior en el control de versiones. La marcha atrás es volver a poner esa lista y recargar.

- Servidor Go: quita `tls.X25519MLKEM768` de `CurvePreferences`, o pon `GODEBUG=tlsmlkem=0` y deja el campo en nil ([notas de Go 1.24](https://go.dev/doc/go1.24#cryptotlspkgcryptotls)).
- OpenSSL y nginx: vuelve a poner `ssl_ecdh_curve` en `auto`, o en `X25519:prime256v1`, y recarga.
- HAProxy: quita los nombres híbridos de `ssl-default-bind-curves` y `ssl-default-server-curves`.
- OpenSSH: restaura la `KexAlgorithms` anterior. En servidores de la clase 9.6 esa lista nunca contuvo `mlkem768x25519-sha256`.
- JDK 27: vuelve a la lista clásica de grupos con nombre de la misma [nota de JDK 27](https://inside.java/2026/05/17/quality-heads-up/).

Escanea después de recargar. `hybrid_supported` debería volver a false, y la prueba clásica debería seguir teniendo éxito. Si la prueba clásica también falla, la marcha atrás hizo más que quitar el híbrido.

## 7. Claves de usuario y de host SSH

**Probado** en una compilación local de OpenSSH 10.6p2 (el tarball portable del 5 de noviembre de 2026). El historial de versiones es **según la documentación**. Se escaneó GitHub y GitLab. Ninguno anunció esta clave de host.

[OpenSSH 10.4](https://www.openssh.com/txt/release-10.4) (6 de julio de 2026) añadió soporte experimental de un compuesto de ML-DSA-44 y Ed25519, según `draft-miller-sshm-mldsa44-ed25519-composite-sigs`. No estaba activo por defecto. Las claves se creaban con `ssh-keygen -t mldsa44-ed25519`. [OpenSSH 10.6](https://www.openssh.com/txt/release-10.6) (6 de octubre de 2026) activa `ssh-mldsa44-ed25519` y dice que ya no usa el sufijo `@openssh.com` de la implementación experimental. Las claves de ese soporte experimental hay que regenerarlas y quitar las viejas. Las notas de 10.5 no mencionan el algoritmo. [OpenSSH 10.6p2](https://www.openssh.com/txt/release-10.6p2) (5 de noviembre de 2026) permite `ssh-mldsa44-ed25519` como algoritmo de firma de CA. ML-DSA-44 es el conjunto más pequeño de [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final). El compuesto deja Ed25519 al lado, la misma idea que el intercambio híbrido.

Los dos extremos necesitan OpenSSH 10.6 o posterior para el nombre estable. Un par 10.4 o 10.5 sigue con la forma experimental, y 10.6 no trata esas claves como el algoritmo estable. El `ssh` del sistema en esta máquina es OpenSSH 9.6 y no tiene ninguna de las dos.

El `ssh-keygen` de esa compilación 10.6p2, con frase de paso vacía, escribió una clave pública cuyo primer token es `ssh-mldsa44-ed25519`. El fichero `.pub` medía 1863 bytes. La página `ssh-keygen(1)` de las fuentes de 10.6p2 dice que `-t mldsa44-ed25519` usa por defecto `~/.ssh/id_mldsa44_ed25519` y `~/.ssh/id_mldsa44_ed25519.pub`. `ssh-keygen -A` genera claves de host de los tipos por defecto, que esa página lista como rsa, ecdsa, mldsa44-ed25519 y ed25519, en las rutas habituales `/etc/ssh/ssh_host_*`. `-f` es un prefijo para `-A`. La clave pública de host generada aquí también medía 1863 bytes. El código define la clave pública en bruto como los 1312 bytes de ML-DSA-44 más los 32 de Ed25519 (`MLDSA44_ED25519_PK_SZ` en `crypto_api.h`). El fichero es más grande porque es la línea de texto de OpenSSH: nombre del algoritmo, base64 y un comentario.

```sh
ssh-keygen -t mldsa44-ed25519
ssh-keygen -A
```

`sshd_config(5)` de esas fuentes lista como `HostKey` por defecto `/etc/ssh/ssh_host_ecdsa_key`, `/etc/ssh/ssh_host_ed25519_key`, `/etc/ssh/ssh_host_mldsa44_ed25519_key` y `/etc/ssh/ssh_host_rsa_key`. Si tu `sshd_config` tiene líneas `HostKey` explícitas, un fichero nuevo en disco no se usa hasta que lo añadas:

```
HostKey /etc/ssh/ssh_host_ed25519_key
HostKey /etc/ssh/ssh_host_mldsa44_ed25519_key
```

La lista por defecto de `HostKeyAlgorithms` en esa página ofrece `ssh-ed25519` y los nombres ECDSA antes de `ssh-mldsa44-ed25519`. Un cliente y un servidor que tengan los dos una clave Ed25519 seguirán eligiendo Ed25519. Eso es lo que pasó aquí. Con las dos claves de host cargadas, `ssh -v` imprimió:

```
debug1: kex: algorithm: mlkem768x25519-sha256
debug1: Server host key: ssh-ed25519 SHA256:eq3xQNg6tOjA3QFT6wPVhVErtXYaZnHu9/CIOV9tWJ8
Authenticated to 127.0.0.1 ([127.0.0.1]:2229) using "publickey".
```

El mismo inicio de sesión con `-o HostKeyAlgorithms=ssh-mldsa44-ed25519` imprimió `Server host key: ssh-mldsa44-ed25519`, otra vez con `kex: algorithm: mlkem768x25519-sha256`, y `sshd` registró `Accepted publickey` para `MLDSA44-ED25519`. Para preferir el compuesto sin tirar la clave vieja, ponlo el primero en `HostKeyAlgorithms` del cliente y deja `ssh-ed25519` en la lista. Haz lo mismo en el servidor solo cuando todos los clientes que te importan sean 10.6 o posteriores. Hasta entonces, conserva las dos claves de host y deja que los clientes viejos usen Ed25519.

Las claves de usuario van en `authorized_keys` como una línea normal. Conserva la línea Ed25519. Añade al lado la línea `.pub` nueva. Un cliente 10.6 con `IdentitiesOnly` y `-i ~/.ssh/id_mldsa44_ed25519` ofrecerá la clave nueva. Un cliente más viejo ignora un tipo de clave privada que no conoce, por eso la clave antigua tiene que quedarse hasta que esos clientes desaparezcan.

`pqscan ssh` no puede elegir esta clave de host. [golang.org/x/crypto/ssh](https://pkg.go.dev/golang.org/x/crypto/ssh) v0.59.0 conoce el ML-DSA puro `ssh-mldsa-44`, no el compuesto `ssh-mldsa44-ed25519`. La columna `PQ HOST KEY` dice `advertised` cuando el KEXINIT del servidor lista el nombre estable, y `no` si no. El nombre experimental `@openssh.com` sale en el JSON como `ssh_mldsa44_ed25519_experimental` y no cumple `-require-pq-hostkey`. El 4 de diciembre de 2026, `pqscan ssh github.com gitlab.com` imprimió `PQ HOST KEY` `no` en los dos. Las claves de host anunciadas por GitHub eran `ssh-ed25519`, `ecdsa-sha2-nistp256`, `rsa-sha2-512`, `rsa-sha2-256` y `ssh-rsa`.

Las páginas de GitHub no dicen que acepten esta clave. [Generating a new SSH key](https://docs.github.com/en/authentication/connecting-to-github-with-ssh/generating-a-new-ssh-key-and-adding-it-to-the-ssh-agent) muestra `ed25519` y los tipos `sk`. [GitHub's SSH key fingerprints](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/githubs-ssh-key-fingerprints) lista solo RSA, ECDSA y Ed25519. En esta pasada no apareció un documento de GitLab que nombre `ssh-mldsa44-ed25519`. No subas la clave nueva a ninguno de los dos esperando que funcione hasta que su documentación lo diga. `authorized_keys` en un host que administras es otra cosa. Eso sí se probó.

La marcha atrás es borrar la línea `HostKey` nueva, o sacar `ssh-mldsa44-ed25519` de `HostKeyAlgorithms`, y quitar la línea nueva de `authorized_keys`. Deja la clave Ed25519. Los clientes viejos vuelven a ver lo de antes.

Una clave pública de unos 1,8 KB es más grande que una línea Ed25519 y más pequeña que una cadena de certificados. Las notas de 10.6 no mencionan un límite especial de `authorized_keys` o `known_hosts` para este tamaño. Un cliente embebido muy pequeño puede rechazar una línea larga. Si lo hace, ese cliente sigue con Ed25519.

## 8. Lo que esto no termina

**Según la documentación.**

El intercambio de claves es la parte que protege el tráfico grabado hoy. Las firmas son cómo sabes que más adelante llegaste al servidor correcto. [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) es ML-DSA. [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) es SLH-DSA, la familia de firmas basada en hashes, con firmas más grandes. La [página post-cuántica de OpenSSH](https://www.openssh.com/pq.html) dice que para las firmas no hay un equivalente de guardar ahora y descifrar después, y que el plazo es retirar las claves de firma clásicas antes de que exista un ordenador cuántico criptográficamente relevante. El documento de Cloudflare hace el mismo corte: los cifrados simétricos ya se tratan como seguros frente a lo cuántico, el acuerdo de claves es la migración urgente y las firmas son la otra. La página de Cloudflare dice que ML-DSA en el borde de cara al visitante seguía en desarrollo cuando se escribió. La autenticación del origen es la parte que documentan como desplegada.

Un orden razonable:

1. Intercambio híbrido en TLS, con alternativa clásica. Esta guía.
2. Lo mismo en SSH (`mlkem768x25519-sha256`), todavía con `curve25519-sha256` para clientes viejos.
3. Inventario de algoritmos de certificado y de claves de host SSH. `pqscan` ya los imprime. Espera RSA, ECDSA y Ed25519.
4. Certificados ML-DSA solo donde el servidor y los clientes puedan verificarlos. Un servidor que presenta solo un certificado ML-DSA a un cliente que no sabe leerlo está caído. [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) es el algoritmo. La PKI web, el almacén de confianza del cliente y la CA tienen que moverse juntos.
5. Claves de host y de usuario SSH, en hosts que administras, cuando los dos extremos sean OpenSSH 10.6 o posterior. Sección 7. Conserva Ed25519 hasta que todos los clientes lo sean. Los tipos de clave documentados de GitHub y GitLab, revisados para esta guía, no incluyen `ssh-mldsa44-ed25519`. Los certificados de la PKI web siguen siendo un paso posterior. ML-DSA ahí necesita la CA y a quien confía en ella, no solo OpenSSH.
6. Los perfiles de seguridad nacional son más estrictos que este híbrido. La tabla de [Immediate Actions](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF) de la NSA lista ML-KEM-1024 y ML-DSA-87 para esos sistemas. `X25519MLKEM768` es el híbrido de la web pública, no ese perfil.

SLH-DSA es una familia de firma de reserva, no el siguiente paso del intercambio de claves. No bloquees el intercambio híbrido por ella.
