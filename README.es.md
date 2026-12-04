# pqscan

`pqscan` es un programa de línea de comandos que se conecta a un servidor TLS 1.3 o SSH y dice qué intercambio de claves se usó. En TLS la pregunta es si el servidor aceptó el grupo híbrido X25519MLKEM768 o se quedó en uno clásico como X25519 o P-256. En SSH es si negoció `mlkem768x25519-sha256` o un algoritmo clásico como `curve25519-sha256`.

También muestra la versión de TLS, la suite de cifrado y el algoritmo de firma y de clave pública del certificado hoja. Esos dos últimos sirven para ver que la firma, casi siempre, sigue siendo clásica. Activar el intercambio híbrido no cambia la firma del certificado.

TLS usa la biblioteca estándar. SSH usa [`golang.org/x/crypto/ssh`](https://pkg.go.dev/golang.org/x/crypto/ssh). El módulo pide Go 1.26 o posterior. El tutorial largo, con la misma salida real y el JSON completo, está en [README.md](README.md).

```sh
pqscan [tls] [flags] host[:port] ...
pqscan ssh [flags] host[:port] ...
pqscan pubkey [línea de clave pública]
```

`tls` es el modo por defecto. Si falta el puerto, es 443 para TLS y 22 para SSH. `pubkey` lee una clave pública y no se conecta a nada. Los pasos para activar el híbrido, pila por pila, están en [MIGRATION.es.md](MIGRATION.es.md). La guía en inglés es [MIGRATION.md](MIGRATION.md). La página local está [más abajo](#demostracion-local).

## Por qué importa el intercambio de claves, y no la firma, como primer paso

TLS hace dos trabajos de clave pública distintos.

El intercambio de claves es el acuerdo del secreto con el que se cifra la sesión. Con X25519 o P-256 ese acuerdo es Diffie-Hellman sobre curvas elípticas. Quien grabe el handshake hoy no puede leerlo con un ordenador normal. Un ordenador cuántico capaz de ejecutar el algoritmo de Shor podría, más adelante, recuperar ese secreto a partir de lo grabado. El tráfico guardado ahora se descifraría entonces. En inglés se llama *harvest now, decrypt later*. La [página de OpenSSH sobre criptografía post-cuántica](https://www.openssh.com/pq.html) explica lo mismo para SSH.

La firma sirve para saber que hablas con el servidor correcto. Falsificar una firma clásica (RSA, ECDSA, Ed25519) permitiría suplantar a ese servidor en el futuro. No abre una grabación que ya se hizo. La misma página de OpenSSH dice que para las firmas no existe ese ataque de «guardar ahora y descifrar después», y que el plazo práctico es retirar las claves de firma clásicas antes de que exista ese ordenador cuántico.

El cambio que protege lo que envías hoy es el intercambio de claves. Las firmas importan, y cambiarlas es más pesado. No son el primer interruptor.

La suite simétrica, aquí casi siempre `TLS_AES_128_GCM_SHA256`, es otra cosa. No dice si el intercambio fue híbrido. El cifrado masivo que pide la guía de seguridad nacional sigue siendo AES con clave de 256 bits. `pqscan` no mide eso.

## Qué dijeron en diciembre de 2026, sin adornarlo

El 2 de diciembre de 2026, [Amazon, Anthropic, Apple, Cloudflare, Google, Meta, Microsoft, OpenAI y Oracle](https://www.anthropic.com/news/joint-statement-post-quantum-cryptography) publicaron un comunicado corto. Apoyan la guía del gobierno de Estados Unidos para pasar a los estándares post-cuánticos de NIST y para acelerar esa migración. El texto no nombra un algoritmo ni describe un ataque.

La guía es el [comunicado conjunto de la Office of the National Cyber Director, la NSA y CISA](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/), también del 2 de diciembre de 2026 (la [copia de CISA](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities) es el mismo texto). Dice que empresas estadounidenses han revelado descubrimientos que afectan a la seguridad de parte de la criptografía en uso. También dice que, consultadas esas empresas, los avances recientes «do not present an immediate and widespread threat»: no son una amenaza inmediata y generalizada. Aun así pide acelerar la actualización.

La nota de la NSA [Immediate Actions to Push Toward Post-Quantum](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF) baja al detalle del inventario. Pide anotar algoritmos que no estén en CNSA 2.0 ni en CNSA 1.0. Los ejemplos incluyen las curvas elípticas que no sean P-384 o P-521, y EdDSA. No publica una rotura de Curve25519 ni de P-256, ni dice que esas curvas fallen hoy. Para TLS pide pasar a TLS 1.3 y, si se quiere un intercambio híbrido, configurarlo según el [RFC 10024](https://datatracker.ietf.org/doc/rfc10024/). La [nota de Filippo Valsorda](https://words.filippo.io/nsa-advisory/) lee esa lista como una señal sobre P-256 y Curve25519. Es su lectura de lo que la lista deja fuera. No es una frase de la NSA.

Aparte, el 30 de noviembre de 2026 Anthropic publicó cuatro artículos sobre retículos, obtenidos con un modelo interno de investigación, y una formalización en Lean: [anthropics/formal-math, `lattices`](https://github.com/anthropics/formal-math/tree/main/lattices). El repositorio dice que los resultados son asintóticos y que los algoritmos no son prácticos para los parámetros de ML-KEM y ML-DSA. Esos dos estándares se apoyan en retículos estructurados. Un resultado que no es práctico contra esos parámetros no es un motivo para apagar el híbrido. Es un motivo para conservar la mitad clásica, de forma que una rotura futura de la mitad post-cuántica no deje la sesión al descubierto ella sola.

Estándares de NIST, publicados el 13 de agosto de 2024:

- [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), ML-KEM. Mecanismo de encapsulación de claves. Es la mitad post-cuántica del intercambio.
- [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), ML-DSA. Firmas. Es la migración posterior.
- [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final), SLH-DSA. Firmas basadas en hashes, otra familia, con firmas más grandes.

CNSA 2.0, el conjunto que la NSA fija para sistemas de seguridad nacional, es más estricto que lo que está encendiendo la web pública. La tabla de esa nota lista ML-KEM-1024 para el establecimiento de claves y ML-DSA-87 para las firmas. X25519MLKEM768 es ML-KEM-768 combinado con X25519. Es el híbrido que despliegan Go, OpenSSL 3.5 y OpenSSH 10, y es el que mide esta herramienta. No es el parámetro de CNSA 2.0. Ofrecer solo ML-KEM-1024 en un sitio público dejaría fuera a los clientes normales. En un servicio normal, el paso que se puede dar ahora es ofrecer X25519MLKEM768 y seguir aceptando un grupo clásico para quien no lo tenga.

## Qué protege el híbrido

X25519MLKEM768 ejecuta X25519 y ML-KEM-768 y combina los dos resultados. El objetivo de esa combinación es que la sesión siga siendo confidencial si al menos una de las dos mitades aguanta. OpenSSH, al hablar de su híbrido `mlkem768x25519-sha256`, dice que la combinación no es peor que X25519 aunque la mitad post-cuántica estuviera rota del todo. La otra dirección es el motivo para activarlo: si falla X25519 y ML-KEM-768 aguanta, la sesión grabada sigue protegida. Si fallan las dos, el híbrido no salva nada.

Go lo trae en la biblioteca estándar desde Go 1.24, en [`crypto/mlkem`](https://pkg.go.dev/crypto/mlkem). `crypto/tls` lo usa. La constante es [`tls.X25519MLKEM768`](https://pkg.go.dev/crypto/tls#X25519MLKEM768), grupo IANA 4588. `pqscan` no reimplementa la criptografía. Solo informa de lo que eligió el handshake.

Dos detalles que Go documenta y que conviene no invertir:

- Desde Go 1.24, la lista por defecto ya incluye X25519MLKEM768. `GODEBUG=tlsmlkem=0` vuelve a la lista anterior. Una lista explícita en `CurvePreferences` gana a esa variable.
- Go ignora el orden de `CurvePreferences`. Reordena la lista y pone los grupos híbridos por delante de los clásicos. Escribir X25519 primero y X25519MLKEM768 después sigue negociando el híbrido. Para quedarse en clásico hay que no incluir el grupo híbrido.

Desde Go 1.26 la lista por defecto también incluye SecP256r1MLKEM768 y SecP384r1MLKEM1024. Si el servidor acepta X25519MLKEM768, ese sigue siendo el preferido. La columna HYBRID de `pqscan` significa solo esto: el servidor completó un handshake cuando el único grupo ofrecido era X25519MLKEM768.

El campo `ConnectionState.CurveID`, que lee el escaneo TLS, llegó en Go 1.25. El módulo pide Go 1.26 porque `golang.org/x/crypto` v0.59.0, que hace el intercambio SSH, declara `go 1.26.0`.

## Las firmas van después

En las pruebas de abajo, todas las hojas son ECDSA con SHA-256. Cambiar esas firmas significa cadenas nuevas (ML-DSA, FIPS 204), clientes que las acepten y handshakes más grandes. Hacerlo mal, por ejemplo sirviendo solo un certificado post-cuántico a clientes que no saben verificarlo, tira el sitio. `pqscan` marcará una hoja post-cuántica si Go la reconoce. No emite certificados.

## Compilar y ejecutar

Instala [Go 1.26 o posterior](https://go.dev/dl/). Desde una copia de este repositorio:

```sh
go build -o pqscan ./cmd/pqscan
./pqscan cloudflare.com google.com github.com
./pqscan ssh github.com gitlab.com
```

Cuando el módulo sea público:

```sh
go install github.com/markcial/pqscan/cmd/pqscan@latest
```

Otras formas. Si falta el puerto, es el 443. En un fichero, las líneas en blanco y las que empiezan por `#` se ignoran.

```sh
./pqscan -f examples/hosts.txt
./pqscan -json cloudflare.com
printf '%s\n' cloudflare.com google.com | ./pqscan
```

Cada host recibe tres handshakes TLS 1.3, uno detrás de otro. `-timeout` limita cada uno (por defecto 5s).

| Prueba | Qué ofrece el cliente |
| --- | --- |
| default | Los grupos por defecto de Go. Desde Go 1.24 prefieren X25519MLKEM768, salvo `GODEBUG=tlsmlkem=0`. |
| hybrid | Solo X25519MLKEM768. Es la prueba de soporte. Tiene éxito aunque un cliente normal hubiera preferido un grupo clásico. |
| classical | Solo X25519, P-256, P-384 y P-521. Muestra la alternativa clásica. |

La verificación del certificado está activada. Para el servidor de ejemplo, que usa un certificado autofirmado, pasa `-insecure`. No uses `-insecure` contra un host en el que no confíes.

`-require-hybrid` termina con código 1 si algún host que respondió no acepta X25519MLKEM768. Un host inalcanzable también termina con 1. Argumentos malos, o ningún host, terminan con 2.

## Cómo leer una fila

Esta ejecución es real. Se hizo el 4 de diciembre de 2026 con Go 1.27.4. El comando fue `pqscan -timeout 8s cloudflare.com google.com github.com`. El certificado de cloudflare.com lo emitió Google Trust Services, así que ese camino llegaba a Cloudflare y no a un proxy que interceptara TLS. Vuelve a ejecutarlo: los servidores cambian, y un proxy en tu red te enseñará el proxy.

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

La fila de github.com es la que hay que mirar despacio:

- `TLS 1.3` es la versión. `pqscan` no acepta nada anterior, porque el grupo híbrido solo existe en TLS 1.3.
- `NEGOTIATED` es el grupo que obtuvo un cliente Go 1.27 sin restringir la lista. `X25519` es Curve25519, clásico. `KIND` vale `classical`.
- `HYBRID` vale `no`. El segundo handshake, que solo ofrecía X25519MLKEM768, fue rechazado. `no` es un rechazo TLS. `error` sería un tiempo agotado, un fallo de DNS o un problema de certificado. `yes` significa que el servidor completó el handshake con ese grupo.
- `CLASSICAL` es el grupo del tercer handshake. Aquí también es X25519. En un servidor híbrido esta columna sigue siendo X25519: el servidor sabe hacer las dos cosas, y un cliente clásico recibe el grupo clásico.
- `CIPHER` es la suite simétrica. Es la misma en las tres filas. No dice si el intercambio fue híbrido.
- `LEAF SIG` y `LEAF KEY` son el certificado. ECDSA con SHA-256 es clásico. Cloudflare y Google negociaron un intercambio híbrido y aun así presentaron un certificado clásico. A finales de 2026 eso es lo normal.

El JSON de cloudflare.com, con `group_id` 4588 para el híbrido y 29 para X25519, está en el README en inglés. `post_quantum` sale `false`.

## Los dos modos, en local

`examples/server` es un servidor TLS 1.3 con dos modos. El certificado es ECDSA P-256 autofirmado, generado en memoria, para que la firma se quede clásica a propósito.

Toda la diferencia es la lista de grupos. Go no respeta el orden: para el modo clásico el híbrido no está en la lista.

```go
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
```

```sh
go run ./examples/server -mode hybrid -addr 127.0.0.1:8443
go run ./examples/server -mode classical -addr 127.0.0.1:8444
./pqscan -insecure -v 127.0.0.1:8443 127.0.0.1:8444
```

Una ejecución real de ese par, el mismo día, en los puertos 18443 y 18444. En el servidor clásico la prueba híbrida falla con `remote error: tls: handshake failure`, y la tabla pone `no`.

```
HOST             TLS      NEGOTIATED      KIND       HYBRID  CLASSICAL  CIPHER                  LEAF SIG      LEAF KEY
127.0.0.1:18443  TLS 1.3  X25519MLKEM768  hybrid     yes     X25519     TLS_AES_128_GCM_SHA256  ECDSA-SHA256  ECDSA
127.0.0.1:18444  TLS 1.3  X25519          classical  no      X25519     TLS_AES_128_GCM_SHA256  ECDSA-SHA256  ECDSA

2 hosts, 2 reached, 1 supports X25519MLKEM768.
```

La primera fila es un servidor que sí tiene el híbrido: el cliente por defecto lo elige, y un cliente que solo ofrece grupos clásicos recibe X25519. La segunda es un servidor que no lista el híbrido. Desde Go 1.24, dejar `CurvePreferences` vacío en un servidor ya es el modo híbrido. El ejemplo escribe la lista para que las dos configuraciones se vean.

## Activarlo en Go

En un servidor que ya tengas, fija la versión mínima y los grupos. Dejar X25519 y P-256 en la lista conserva un camino para clientes viejos. Go seguirá prefiriendo el híbrido cuando el cliente lo ofrezca.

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

No intentes «preferir clásico» con `[]tls.CurveID{tls.X25519, tls.X25519MLKEM768}`. Go reordena esa lista y elige el híbrido igual. Para desactivarlo, no lo incluyas. Comprueba el resultado con `pqscan`, no solo leyendo el código. Un cliente compilado con Go 1.23 o anterior no puede ofrecer el grupo.

Un cliente Go no necesita un cambio. Desde Go 1.24 el cliente por defecto ofrece el híbrido primero. `pqscan` es ese cliente, más las dos pruebas restringidas.

## Activarlo en nginx (OpenSSL 3.5 o posterior)

OpenSSL 3.5 añadió `X25519MLKEM768`, `SecP256r1MLKEM768` y `SecP384r1MLKEM1024`. El manual de [`SSL_CTX_set1_groups_list`](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/) explica cómo elige el servidor. Esto no se ejecutó contra nginx en este repositorio. Mira la biblioteca que tienes de verdad:

```sh
nginx -V
openssl version
openssl list -tls1_3 -tls-groups | tr ':' '\n' | grep -i mlkem
```

`nginx -V` tiene que mostrar OpenSSL 3.5 o posterior. Con una versión anterior el nombre del grupo es desconocido y nginx no arranca.

La sintaxis importa. Los dos puntos separan grupos de la misma prioridad: dentro de ese bloque, una clave que el cliente ya envió gana, y un cliente que empieza por X25519 puede quedarse en X25519 aunque también soporte el híbrido. La barra empieza una prioridad menor. El servidor vuelve a preguntar, con un HelloRetryRequest, si el cliente soporta el grupo alto pero no envió una clave para él.

```nginx
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ecdh_curve X25519MLKEM768/X25519:prime256v1;
```

Se lee así: preferir X25519MLKEM768 y, si el cliente no lo tiene, permitir X25519 o P-256. No dejes la lista en solo `X25519MLKEM768` en un servidor público: los clientes sin el híbrido no entran. Después de recargar, pasa `pqscan`. Quieres `HYBRID` = `yes` y `CLASSICAL` con un grupo real, no `no`.

El manual de OpenSSL avisa de que la clave híbrida agranda el primer ClientHello y de que un cortafuegos mal hecho puede cortar el handshake. `pqscan` mostrará un tiempo agotado o un rechazo si el handshake no termina. No puede decirte que la causa fue un cortafuegos.

## Comprobar un servidor SSH

`pqscan ssh` hace con SSH lo que el comando por defecto hace con TLS. Abre cuatro conexiones. Una lee el `SSH_MSG_KEXINIT` del servidor y se detiene. Las otras tres completan un intercambio con [`golang.org/x/crypto/ssh`](https://pkg.go.dev/golang.org/x/crypto/ssh) v0.59.0 y se desconectan.

Esa biblioteca implementa `mlkem768x25519-sha256`, `curve25519-sha256` y `ecdh-sha2-nistp256/384/521`. Esos resultados están negociados: las dos partes ejecutaron el intercambio y la clave de host lo firmó. La biblioteca comprueba esa firma. No compara la clave con `known_hosts`, porque esto es un escaneo, no un inicio de sesión.

No implementa `sntrup761x25519-sha512`. Si ese nombre (o `sntrup761x25519-sha512@openssh.com`) aparece, la columna SNTRUP dice `advertised`: estaba en la lista del servidor. Este cliente no ejecutó ese intercambio. `-require-hybrid` no lo cuenta. El flag solo se cumple si se negoció `mlkem768x25519-sha256` en la prueba que ofrece únicamente ese algoritmo.

No hay autenticación de usuario. El cliente envía el método SSH `none`, que no lleva credenciales, y corta en cuanto termina el intercambio.

Esta ejecución es real, el 4 de diciembre de 2026, con Go 1.27.4. El comando fue `pqscan ssh -timeout 8s github.com gitlab.com`.

```
HOST           SERVER               NEGOTIATED             KIND    HYBRID  CLASSICAL          HOST KEY             SNTRUP      PQ HOST KEY
github.com:22  SSH-2.0-91c8027f     mlkem768x25519-sha256  hybrid  yes     curve25519-sha256  ecdsa-sha2-nistp256  advertised  no
gitlab.com:22  SSH-2.0-GitLab-SSHD  mlkem768x25519-sha256  hybrid  yes     curve25519-sha256  ecdsa-sha2-nistp256  no          no

2 hosts, 2 reached, 2 negotiated mlkem768x25519-sha256.
```

En github.com el intercambio ML-KEM se negoció, y sntrup solo está anunciado. En gitlab.com sntrup no aparece. `PQ HOST KEY` es `no` en los dos: ninguno anunció `ssh-mldsa44-ed25519`. Esa columna es un anuncio, igual que SNTRUP, porque esta biblioteca Go no puede elegir esa clave de host compuesta. La clave negociada sigue siendo `ecdsa-sha2-nistp256`, clásica. GitHub anuncia `ssh-ed25519` primero; este cliente prefiere ECDSA P-256. El JSON completo de github.com está en el README en inglés. `source` vale `negotiated` en cada prueba y `ssh_msg_kexinit` en `advertised`.

## Activarlo en OpenSSH 10

La [página de OpenSSH](https://www.openssh.com/pq.html) dice que `sntrup761x25519-sha512` es el intercambio por defecto desde OpenSSH 9.0 (abril de 2022), que `mlkem768x25519-sha256` se añadió en OpenSSH 9.9, y que OpenSSH 10.0 (abril de 2025) lo puso como defecto. El híbrido ML-KEM es el de NIST (FIPS 203, ML-KEM-768, con X25519). El de sntrup es el anterior: también es híbrido, y no es ML-KEM. El nombre SSH `mlkem768x25519-sha256` es la misma pareja que el TLS `X25519MLKEM768`.

En OpenSSH 10 normalmente no hay que cambiar nada, salvo que `KexAlgorithms` en `sshd_config` ya haya sustituido el defecto. Una lista explícita, con el híbrido de NIST primero, el híbrido anterior después y una alternativa clásica para clientes viejos:

```
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256
```

Después de recargar:

```sh
pqscan ssh host
```

Quieres `NEGOTIATED` = `mlkem768x25519-sha256` y `HYBRID` = `yes`. Quitar `curve25519-sha256` deja fuera a los clientes que no saben hacer un híbrido.

Si no tienes `pqscan` en esa máquina, el cliente de OpenSSH sigue sirviendo:

```sh
ssh -v usuario@host
```

La línea es `kex: algorithm: mlkem768x25519-sha256`. `sshd -T | grep ^kexalgorithms` muestra lo que el servidor anuncia, no lo que un cliente concreto negoció.

La clave de host es una firma, no el intercambio. Una sesión puede usar `mlkem768x25519-sha256` y autenticar el servidor con ECDSA o Ed25519, como en la tabla de arriba. Mira `ssh -Q key-sig` en la versión que tengas antes de dar por hecho que ya trae firmas ML-DSA.

<a id="demostracion-local"></a>

## Demostración local

Una página, servida por este repositorio. No hay despliegue.

```sh
go run ./cmd/pqscan-web
```

Abre [http://localhost:8080](http://localhost:8080) y pega una sola cosa. La respuesta es post-cuántico: sí (`yes`), parcial (`partial`) o no (`no`).

- Un nombre de host o una URL `https://` es un escaneo TLS: grupo negociado, si el handshake solo con X25519MLKEM768 funcionó, y la firma del certificado hoja.
- `ssh://host` o `host:22` es un escaneo SSH: intercambio negociado, clave de host elegida, y si se anuncia `ssh-mldsa44-ed25519`. Otro puerto necesita la forma `ssh://`.
- Una clave pública OpenSSH, también una línea de `authorized_keys` con opciones y comentario, se lee en este proceso. No se sube y no se guarda. `ssh-mldsa44-ed25519` es un híbrido post-cuántico. `ssh-mldsa44-ed25519@openssh.com` es el nombre experimental anterior a OpenSSH 10.6: esas claves hay que regenerarlas. El resto es clásico. Si el texto parece una clave privada, se rechaza y el material no aparece en el resultado.

Lo mismo en la terminal: `pqscan pubkey -f ~/.ssh/id_ed25519.pub`.

Por defecto solo marca el puerto 443 y el 22, y rechaza direcciones de loopback, privadas y link-local, también si un nombre resuelve a una de ellas. `--allow-private` sirve para el servidor de ejemplo en esta máquina; además no verifica el certificado TLS, porque el de ejemplo es autofirmado. Treinta comprobaciones por minuto y dirección, cuatro a la vez.

Esta pasada es real, del 4 de diciembre de 2026, hecha con esa página.

| Entrada | Veredicto | Qué devolvió |
| --- | --- | --- |
| `cloudflare.com` | partial | Negoció X25519MLKEM768. Alternativa clásica X25519. Hoja ECDSA-SHA256, sujeto `CN=cloudflare.com`. |
| `github.com` | no | Negoció X25519. El handshake solo con X25519MLKEM768 no terminó. Hoja ECDSA-SHA256, sujeto `CN=github.com`. |
| `ssh://github.com` | partial | Banner `SSH-2.0-91c8027f`. Negoció `mlkem768x25519-sha256`, alternativa `curve25519-sha256`, clave de host `ecdsa-sha2-nistp256`. `sntrup761` anunciado. Clave de host post-cuántica: no. |

Una clave recién generada con OpenSSH 10.6p2 (`ssh-keygen -t mldsa44-ed25519`) es **yes**. Huella `SHA256:470+C+r2oX5z9KhyCfUHdS5b7rZkMmCAceSDKDANS4o`. `ssh-keygen -l` imprime la misma huella. El `512` que pone al lado es el tamaño de la clave privada que OpenSSH registra para este tipo, no el de la clave pública: la pública es el compuesto de 1344 bytes.

Una clave recién generada con `ssh-keygen -t ed25519` es **no**: Ed25519 de 256 bits, huella `SHA256:WDSUHArOGOL9nft6iKy9kIT1f+Gbw5XxBxlL8ka2JDU`, igual que `ssh-keygen -l`.

![cloudflare.com en la demostración local: parcial, intercambio híbrido, hoja clásica](docs/local-demo.png)

## Qué no hace

No revisa una cadena de certificados ni su caducidad. En TLS, `yes` significa que se negoció X25519MLKEM768 cuando era el único grupo ofrecido. En SSH, `yes` significa que se negoció `mlkem768x25519-sha256`. `advertised` no es eso. La clave de host SSH no se compara con `known_hosts`. Un proxy que intercepte TLS responde en lugar del origen. TLS abre tres conexiones por host y SSH abre cuatro. Los tests de este repositorio hablan solo con `127.0.0.1`.

## Desarrollar

```sh
go test ./...
go vet ./...
go build ./...
```

La integración compila el CLI y lo apunta a `examples/server` en los dos modos TLS, y `pqscan ssh` a un servidor SSH en proceso en modo híbrido y clásico. Los tests de la demo hacen POST a `/api/check` contra ese servidor TLS y contra un SSH en proceso. Licencia MIT. Copyright 2026 Marc Garcia Sastre.

## Fuentes

- [Comunicado conjunto de las empresas](https://www.anthropic.com/news/joint-statement-post-quantum-cryptography), 2 de diciembre de 2026.
- [Comunicado de ONCD, NSA y CISA](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/) y la [copia de CISA](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities), 2 de diciembre de 2026.
- [Immediate Actions to Push Toward Post-Quantum](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF), NSA.
- [RFC 10024](https://datatracker.ietf.org/doc/rfc10024/).
- [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final). NIST, 13 de agosto de 2024.
- [Artículos sobre retículos](https://github.com/anthropics/formal-math/tree/main/lattices), Anthropic, 30 de noviembre de 2026.
- [What to Make of the NSA Advisory](https://words.filippo.io/nsa-advisory/), Filippo Valsorda. Una interpretación, no un texto oficial.
- [`crypto/tls`](https://pkg.go.dev/crypto/tls) y [`crypto/mlkem`](https://pkg.go.dev/crypto/mlkem).
- [`golang.org/x/crypto/ssh`](https://pkg.go.dev/golang.org/x/crypto/ssh) v0.59.0. Negocia `mlkem768x25519-sha256`. No implementa `sntrup761x25519-sha512`.
- [SSL_CTX_set1_groups_list](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/), OpenSSL 3.5.
- [OpenSSH: Post-Quantum Cryptography](https://www.openssh.com/pq.html).
