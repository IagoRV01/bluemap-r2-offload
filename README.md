# bluemap-r2-offload

Programa en C para Linux que busca los tiles de [BlueMap](https://bluemap.bluecolored.de/) que llevan **más de 24 horas sin modificarse**, los sube a **Cloudflare R2** y, una vez R2 confirma que los ha recibido íntegros, **los borra del disco local**.

Sirve para que un mapa grande no ocupe gigas en el servidor de Minecraft: los tiles recientes se quedan en disco y los antiguos pasan a R2, desde donde los sirve el servidor web (ver [Servir los tiles desde R2](#servir-los-tiles-desde-r2)).

```text
$ bluemap-r2-offload -c /etc/bluemap-r2-offload.conf /srv/minecraft/bluemap/web
2026-12-10 21:16:31 INFO  offloading tiles older than 86400s to https://<id>.r2.cloudflarestorage.com/bluemap-tiles/
2026-12-10 21:16:31 INFO  scanning /srv/minecraft/bluemap/web
2026-12-10 21:17:02 INFO  scan finished in 31.4s: 412906 tiles seen, 18233 eligible, 18233 uploaded (402.7 MiB), 18233 deleted (402.7 MiB freed), 0 changed meanwhile, 0 failed, 0 recovered
```

## Qué hace exactamente

1. Recorre el directorio web de BlueMap sin seguir enlaces simbólicos.
2. Selecciona **solo** los ficheros con la estructura exacta de un tile hires de BlueMap: `maps/<mapa>/tiles/0/x…/z….prbm` con o sin compresión (`.gz`, `.deflate`, `.zst`, `.lz4`), además de `.json[.gz]` de BlueMap 3.x.
3. Descarta los que se modificaron hace menos de `--min-age` (por defecto 24 h).
4. Lee cada tile en memoria, comprueba que no cambió durante la lectura y lo sube con un `PutObject` firmado con AWS SigV4. La firma incluye el SHA-256 del contenido y además se envía `Content-MD5`, así que R2 rechaza cualquier subida corrupta.
5. Solo si R2 responde `200 OK`, borra el fichero local de forma segura (ver más abajo).

La clave del objeto en R2 es la ruta relativa al directorio indicado, por ejemplo `maps/world/tiles/0/x1/z-2.prbm.gz`, con un prefijo opcional delante.

### Qué no toca nunca

| Fichero | Motivo |
|---|---|
| `tiles/1+/…png` (lowres) | BlueMap **relee** estos tiles para actualizarlos por partes. Si se borran, al re-renderizar la zona BlueMap empezaría con un tile vacío, y ese tile incompleto acabaría sobrescribiendo el bueno en R2. Solo se procesan con `--include-lowres`, bajo tu responsabilidad. Además son pocos y ocupan poco. |
| `rstate/`, `settings.json`, `textures.json`, `live/`, `assets/` | No son tiles: BlueMap los necesita en local. |
| `*.filepart` | Escritura de BlueMap en curso. |
| Enlaces simbólicos, FIFOs y otros ficheros especiales | Se ignoran; los enlaces no se siguen nunca. |

Los tiles hires se generan enteros en cada render y BlueMap nunca los relee, así que es seguro sacarlos del disco. Esto se ha comprobado en el código fuente de BlueMap (`LowresLayer`, `FileGridStorage`, `FilepartTransaction`).

### Protección contra pérdida de datos

- **Borrado atómico y verificado.** Tras la subida, el tile se renombra a un nombre temporal privado (`…prbm.gz.r2offload-<token>.tmp`). Se comprueba que sigue siendo exactamente la versión subida (mismo inode, tamaño y `mtime` en nanosegundos) y solo entonces se borra. Si BlueMap lo re-renderizó mientras tanto, se restaura con `renameat2(RENAME_NOREPLACE)`, de modo que nunca pisa una versión más nueva. La versión nueva se subirá cuando cumpla 24 h.
- **Recuperación tras un crash.** Si el proceso muere entre el renombrado y el borrado, la siguiente ejecución encuentra el temporal y lo devuelve a su sitio, o lo descarta si BlueMap ya escribió una versión nueva.
- **Una sola instancia.** Se toma un `flock` sobre el directorio raíz. Una segunda ejecución sobre el mismo árbol termina con código 4.
- **Errores de configuración.** Ante credenciales incorrectas, un bucket inexistente, el reloj desfasado o una redirección, se detiene todo al primer fallo y no se borra nada.
- **Red caída.** Los errores transitorios (5xx, 429, timeouts) se reintentan con backoff exponencial. Si 10 subidas seguidas fallan, se abandona el escaneo en lugar de pasar horas reintentando fichero a fichero.
- **Sistema de ficheros de solo lectura.** Se detecta al arrancar: sin esta comprobación, el programa subiría los tiles y los volvería a subir (y a pagar) en cada ejecución sin poder borrarlos nunca.
- **Parada limpia.** SIGTERM/SIGINT interrumpen incluso una subida en curso; no se borra nada a medias. Un segundo Ctrl+C fuerza la salida.

## Compilación

Dependencias: compilador C11, `make`, `pkg-config`, libcurl y OpenSSL (libcrypto).

```bash
# Debian / Ubuntu
sudo apt install build-essential pkg-config libcurl4-openssl-dev libssl-dev
# Fedora / RHEL
sudo dnf install gcc make pkgconf-pkg-config libcurl-devel openssl-devel
# Arch
sudo pacman -S base-devel curl openssl
```

```bash
make
sudo make install            # instala en /usr/local/bin
```

## Configurar Cloudflare R2

1. En el panel de Cloudflare, ve a **R2 → Create bucket** (por ejemplo `bluemap-tiles`).
2. En **R2 → Manage API tokens → Create API token**, elige el permiso **Object Read & Write** y limítalo a ese bucket. Apunta el *Access Key ID*, el *Secret Access Key* y tu *Account ID*.
3. Para servir los tiles, conecta un dominio propio al bucket (**Settings → Custom Domains**), por ejemplo `tiles.example.com`.

## Configuración

Copia [`contrib/bluemap-r2-offload.conf.example`](contrib/bluemap-r2-offload.conf.example) a `/etc/bluemap-r2-offload.conf` y protégelo, porque contiene un secreto:

```bash
sudo install -m 600 -o minecraft -g minecraft contrib/bluemap-r2-offload.conf.example /etc/bluemap-r2-offload.conf
sudo nano /etc/bluemap-r2-offload.conf
```

| Clave | Variable de entorno | Descripción |
|---|---|---|
| `account_id` | `R2_ACCOUNT_ID` | ID de la cuenta de Cloudflare |
| `access_key_id` | `R2_ACCESS_KEY_ID` | Access Key del token de R2 |
| `secret_access_key` | `R2_SECRET_ACCESS_KEY` | Secret del token de R2 |
| `bucket` | `R2_BUCKET` | Nombre del bucket |
| `endpoint` | `R2_ENDPOINT` | Opcional. Por ejemplo `https://<id>.eu.r2.cloudflarestorage.com` para la jurisdicción UE |
| `region` | `R2_REGION` | Opcional, por defecto `auto` |
| `prefix` | `R2_PREFIX` | Opcional, prefijo para las claves |
| `ca_bundle` | `R2_CA_BUNDLE` | Opcional, bundle de certificados CA propio |

Las variables de entorno tienen prioridad sobre el fichero y las opciones de línea de comandos sobre ambos. Si no pasas `-c`, se lee `/etc/bluemap-r2-offload.conf` cuando existe. Los secretos no se aceptan como argumentos para que no aparezcan en `ps`.

## Uso

```text
bluemap-r2-offload [OPCIONES] WEBROOT

  -c, --config FICHERO    fichero de configuración
  -a, --min-age DURACIÓN  antigüedad mínima desde la última modificación (por defecto 24h)
                          unidades: s, m, h, d; un número sin unidad son horas
  -j, --jobs N            subidas en paralelo, 1-64 (por defecto 4)
  -n, --dry-run           solo muestra lo que haría, no sube ni borra nada
  -p, --prefix PREFIJO    prefijo para las claves de los objetos
      --include-lowres    procesar también los tiles lowres (leer antes la sección anterior)
      --content-encoding  guardar los tiles comprimidos con metadatos Content-Encoding
      --max-size TAMAÑO   ignorar ficheros mayores (por defecto 64M)
      --max-files N       procesar como máximo N ficheros por escaneo
      --retries N         intentos por fichero, 1-20 (por defecto 5)
  -d, --daemon            seguir en marcha y escanear cada --interval
  -i, --interval DURACIÓN intervalo entre escaneos en modo daemon (por defecto 1h)
  -v, --verbose           registrar cada fichero
  -q, --quiet             solo avisos y errores
```

`WEBROOT` suele ser `bluemap/web`, y las claves quedan como `maps/<mapa>/tiles/…`, igual que las URLs del visor. También puedes pasar `bluemap/web/maps`, la raíz de almacenamiento por defecto de BlueMap; en ese caso añade `--prefix maps` para mantener el mismo esquema. Si `maps` es un enlace simbólico, pasa su ruta real.

**Empieza siempre con un dry run:**

```bash
bluemap-r2-offload -n -v /srv/minecraft/bluemap/web
```

Para una primera prueba real con pocos ficheros:

```bash
bluemap-r2-offload --max-files 20 -v /srv/minecraft/bluemap/web
```

### Ejecución periódica con systemd

En [`contrib/`](contrib/) hay una unidad *oneshot* con hardening y un timer horario. Ajusta `User`, `Group` y las rutas, y después:

```bash
sudo cp contrib/bluemap-r2-offload.service contrib/bluemap-r2-offload.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now bluemap-r2-offload.timer
journalctl -u bluemap-r2-offload.service
```

El programa debe ejecutarse con un usuario que pueda borrar los ficheros de BlueMap. Con journald, los niveles de log se envían como prioridades de syslog.

Como alternativa al timer existe el modo `--daemon --interval 1h`.

### Códigos de salida

| Código | Significado |
|---|---|
| 0 | Todo correcto, o parado limpiamente con una señal |
| 1 | Algún fichero falló, o se abandonó el escaneo por fallos de red |
| 2 | Error de uso o de configuración |
| 3 | Error fatal de subida (credenciales, bucket, endpoint, reloj) |
| 4 | Ya hay otra instancia trabajando sobre ese directorio |

## Servir los tiles desde R2

Cuando un tile se borra del disco, **el servidor web debe buscarlo en R2**. El servidor web integrado de BlueMap no sabe hacerlo, así que hace falta un proxy delante. Para nginx, [`contrib/nginx-r2-fallback.conf`](contrib/nginx-r2-fallback.conf) contiene un bloque probado que:

1. sirve el tile local si existe (`gzip_static`);
2. si no, lo pide a R2 (`…/z2.prbm` → objeto `…/z2.prbm.gz`) con `Content-Encoding: gzip`;
3. si tampoco está en R2, responde `204 No Content`, igual que BlueMap con los tiles que no existen.

Los tiles recién re-renderizados están en disco y tienen prioridad, así que el visor siempre muestra la versión más nueva. Cuando cumplen 24 h, el programa sobrescribe la copia de R2.

El ejemplo supone la compresión por defecto de BlueMap (gzip). Con otra compresión, cambia `.gz` y `Content-Encoding` en el snippet.

## Restaurar los tiles

Los objetos son copias exactas de los ficheros, así que basta con descargarlos sobre el directorio web, por ejemplo con `rclone` o con la CLI de AWS:

```bash
aws s3 sync s3://bluemap-tiles/ /srv/minecraft/bluemap/web/ \
    --endpoint-url https://<account_id>.r2.cloudflarestorage.com
```

## Tests

```bash
make test
```

- `tests/unit_tests.c`: firma SigV4 contra los vectores oficiales de AWS, codificación URI, base64, parsers, endpoints y clasificación de tiles (121 comprobaciones).
- `tests/integration.sh`: 116 comprobaciones de extremo a extremo contra `tests/fake_s3.py`, un servidor S3 que **verifica la firma con botocore** (una implementación independiente), el SHA-256 y el MD5. Además inyecta fallos: errores 500, rechazos, credenciales incorrectas, red caída y BlueMap reescribiendo un tile en mitad de la subida (con rename atómico, en el sitio o borrándolo). También cubre el lock, SIGTERM, el modo daemon, la recuperación tras un crash, ficheros de 5 MiB y cientos de ficheros en paralelo.

Las pruebas de integración necesitan Python con botocore (`apt install python3-botocore`, o `PYTHON=/ruta/a/venv/bin/python make test`). Sin botocore se marcan como omitidas. La CI ejecuta todo con gcc y clang, y también con AddressSanitizer y UBSan.

## Limitaciones conocidas

- **Los directorios vacíos se quedan.** Borrarlos mientras BlueMap está activo podría hacer fallar una escritura suya (crea la carpeta y luego el fichero). Si te importa, límpialos con BlueMap parado: `find /srv/minecraft/bluemap/web/maps -type d -empty -delete`.
- **Escrituras en el sitio con el fichero ya abierto.** Si un proceso tenía el tile abierto y escribe en él justo en el instante entre la última comprobación y el `unlink`, esa escritura se pierde. BlueMap escribe por defecto en un `.filepart` y luego renombra, caso que sí está cubierto. La ventana es de microsegundos sobre un fichero que llevaba 24 h sin cambiar.
- **No uses dos instancias con raíces anidadas** (por ejemplo `web` y `web/maps`): el lock es por directorio raíz.
- **Cada ejecución recorre todo el árbol.** Con millones de tiles el recorrido tarda, pero solo hace `lstat`.
- **Cada subida cuesta una operación de clase A en R2.** Un tile re-renderizado se vuelve a subir cuando cumple la antigüedad mínima.
- Solo sirve para el almacenamiento en ficheros de BlueMap; el almacenamiento SQL no aplica.

## Licencia

[MIT](LICENSE)
