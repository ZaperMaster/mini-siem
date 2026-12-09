# Mini-SIEM casero

Recoge logs de varios equipos (syslog de Linux, Event Log de Windows, nginx), los
normaliza a un esquema común y lanza alertas con reglas en formato **Sigma**,
incluidas correlaciones (fuerza bruta, password spraying, usuario creado y luego
hecho admin...). Solo depende de PyYAML.

```
equipos ──syslog UDP/TCP──┐
nginx ────syslog / fichero├─► parsers ─► evento normalizado ─► motor Sigma ─► consola
Windows ──agente PS / wevtutil┘                (ECS-lite)        + correlación    JSONL
                                                                                  SQLite
                                                                                  webhook
```

**Web del proyecto:** <https://zapermaster.github.io/mini-siem/>

<p align="center">
  <img src="docs/capturas/panel-oscuro.png" alt="Panel de Mini-SIEM: alertas por nivel, alertas por hora, reglas más disparadas e IPs con más fallos" width="920">
</p>

## Capturas

Hechas con los logs de ejemplo de [samples/](samples): fuerza bruta y password spraying por
SSH, ataques web contra nginx y un usuario creado y convertido en administrador en Windows.

| | |
|---|---|
| ![Incidentes agrupados por equipo e IP](docs/capturas/incidentes.png) | ![Detalle de un incidente con su cronología](docs/capturas/incidente-detalle.png) |
| **Incidentes**: las alertas relacionadas se agrupan en un incidente | **Detalle del incidente**: cronología, entidades y estado |
| ![Detalle de una alerta con sus evidencias](docs/capturas/alerta-detalle.png) | ![Editor de reglas Sigma con tests](docs/capturas/reglas.png) |
| **Alerta**: los eventos que la dispararon, ya enriquecidos | **Reglas**: editor Sigma con validación, tests y backtesting |
| ![Cobertura MITRE ATT&CK](docs/capturas/cobertura-attack.png) | ![Inventario de equipos](docs/capturas/equipos.png) |
| **Cobertura MITRE ATT&CK** por táctica | **Equipos**: inventario, criticidad y último log |
| ![Panel en tema claro](docs/capturas/panel-claro.png) | |
| **Tema claro** (sigue al del sistema) | |

## Instalación

```bash
python -m pip install -r requirements.txt
```

En Python 3.15 en Windows PyYAML no trae wheel; si falla la compilación usa
`PYYAML_FORCE_LIBYAML=0 pip install pyyaml` (versión en Python puro).

## Uso

```bash
python -m minisiem rules                                  # valida, lista y pasa los tests de las reglas
python -m minisiem test-rule rules/propias/x.yml --days 7 # tests + backtesting de un fichero
python -m minisiem replay samples/auth.log                # analiza un log a posteriori
python -m minisiem replay samples/nginx_access.log --host web01
python -m minisiem replay samples/windows_security.xml
python -m minisiem run                                    # SIEM en tiempo real (config.yaml)
python -m minisiem alerts -n 50 --level high              # últimas alertas guardadas
python -m minisiem notify-test                            # prueba los canales de notificación
python -m minisiem intel-update                           # descarga las listas de amenazas
python -m minisiem purge --dry-run                        # qué borraría la retención
python -m minisiem sigma-import latest                    # importa reglas de SigmaHQ
python -m pytest                                          # tests
```

## La app: instalación completa y actualizaciones

Para que funcione sola, en PowerShell como administrador:

```powershell
powershell -ExecutionPolicy Bypass -File agents\instalar-minisiem.ps1            # este PC
powershell -ExecutionPolicy Bypass -File agents\instalar-minisiem.ps1 -AbrirRed  # y recibe logs de la LAN
powershell -ExecutionPolicy Bypass -File agents\instalar-minisiem.ps1 -Desinstalar
```

Crea una tarea programada que arranca al iniciar sesión (con tu usuario, elevada: Security
necesita administrador y tu usuario tiene las credenciales de git), un supervisor que la
reinicia si se cae y un acceso en el menú Inicio. Registro en `data/servicio.log`.

El panel es una **app instalable** (PWA): abre `http://localhost:8080` en Edge o Chrome y
pulsa **Instalar app**. Tiene ventana e icono propios y se recarga sola al cambiar de versión.

**Actualizaciones.** Cada 6 h (`update.every`) el SIEM mira `origin/main`. Con el servicio
instalado y `update.auto: true` aplica la versión nueva sin preguntar: solo avanza si no choca
con tus cambios locales, pasa `minisiem rules` y reinicia; si esa comprobación falla, vuelve a
la versión anterior. Sin el servicio, el panel muestra el aviso y `python -m minisiem update`
la aplica. Solo llega a la app lo que está subido a `main` en GitHub.

Otros scripts de [agents/](agents), todos con opción de deshacer y como administrador:

| Script | Para qué |
|---|---|
| `activar-auditoria.ps1` | Procesos con línea de comandos (4688) y bloques de PowerShell (4104) |
| `instalar-sysmon.ps1` | Sysmon de Microsoft con la configuración de SwiftOnSecurity |
| `instalar-agente.ps1 -Siem IP` | Agente en otro Windows, como SYSTEM al arrancar |

Comandos de mantenimiento:

```bash
python -m minisiem update --check     # ¿hay versión nueva?
python -m minisiem backup             # copia de la base de datos (automática cada 24 h)
python -m minisiem geoip-update       # DB-IP Lite del mes (automática con `run`)
python -m minisiem attack-update      # catálogo ATT&CK: nombres y técnicas sin cubrir
python -m minisiem set-password       # contraseña del panel, en config.local.yaml
python -m minisiem tls-cert --ip 192.168.1.10   # certificado para syslog TLS
```

**`config.local.yaml`** se fusiona encima de `config.yaml` y no va a git: contraseña, tokens de
notificación y TLS. Las notificaciones se añaden desde **Datos** en el panel y se guardan ahí.

`inputs.syslog.allow` limita qué IPs pueden mandar logs; `watchdog.ping_url` hace ping a un
servicio externo (healthchecks.io) para que te avise si el SIEM deja de dar señales. Las
ventanas de correlación abiertas se guardan en la base de datos y sobreviven a un reinicio.

## Tus datos

Todo se gestiona desde la vista **Datos** del panel:

- **Importar logs**: sube ficheros (auth.log, access.log de nginx, XML o JSON de
  eventos de Windows) o pega líneas. Pasan por las reglas como si llegaran en
  directo. Con `run` en marcha entran por la misma cola que el tráfico en vivo.
- **Inventario de equipos**: tabla editable (nombre, IPs, criticidad, rol,
  responsable, "avisar si calla"…). Se valida antes de guardar en `assets.yml`
  y se aplica al momento.
- **Conectar tus equipos**: los bloques de configuración listos para copiar
  (este PC, otros Windows, Linux, nginx).
- **Empezar de cero**: borra eventos, alertas, incidentes y bloqueos (escribiendo
  BORRAR). Reglas, listas, excepciones, inventario y configuración no se tocan.
  Desde la terminal: `python -m minisiem reset-data --yes`.

Para traer el histórico de un Windows: `wevtutil qe Security /c:5000 /f:xml /e:Events > security.xml`
y súbelo en Importar logs. Ojo con la retención: los eventos con más de 30 días
(por defecto) se purgan en la siguiente pasada.

## Panel web

`python -m minisiem run` arranca también el panel en <http://127.0.0.1:8080>
(sección `web:` de `config.yaml`); `python -m minisiem web` lo lanza solo, por
ejemplo para mirar lo guardado con `replay --store`.

- Resumen de las últimas 24 h con datos: alertas por nivel, alertas por hora,
  reglas más disparadas e IPs con más fallos (clic en una IP = ver sus eventos).
- Pestañas de alertas y eventos con filtros (nivel, equipo, origen, resultado,
  búsqueda de texto) y detalle de cada alerta con los eventos que la dispararon.
- Se actualiza cada 10 s. Solo lectura, sin dependencias (`http.server` + SQLite).
- Para verlo desde otros equipos pon `host: 0.0.0.0` **y** `password:`
  (autenticación HTTP Basic; el usuario da igual). Va sin TLS: solo en la LAN.

API JSON por si quieres tirar de ella: `/api/stats`, `/api/alerts`,
`/api/alerts/<id>`, `/api/events`, `/api/events/<id>`, `/api/hosts`
(parámetros `level host product category outcome q limit offset`).

## Detección por comportamiento

Tres tipos de correlación que **aprenden qué es normal**, escritos en YAML como
cualquier otra regla. Se editan, se prueban y se hace backtest desde el panel.
Lo aprendido se guarda en la base de datos, así que reiniciar no obliga a
aprender de nuevo.

```yaml
correlation:
    type: first_seen              # valor nunca visto para la clave
    rules: [login_ok]
    group-by: [user.name]
    field: source.geo.country_iso_code
    learning: 7d                  # durante el aprendizaje no avisa
```

| Tipo | Parámetros | Regla incluida |
|---|---|---|
| `first_seen` | `field`, `learning` (7d), `max_values` (500) | login desde un país nuevo para el usuario; ejecutable nuevo en un equipo crítico |
| `volume_spike` | `timespan` (1h), `history` (24h), `factor` (3), `min` (20) | pico de fallos de login en un equipo |
| `impossible_travel` | `max_speed` (900 km/h), `min_distance` (500 km), `timespan` (2h) | viaje imposible entre dos logins |

El viaje imposible usa la velocidad si la base GeoIP trae coordenadas (bases de
ciudades: `dbip-city-lite`, GeoLite2-City). Con la de países que viene
configurada usa una versión por país: dos países distintos en menos de
`timespan`. Las VPN dan falsos positivos: crea excepciones para ellas.

## Respuesta: bloquear IPs

En el detalle de una alerta o un incidente hay un botón **Bloquear IP** para
cada IP pública. Antes de bloquear:
- se comprueba que la IP se puede bloquear: nunca privadas, loopback ni
  reservadas, ni las de `allow` o las de equipos del inventario;
- se pide duración y motivo;
- hay que **volver a escribir la IP** para confirmar.

El bloqueo queda anotado en la cronología, **caduca solo** (24 h por defecto, 30
días como máximo) y se puede quitar desde la vista Equipos.

- **Modo `list`** (por defecto): el SIEM **no toca ningún firewall**. Mantiene
  `intel/bloqueadas.txt` y la sirve en `/api/blocklist.txt`. Tu firewall la
  descarga como alias de URL en pfSense/OPNsense, o con un cron + ipset en Linux.
  Con `list_token` se descarga sin la contraseña del panel.
- **Modo `command`**: además ejecuta tu propio comando, **sin shell** y con la IP
  ya validada (por ejemplo `ssh router ipset add ...`). Si el comando falla, el
  bloqueo no se registra.

## Cobertura MITRE ATT&CK

La vista **Cobertura** cruza las etiquetas `attack.*` de tus reglas en una
matriz por táctica:
- en cada técnica, cuántas reglas activas la cubren (más oscuro = más reglas);
- si ha generado alertas en los últimos 30 días;
- al hacer clic, qué reglas son, con enlace a attack.mitre.org.

Sirve para ver dónde estás ciego. No incluye la base de ATT&CK: las técnicas se
muestran por su ID, y las tácticas nuevas que traigan las reglas aparecen al
final con su nombre.

## Importar reglas de SigmaHQ

```bash
python -m minisiem sigma-import latest --dry-run     # qué se importaría (descarga sigma_core.zip)
python -m minisiem sigma-import latest               # importar
python -m minisiem sigma-import C:/descargas/sigma_core.zip --min-level medium
python -m minisiem sigma-import C:/src/sigma         # un clon del repositorio
```

Por defecto importa las reglas `stable` y `test` de nivel **high o superior**
(con `--min-level` y `--status` se amplía) en `rules/sigmahq/`. Cada
importación sustituye esa carpeta; la anterior va a `rules/.papelera/`. Lo que
desactives en el panel y las excepciones se conservan al reimportar, porque van
por id. Al terminar hace un **backtesting** con tus eventos guardados y lista las
reglas que habrían alertado, para cazar el ruido antes de que llegue.

Qué se traduce:

| Sigma | Aquí |
|---|---|
| `product: windows` + categorías de Sysmon (`process_creation`, `registry_event`, `dns_query`…) | Sysmon y 4688; los campos (`Image`, `CommandLine`…) ya coinciden |
| `category: ps_script` / `ps_module` / `ps_classic_*` | canales de PowerShell (4104, 4103, 400/600/800) |
| `service: security`, `taskscheduler`, `windefend`, `wmi`… | el canal del Event Log correspondiente |
| `product: linux`, `service: auth`/`syslog` | cualquier log de Linux (suelen ser palabras clave) |
| `category: webserver` | nginx: `cs-uri-query` → `url.original`, `c-useragent` → `user_agent.original`, `sc-status`… |
| `category: dns` / `firewall` | Pi-hole/BIND y firewalls: `query` → `dns.question.name`, `dst_ip` → `destination.ip`… |

Modificadores de Sigma soportados: todos los habituales, incluidos `windash`,
`base64`, `base64offset`, `utf16le`/`utf16be`/`wide`, `fieldref`, `cidr`, `re`
con `i`/`m`/`s`, `exists`, `gt`/`lt` y `expand`.

Se descartan, con el motivo en el resumen:
- reglas de fuentes que este SIEM no recibe (nube, macOS, proxy, procesos de
  Linux con auditd…);
- reglas con la agregación `| count()` del formato antiguo;
- reglas con modificadores desconocidos;
- correlaciones cuyas reglas base no se hayan importado.

Para que entren más reglas de Windows: instala **Sysmon** (con una configuración
como la de SwiftOnSecurity u Olaf Hartong) y activa **Script Block Logging** de
PowerShell. El agente lee los dos canales si existen.

Las reglas de SigmaHQ usan la [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License):
se conservan sus campos de autor y referencias. No edites los ficheros de
`rules/sigmahq/`, porque se sobrescriben al reimportar: usa excepciones o
desactívalas.

**Rendimiento.** Las reglas se indexan por categoría: un log de nginx solo se
evalúa contra las reglas que le pueden aplicar. Con 2.000 reglas de procesos el
motor procesa unos 700 eventos de proceso por segundo y unos 100.000 de nginx
por segundo, de sobra para una red doméstica.

## Gestión de alertas e incidentes

**Incidentes.** Las alertas se agrupan solas en incidentes. Una alerta se une
a un incidente abierto si comparte el equipo o la IP de origen y llega dentro de
la ventana (1 h por defecto, configurable en `incidents:`). El incidente toma el
nivel de su alerta más grave. Así, un login de madrugada, un usuario creado, que
ese usuario pase a sudo y un shell de root en el mismo equipo forman **un**
incidente crítico, no cinco alertas sueltas. El panel tiene una pestaña
**Incidentes** y un contador de incidentes abiertos.

**Estados.** Alertas e incidentes pasan por: nueva → en investigación →
cerrada / falso positivo, y se pueden reabrir. Al cambiar el estado de un
incidente se aplica también a sus alertas (casilla "aplicar también a sus
alertas"). Cada cambio y cada comentario queda en la cronología con autor y hora.
Con `web.password`, el autor es el usuario que escribas al entrar.

**Falso positivo → excepción.** Al marcar una alerta como falso positivo, el
panel ofrece crear una excepción. Genera un borrador con el id de la regla, tu
último comentario como motivo y los campos que identifican el caso (IP, usuario,
equipo). Lo abre en el editor de reglas sin guardar, para que lo revises, lo
pruebes con el histórico (verás cuántas alertas habría quitado) y lo guardes.

**Notificaciones** (`notifications:` en `config.yaml`): Telegram, ntfy, Discord,
Slack, webhook genérico o email. Para cada canal configuras:
- **`min_level`:** el nivel mínimo para avisar.
- **`on`:** por defecto avisa *por incidente*, cuando se crea uno y cuando sube
  de nivel. Así un ataque de 50 alertas es 1 o 2 mensajes, no 50. Con
  `on: alerts` avisa de cada alerta.
- **`quiet_hours`:** horario de silencio en el que solo pasan las críticas.
- **`max_per_hour`:** límite de mensajes por hora. Los que se omiten se indican
  en el siguiente mensaje.

Los envíos van en segundo plano y un canal caído no frena la ingesta.

```bash
python -m minisiem notify-test     # manda un mensaje de prueba a cada canal
```

El antiguo `webhook:` sigue funcionando (se convierte en un canal `on: alerts`).

## Enriquecimiento

Antes de pasar por las reglas, cada evento se completa con contexto. Todo se
recarga solo al cambiar los ficheros:

| Fuente | Campos | Configuración |
|---|---|---|
| Tipo de IP | `source.ip_type` (private, public, loopback, reserved…) | siempre |
| GeoIP | `source.geo.country_iso_code`, `source.geo.country_name`, `source.geo.city_name`, `source.as.organization.name` | `enrichment.geoip` |
| Listas de amenazas | `threat.matched`, `threat.feeds` | `enrichment.threat_feeds`, `intel/` |
| Inventario | `host.criticality`, `host.role`, `host.owner`, `host.known`, `source.asset.name` | `assets.yml` |

**GeoIP.** Lee bases `.mmdb` con un lector propio en Python puro, sin
dependencias. Sirven DB-IP Lite (gratis y sin registro, licencia CC BY 4.0;
descarga `dbip-country-lite` y `dbip-asn-lite` de <https://db-ip.com/db/lite.php>)
y MaxMind GeoLite2. Solo se buscan las IPs públicas. El proyecto ya viene
configurado con DB-IP Lite en `geoip/` (las bases de octubre de 2026). Salen
nuevas el día 1 de cada mes; para actualizarlas, descarga
`https://download.db-ip.com/free/dbip-{country,asn}-lite-AAAA-MM.mmdb.gz`,
descomprímelas encima de las de `geoip/` y el SIEM las recarga solo. La licencia
pide atribución: el panel muestra "IP Geolocation by DB-IP" en la vista Equipos.

**Listas de amenazas.** Una IP o red por línea, con comentarios `#` o `;`
(formato FireHOL o Spamhaus DROP). `intel/lista_local.txt` es tu lista. Las que
tienen `url` se descargan con `python -m minisiem intel-update`, y con `run` cada
`update_every`. Si una descarga no trae IPs, no sustituye a la lista anterior.

**Inventario** (`assets.yml`). Criticidad, rol, responsable, IPs y nombres
alternativos de cada equipo. Ajusta el nivel de las alertas: en un equipo
`critical` suben un nivel y en uno `low` bajan uno (configurable en
`assets.level_adjust`). La vista **Equipos** del panel muestra el inventario, los
equipos que mandan logs sin estar inventariados y los inventariados que no han
mandado nada.

Reglas que usan esto: *Actividad con IP en lista de amenazas*, *Login correcto
desde IP en lista de amenazas* (crítica) y *Login correcto desde un país no
permitido*. Esta última viene desactivada: rellena `lists/paises_permitidos.txt`
y actívala en el panel.

## Búsqueda

Las pestañas de alertas y eventos aceptan un lenguaje de consulta:

```
source.ip:203.0.113.50                    igualdad (sin distinguir mayúsculas)
user.name:adm*                            comodines * y ?
http.response.status_code:>=400           > >= < <=
threat.matched:true AND NOT host.name:web01
(user.name:root OR user.name:admin) -source.ip:192.168.*
"NOT in sudoers"                          texto libre
```

- Sin operador entre términos se entiende AND.
- `-campo:valor` incluye también los eventos que no tienen ese campo.
- En alertas, los campos se buscan también en sus eventos de evidencia.
- Hay selector de periodo (última hora, 24 h, 7 días, 30 días) y botón **CSV**
  (hasta 10.000 eventos, se abre bien en Excel).
- Todo se traduce a SQL parametrizado, así que no admite inyección.

## Retención

En `retention:` defines cuánto se guarda: eventos 30 días, alertas cerradas 180
días e incidentes cerrados 365 días. Con `run`, se purga cada hora. **Las alertas
e incidentes abiertos no se borran nunca**, por antiguos que sean.

```bash
python -m minisiem purge --dry-run      # qué borraría
python -m minisiem purge --vacuum       # purga y compacta el fichero
```

## Fuentes soportadas

| Fuente | Cómo llega | Qué se extrae |
|---|---|---|
| Linux: sshd, sudo, useradd, usermod, gpasswd… | syslog | logins, cambios de usuarios y grupos, sudo |
| nginx | syslog o fichero | peticiones HTTP |
| Windows Security/System | agente, wevtutil o XML | logins, cuentas, grupos, borrado de logs, servicios, 4688 |
| **Sysmon** | agente (canal `Microsoft-Windows-Sysmon/Operational`) | procesos (1), red (3), acceso a LSASS (10), ficheros, registro, DNS (22)… |
| **iptables / nftables / UFW** | syslog (`kernel`) | conexiones permitidas o bloqueadas |
| **pfSense / OPNsense** | syslog remoto (`filterlog`) | ídem, IPv4 e IPv6 |
| **Pi-hole / dnsmasq** | syslog | consultas DNS y dominios bloqueados |
| **BIND** | syslog (`querylog`) | consultas DNS |

Las reglas pueden usar `logsource.category` con los nombres de Sigma
(`process_creation`, `process_access`, `network_connection`, `dns_query`,
`firewall`…). Las reglas de procesos funcionan igual con Sysmon que con el
evento nativo 4688 (con "Incluir línea de comandos" activado en la directiva),
porque los dos dejan `Image`, `ParentImage` y `CommandLine`.

Reglas nuevas:
- **Windows:** PowerShell codificado, Office lanzando consolas, LOLBins
  (certutil, mshta, regsvr32…), borrado de copias de seguridad (ransomware,
  crítica) y acceso a LSASS.
- **Firewall:** escaneo de puertos y puertos de administración abiertos a Internet.
- **DNS:** dominios en listas de amenazas y nombres anormalmente largos (túneles).

Las listas de amenazas admiten también **dominios**, incluido el formato hosts
de las listas de bloqueo DNS (`0.0.0.0 dominio.malo`), que cubren sus
subdominios. Además se comprueba la **IP de destino**, para ver equipos de tu
red que contactan con servidores maliciosos.

## Equipos silenciosos

Si un equipo del inventario deja de mandar logs más tiempo del permitido
(`heartbeat.after`, 1 h por defecto), salta **"Equipo sin enviar logs"**. Puede
ser un agente parado, un reenvío roto o alguien tapando sus huellas. Al volver a
hablar, se añade "Equipo vuelve a enviar logs" al mismo incidente.
- **Umbral por equipo:** en `assets.yml`, `silence_after: 15m`, o `never` para
  un portátil que se apaga.
- **Hora que cuenta:** la de llegada al SIEM. Tras reiniciar el SIEM, cada
  equipo tiene un periodo de gracia igual a su umbral.
- **En el panel:** la vista Equipos marca los que están en silencio.

## Transporte fiable

- **TCP (recomendado) y TLS** (RFC 5425, `inputs.syslog.tls`). Acepta los dos
  framings de RFC 6587: conteo de octetos (mensajes multilínea intactos) y
  fin de línea.
- **Cola interna:** en TCP/TLS, si el SIEM va cargado, el emisor espera en lugar
  de perder mensajes. En UDP no se puede esperar: lo que no cabe se descarta,
  **se cuenta** y aparece en el log y en el panel (Equipos → Datos).
- **Agente de Windows:** envía por TCP o TLS (puede fijar el certificado
  autofirmado del SIEM por su huella) y solo avanza su marcador cuando el envío
  ha ido bien. Si el SIEM se cae, al volver reenvía desde donde lo dejó, usando
  el Event Log como búfer. Lee Sysmon si está instalado.
  ```powershell
  .\forward-winevents.ps1 -Siem 192.168.1.10 -Protocol Tls -CertThumbprint 64A92204...E77B
  ```
- **Linux (rsyslog) con cola en disco y TLS**, para no perder nada si el SIEM
  se reinicia:
  ```
  # /etc/rsyslog.d/90-siem.conf   (requiere el paquete rsyslog-gnutls)
  global(DefaultNetstreamDriverCAFile="/etc/rsyslog.d/siem.crt")
  *.* action(type="omfwd" target="192.168.1.10" port="6514" protocol="tcp"
             StreamDriver="gtls" StreamDriverMode="1" StreamDriverAuthMode="anon"
             TCP_Framing="octet-counted"
             queue.type="LinkedList" queue.filename="siem" queue.maxDiskSpace="200m"
             queue.saveOnShutdown="on" action.resumeRetryCount="-1")
  ```
  Con `StreamDriverAuthMode="x509/name"` y `StreamDriverPermittedPeers` se
  comprueba además el nombre del certificado.

TCP no confirma la entrega a nivel de aplicación: si la conexión se corta justo
al enviar, se pueden perder los últimos mensajes en vuelo. Para garantía total
haría falta RELP, que no está implementado.

## Enviar logs desde cada equipo

| Origen | Cómo |
|---|---|
| Linux (rsyslog) | `/etc/rsyslog.d/90-siem.conf`: `auth,authpriv.* @IP_SIEM:5514` (`@@` para TCP) y `systemctl restart rsyslog` |
| nginx | en el `server {}`: `access_log syslog:server=IP_SIEM:5514,tag=nginx combined;` |
| nginx (fichero local) | `inputs.files` con `type: nginx` y `host:` |
| Windows (otros PCs) | `agents\forward-winevents.ps1 -Siem IP_SIEM` en consola de admin (o tarea programada como SYSTEM) |
| Windows (este PC / remoto) | `inputs.windows` en `config.yaml` (usa `wevtutil`; Security requiere admin) |
| Winlogbeat / NXLog | JSON por UDP/TCP al puerto 5514; se detecta solo |

En Windows activa la auditoría que generan los eventos: *Directiva de seguridad
local → Configuración de directiva de auditoría avanzada → Inicio de sesión /
Administración de cuentas* (éxito y error). Abre el puerto 5514 en el firewall
del equipo que hace de SIEM.

## Esquema normalizado

Todos los parsers producen un dict plano con nombres al estilo ECS:
`@timestamp`, `host.name`, `log.product` (linux/windows/nginx), `log.service`,
`event.category` (authentication, iam, web, process, configuration),
`event.action` (logon, user_created, group_member_added, sudo, http_request...),
`event.outcome`, `user.name`, `user.target.name`, `group.name`, `source.ip`,
`url.decoded`, `http.response.status_code`... más `time.hour` y `time.weekday`
calculados en la zona horaria de la config. En Windows se conservan también los
campos originales (`EventID`, `TargetUserName`, `LogonType`...), así que muchas
reglas de SigmaHQ funcionan tal cual. Ver [minisiem/event.py](minisiem/event.py).

## Reglas incluidas ([rules/](rules))

| Regla | Nivel |
|---|---|
| Fuerza bruta: ≥5 fallos misma IP en 5 min (SSH y Windows) | high |
| Password spraying: ≥4 usuarios distintos misma IP en 15 min | high |
| Fuerza bruta contra una cuenta: ≥10 fallos en 10 min | medium |
| Login correcto fuera de horario (antes de 7, desde 23, fin de semana) | medium |
| Cuenta creada (useradd / 4720) | medium |
| Usuario añadido a sudo/wheel/Administradores/Domain Admins | high |
| **Usuario recién creado y hecho admin en 30 min** | critical |
| sudo denegado · shell de root vía sudo | medium · low |
| Log de auditoría de Windows borrado (1102) · cuenta bloqueada · servicio instalado | high · medium |
| Ataques en URL (traversal, SQLi, XSS, Log4Shell...) · escáneres por User-Agent | high · medium |
| Fuerza bruta web (≥10 401/403) · enumeración (≥20 rutas 404 distintas en 2 min) | high · medium |

## Escribir reglas

Formato Sigma estándar. Soportado: mapas/listas, comodines `*` `?`,
modificadores `contains startswith endswith all re cidr gt gte lt lte exists cased`,
condiciones con `and or not ()`, `1 of x_*`, `all of them`, `logsource` por
`product`/`service` y `fields` (se añaden al resumen de la alerta).

Correlaciones Sigma v2: `event_count`, `value_count` y `temporal`, con
`group-by`, `timespan` y `condition: {gte: N}`. Las reglas referenciadas por una
correlación no alertan solas salvo que la correlación tenga `generate: true`.

```yaml
title: Fallo de autenticación
name: auth_failure
detection:
    selection:
        event.category: authentication
        event.outcome: failure
    condition: selection
---
title: Fuerza bruta
level: high
correlation:
    type: event_count
    rules: [auth_failure]
    group-by: [source.ip, host.name]
    timespan: 5m
    condition: {gte: 5}
```

Las ventanas usan el tiempo del evento, así que `replay` de logs antiguos da las
mismas alertas que en directo. Las alertas de detección iguales (misma regla y
mismos campos clave) se agrupan durante `dedup` (10 min por defecto).

## Reglas propias

Pon tus reglas donde quieras dentro de `rules/` (por ejemplo `rules/propias/`) o
créalas desde el panel, en **Reglas → + Nuevo**. El flujo recomendado es:
escribir → validar y pasar los tests → probar con el histórico → guardar.

**Recarga en caliente.** Con `run` en marcha, cualquier cambio en `rules/`,
`lists/` o `exceptions/` se aplica en unos 2 s, sin reiniciar. Si el conjunto
queda con errores, el SIEM lo avisa y **sigue con las reglas anteriores**. Las
correlaciones que no cambian conservan sus ventanas abiertas.

**Tests dentro de la regla.** Bloque `tests:` con eventos que deben (`match`) o
no deben (`nomatch`) dispararla. En las correlaciones, cada caso es una
secuencia de eventos (sin `@timestamp` van separados 1 s):

```yaml
tests:
    match:
        - {event.action: logon, event.outcome: success, source.ip: 203.0.113.5}
    nomatch:
        - {event.action: logon, event.outcome: success, source.ip: 192.168.1.5}
```

`python -m minisiem rules` valida todo, lista el estado de cada regla y pasa
todos los tests (sale con código 1 si algo falla, útil antes de un commit).

**Backtesting.** Cuántas veces habría saltado una regla con los eventos ya
guardados, sin tocar las reglas en uso. Sirve también para reglas nuevas o
desactivadas:

```bash
python -m minisiem test-rule rules/propias/mi_regla.yml --days 30
```

En el panel es el botón *Probar con el histórico*: muestra coincidencias,
alertas, cuántas descartaron las excepciones, los equipos afectados y las
alertas que habría generado.

**Listas** (`lists/<nombre>.txt`, un valor por línea, `#` para comentarios).
Se usan con el modificador `expand` de Sigma y se combinan con otros:

```yaml
filtro_confianza:
    source.ip|expand|cidr: '%redes_confianza%'
```

Una lista vacía nunca coincide. Si una regla usa una lista que no existe, da error.

**Excepciones** (`exceptions/*.yml`): quitan falsos positivos sin editar la
regla. El evento que coincide no cuenta para esa regla, ni para sus alertas ni
para sus correlaciones:

```yaml
- rule: Escáner de vulnerabilidades (User-Agent)   # id, name o title; "*" = todas
  reason: Escaneo semanal desde mi portátil
  match:
      source.ip: 192.168.1.20
  expires: 2026-12-31                              # opcional
```

**Activar y desactivar** desde el interruptor del panel (se guarda en
`rules/disabled.txt`). Una correlación queda inactiva si alguna regla que usa
está desactivada.

**Seguridad del editor.**
- Guardar valida el conjunto completo y no escribe nada si queda con errores.
- No se puede borrar una regla que otra regla o excepción todavía usa.
- Borrar mueve el fichero a `.papelera/` dentro de su carpeta.
- El panel solo acepta rutas dentro de `rules/`, `lists/` y `exceptions/`, y
  peticiones JSON del mismo origen (protege de CSRF y de DNS rebinding).
- Si el panel escucha fuera de `127.0.0.1` sin `web.password`, el editor queda
  en solo lectura.

## Limitaciones conocidas

- Syslog por UDP y TCP va sin cifrar: en la LAN limita los emisores con `inputs.syslog.allow`
  y usa TLS si el tráfico sale de ella.
- No soporta las correlaciones `temporal_ordered` de Sigma.
- Sin parsers específicos de auditd ni entrega con RELP.
- La app es una PWA más un servicio de Windows; no hay instalador `.exe` ni tienda.
- Todo en un proceso; pensado para decenas de equipos, no miles.

## Licencia

[MIT](LICENSE) © 2026 Alejandro Zapata. Las reglas de SigmaHQ que se importan con `sigma-import` no forman parte del repositorio y tienen su propia licencia (DRL 1.1).
