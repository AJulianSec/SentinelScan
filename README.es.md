# SentinelScan

🌐 [English](README.md) · **Español**

<p align="center">
  <img src="logo_sentinel_scan.jpg" alt="Logotipo de SentinelScan" width="600">
</p>

![Python](https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white)
![Plataforma](https://img.shields.io/badge/Plataforma-Windows%20%7C%20Linux%20%7C%20WSL2-4B8BBE)
![Estado](https://img.shields.io/badge/Estado-Estable-success)

**SentinelScan** es una aplicación educativa en Python para el reconocimiento de redes y la correlación local básica de vulnerabilidades.

Combina descubrimiento de puertos TCP y UDP, captura de banners de servicios, una base de datos de vulnerabilidades sin conexión y varios formatos de informe en una línea de comandos sencilla. El proyecto está pensado para enseñar conceptos de escaneo de redes y a interpretar los resultados con prudencia en entornos autorizados.

> [!WARNING]
> SentinelScan es solo para sistemas propios o que tengas autorización por escrito para probar. Escanear sistemas de terceros sin permiso puede ser ilegal o causar interrupciones. El autor no se hace responsable del mal uso.

![Informe HTML de un escaneo rápido con sondas: puertos abiertos, banners y dos coincidencias de vulnerabilidades](docs/report-example.png)

*Informe real de `--quick --probes` contra `127.0.0.1`. Los servicios OpenSSH 6.6.1 y nginx 1.14.0 están simulados para la demostración, para que la correlación de vulnerabilidades tenga algo que encontrar.*

La interfaz del programa y sus informes están en inglés.

## Índice

- [Propósito](#propósito)
- [Funciones](#funciones)
- [Cómo funciona](#cómo-funciona)
- [Validación frente a Nmap](#validación-frente-a-nmap)
- [Requisitos](#requisitos)
- [Instalación](#instalación)
- [Uso](#uso)
- [Formatos de informe](#formatos-de-informe)
- [Base de datos de vulnerabilidades](#base-de-datos-de-vulnerabilidades)
- [Estructura del proyecto](#estructura-del-proyecto)
- [Tests](#tests)
- [Verificar el código fuente](#verificar-el-código-fuente)
- [Detectar un escaneo (Blue Team)](#detectar-un-escaneo-blue-team)
- [Limitaciones](#limitaciones)
- [Uso responsable](#uso-responsable)
- [Próximos pasos](#próximos-pasos)
- [Política de seguridad](#política-de-seguridad)
- [Licencia](#licencia)

## Propósito

SentinelScan ofrece un entorno práctico para aprender:

- Escaneo de puertos TCP y UDP
- Resolución de nombres IPv4 e IPv6
- Captura de banners
- Grupos de trabajadores asíncronos
- Correlación de servicios y versiones
- Generación de informes estructurados
- Flujos básicos de autorización
- Pruebas de red responsables

No es un framework de explotación y no hace escalada de privilegios, ataques de fuerza bruta ni ejecución de payloads.

## Funciones

- Menú interactivo en la terminal
- Modo de línea de comandos no interactivo
- Escaneo rápido de los puertos TCP y UDP más comunes
- Escaneo TCP completo, del puerto 1 al 65535
- Comprobaciones UDP seleccionadas para servicios comunes
- Captura del banner de un solo puerto TCP o UDP
- Tiempo de espera y concurrencia configurables (el grupo de hilos crece de verdad hasta el valor pedido, con un máximo de 1000)
- Salida para SIEM: un evento JSON por línea para Wazuh o Elastic
- Sondas activas opcionales (`--probes`) que identifican servicios HTTP, TLS, RDP y SMB silenciosos
- Progreso opcional en consola con Rich
- Claves de resultado separadas para TCP y UDP
- Soporte de sockets IPv4 e IPv6
- Confirmación adicional para objetivos externos
- Informes de texto, JSON, CSV, HTML y SIEM (NDJSON)
- Registro diario de operaciones con rotación de archivos
- Correlación local de vulnerabilidades sin llamadas a API externas
- Estados de resultado `open`, `closed` y `open|filtered`

## Cómo funciona

1. Se valida el objetivo y se resuelve a una dirección IP.
2. Las tareas TCP y UDP elegidas entran en una cola asíncrona.
3. Un grupo limitado de trabajadores ejecuta las comprobaciones de socket.
4. De cada conexión TCP se toma una muestra corta del banner cuando existe. Los saludos binarios se decodifican: el de MySQL o MariaDB aparece como `MySQL 8.0.43` en lugar de bytes en bruto, y cada banner queda en una línea imprimible de 256 caracteres como máximo.
5. Las comprobaciones UDP sin respuesta se marcan como `open|filtered`.
6. Los banners capturados se comparan con la base de datos local de vulnerabilidades.
7. Se generan los informes TXT, JSON, CSV, HTML y NDJSON que se hayan pedido, con los puertos en orden numérico (el 22 antes que el 110).

El escaneo UDP es, por naturaleza, menos fiable que el TCP. La falta de respuesta no demuestra que un puerto UDP esté cerrado ni abierto.

## Validación frente a Nmap

Misma máquina (localhost, Windows 11), puertos TCP del 1 al 10000, diciembre de 2026. Nmap se ejecutó con escaneo TCP connect (`-sT`), la misma técnica que usa SentinelScan, para que la comparación sea justa.

| | SentinelScan 1.3 | Nmap 7.98 (`-sT -sV --version-light`) |
|---|---|---|
| Puertos abiertos encontrados | 21 | 21, los mismos |
| Servicios identificados por nombre y versión | 3 (los que envían primero un banner, como MySQL) | 13 (Nmap también sondea los servicios que esperan al cliente) |
| Tiempo | 20,6 s | 27,9 s (también identifica servicios) |

Antes de la versión 1.3, `--concurrency` estaba limitado sin avisar a unos 20 hilos: 1000 puertos tardaban 50,4 s. Ahora tardan 2,3 s.

Lectura honesta: el descubrimiento de puertos coincide con Nmap; la identificación de servicios no, porque en esa prueba solo se escuchaba. La versión 1.4 añade `--probes`, descrito más abajo; la tabla se midió sin esa opción. En una prueba posterior en la misma máquina (20 puertos abiertos entre los primeros 10 000), las sondas subieron de 3 a 13 los servicios que devuelven un banner y añadieron unos 2 segundos.

## Requisitos

- Python 3.11 o superior
- Windows, Linux o WSL2
- El programa principal no necesita dependencias externas
- Rich es opcional, para la salida en color y las barras de progreso

## Instalación

### 1. Clonar el repositorio

```bash
git clone https://github.com/AJulianSec/SentinelScan.git
cd SentinelScan
```

### 2. Crear un entorno virtual

**Windows:**

```powershell
python -m venv venv
venv\Scripts\activate
```

**Linux / macOS / WSL2:**

```bash
python3 -m venv venv
source venv/bin/activate
```

### 3. Instalar las dependencias opcionales

```bash
python -m pip install rich
```

El modo interactivo básico funciona sin paquetes de terceros.

## Uso

### Modo interactivo

```bash
python SentinelScan.py
```

El programa pide escribir exactamente el mensaje de consentimiento `I AGREE` antes de abrir el menú.

Operaciones del menú:

1. Escaneo rápido TCP y UDP
2. Escaneo TCP completo, del puerto 1 al 65535
3. Captura de un solo banner TCP o UDP
4. Análisis de vulnerabilidades sin conexión
5. Configuración de la concurrencia
6. Ruta del último informe
7. Entradas recientes del registro
8. Salir

### Escaneo rápido

```bash
python SentinelScan.py --target localhost --quick
```

### Captura de banner

```bash
python SentinelScan.py --target localhost --banner --port 22 --protocol tcp
```

Los números de puerto válidos van del 1 al 65535.

### Escaneo completo

```bash
python SentinelScan.py --target localhost --full
```

Un escaneo TCP completo puede tardar bastante y solo debe usarse en sistemas autorizados.

### Elegir el formato del informe

```bash
python SentinelScan.py --target localhost --quick --format txt
python SentinelScan.py --target localhost --quick --format json
python SentinelScan.py --target localhost --quick --format csv
python SentinelScan.py --target localhost --quick --format html
python SentinelScan.py --target localhost --quick --format siem
python SentinelScan.py --target localhost --quick --format all
```

`both` escribe los informes de texto y JSON. `siem` escribe un evento JSON por línea. `all` escribe los cinco formatos.

El formato por defecto es `all`.

### Opciones disponibles

```text
--target TARGET
--quick
--full
--banner
--port PORT
--protocol {tcp,udp}
--timeout TIMEOUT
--concurrency CONCURRENT_TASKS
--format {txt,json,csv,html,siem,both,all}
--probes
--yes
--debug
-h, --help
```

Los objetivos externos necesitan una confirmación explícita:

```bash
python SentinelScan.py --target example.com --quick --yes
```

Cambia `example.com` solo después de obtener autorización por escrito para probar ese sistema.

### Sondas activas de servicio

```bash
python SentinelScan.py --target localhost --quick --probes
```

Los servidores HTTP, TLS, RDP y SMB esperan a que el cliente hable primero, así que un escáner que solo escucha no puede ponerles nombre. Con `--probes`, cada puerto TCP abierto que se quedó en silencio recibe el mensaje de apertura normal de su protocolo:

| Puerto | Sonda | Qué muestra el banner |
|---|---|---|
| 445 | Negociación SMB2 | Dialecto y si la firma es obligatoria (sin ella es posible el NTLM relay) |
| 3389 | Petición de conexión X.224 | Si el servidor eligió NLA, TLS o ninguno |
| 443, 8443 y otros puertos TLS | Handshake TLS y después HTTP `HEAD` | Cabecera `Server`, o `TLS service` |
| Cualquier otro | HTTP `HEAD` y después TLS | Cabecera `Server` |

No se envían credenciales ni se explota nada, pero hace más ruido que escuchar: las peticiones llegan a los registros de las aplicaciones. Por eso está desactivado por defecto. Se ofrecen dialectos SMB hasta el 3.0.2, así que un servidor que también admita el 3.1.1 aparece como 3.0.2. La sonda TLS necesita TLS 1.2 o superior.

## Formatos de informe

Los informes se guardan en carpetas con fecha y hora dentro de `reports/`.

| Formato | Archivo | Uso principal |
|---|---|---|
| Texto | `report.txt` | Resumen legible y recomendaciones |
| JSON | `report.json` | Automatización e integraciones |
| CSV | `report.csv` | Análisis en hoja de cálculo |
| HTML | `report.html` | Informe visual para el navegador |
| SIEM | `report.ndjson` | Un evento JSON por línea (puertos abiertos y coincidencias de vulnerabilidades) para Wazuh, Elastic o cualquier recolector de logs |

Ejemplo de evento SIEM:

```json
{"sentinelscan": {"timestamp": "2026-12-22T21:30:00+00:00", "scanner": "sentinelscan", "target": "lab", "ip": "192.168.56.10", "event": "open_port", "protocol": "tcp", "port": 3306, "banner": "MySQL 8.0.43", "service": "mysql", "version": "8.0.43"}}
```

Para leerlo con un agente de Wazuh, apunta un `<localfile>` al informe con `<log_format>json</log_format>`. Las reglas pueden comparar después campos como `sentinelscan.event` o `sentinelscan.severity`, por ejemplo para lanzar una alerta cuando aparece un puerto de base de datos en un equipo que no debería tenerlo.

Los eventos de funcionamiento se añaden a `logs/scanner.log`.

## Base de datos de vulnerabilidades

SentinelScan lee las entradas locales de `vuln_db.txt`. Cada línea sigue este formato:

```text
service|version_expression|cve_id|cvss|severity|summary|recommendation
```

Ejemplo:

```text
openssh|>=5.4,<7.1|CVE-2016-0777|7.5|HIGH|OpenSSH client roaming example.|Upgrade OpenSSH.
```

Por compatibilidad, también se admite una subcadena simple:

```text
openssh|6.|CVE-2016-0777|7.5|HIGH|OpenSSH 6.x example.|Upgrade OpenSSH.
```

Para que haya coincidencia hace falta un nombre de servicio reconocido y una versión detectada compatible. Las líneas que empiezan por `#` son comentarios.

> [!IMPORTANT]
> La base de datos incluida es un ejemplo educativo sin conexión. No es una fuente de vulnerabilidades mantenida y no debe interpretarse como una evaluación de seguridad definitiva.

## Estructura del proyecto

```text
SentinelScan/
├── SentinelScan.py
├── vuln_db.txt
├── test_SentinelScan.py
├── pyproject.toml
├── requirements.txt
├── README.md
├── README.es.md
├── SECURITY.md
├── LICENSE
├── docs/
├── .github/
│   └── workflows/
│       ├── codeql.yml
│       └── tests.yml
├── logs/
└── reports/
```

Los informes y registros se crean junto al script si la copia del código tiene permisos de escritura.
Si SentinelScan se instala fuera de una copia con permisos de escritura, define `SENTINELSCAN_DATA_DIR` para elegir una carpeta de datos. Si no, guarda los registros e informes en la carpeta de datos de usuario del sistema operativo.

## Tests

Ejecuta los tests unitarios con:

```bash
python -m unittest discover -p "test_*.py"
```

Los tests cubren:

- Números de puerto válidos y no válidos
- Extracción del servicio y la versión de un banner
- Rangos numéricos de versiones
- Correlación de vulnerabilidades por servicio y versión
- Generación del informe JSON
- Generación de resultados CSV
- Salida HTML y escape de caracteres
- Orden numérico de puertos en los informes TXT, CSV y HTML
- Decodificación de los saludos binarios de MySQL/MariaDB y limpieza de banners de texto
- Salida en una consola antigua de Windows (cp1252) sin que el programa falle
- Comprobaciones TCP y UDP con sockets simulados (sin necesidad de red)
- Que `--concurrency` ejecuta de verdad las comprobaciones en paralelo
- Salida SIEM: un evento JSON válido por línea

GitHub Actions ejecuta los tests en Windows en cada push y pull request.

## Verificar el código fuente

Cada commit se identifica por su hash de Git, y GitHub Actions ejecuta los tests en cada push. Una tabla de hashes dentro del README no puede demostrar la integridad (quien cambia el código puede cambiar la tabla) y queda desfasada con cada commit, así que compara las descargas con una release etiquetada o con el hash del commit.

## Detectar un escaneo (Blue Team)

Saber cómo se ve un escaneo desde el otro lado es la mitad de la lección. Ejecuta SentinelScan contra tu propio laboratorio y busca estos rastros:

| Dónde | Qué deja un escaneo |
|---|---|
| Registro del firewall | Una misma dirección de origen que toca muchos puertos de destino en pocos segundos. En el Firewall de Windows, activa el registro de paquetes descartados en `pfirewall.log`. |
| IDS (Suricata, Snort, Zeek) | Saltan las reglas de escaneo de puertos y los umbrales de conexiones; el `conn.log` de Zeek muestra muchas conexiones cortas en estado `REJ` o `S0`. |
| Registros de los servicios | La captura de banners abre una conexión y la cierra sin iniciar sesión: `sshd` registra «Connection closed by ... [preauth]» y MySQL, conexiones abortadas. |
| Registros de las aplicaciones (`--probes`) | Los servidores web registran una petición `HEAD /` con el user agent `SentinelScan`; RDP y SMB ven negociaciones que nunca llegan al inicio de sesión. |
| SIEM (Wazuh, Elastic) | Las reglas de correlación agrupan esos eventos por IP de origen y generan una alerta de reconocimiento. |

Mitigación: expón solo los servicios necesarios, enlaza los internos (como MySQL) a `127.0.0.1` o a una interfaz interna, filtra por origen en el firewall y limita o bloquea los orígenes que prueban muchos puertos (`fail2ban`, reglas de IPS). Ocultar la versión reduce lo que revela un banner, pero no sustituye a los parches.

## Limitaciones

- La captura de banners no siempre identifica el software o la versión exacta.
- Las respuestas UDP son difíciles de interpretar con fiabilidad.
- Una base de datos de ejemplo sin conexión no sustituye a la información actual sobre vulnerabilidades.
- La correlación por versión puede dar falsos positivos o falsos negativos.
- Un escaneo completo consume muchos recursos y puede tardar mucho.
- La petición adicional de autorización es una protección para el usuario, no un sistema de control de acceso.
- El formato de resultados actual es sobre todo educativo y no debe sustituir a una evaluación de seguridad profesional.

## Uso responsable

Usa SentinelScan solo en estas situaciones:

- En localhost
- En máquinas virtuales que controles
- Dentro de un laboratorio aislado
- En sistemas cubiertos por una autorización explícita por escrito
- En una organización donde el escaneo de red esté aprobado

No uses SentinelScan para evaluar sistemas en producción ni redes de terceros sin consentimiento.

## Próximos pasos

Posibles mejoras futuras:

- Estructura modular en paquetes
- Base de datos de vulnerabilidades en SQLite o JSON
- Enlaces de referencia a CVSS y CVE
- Perfiles de configuración en JSON
- Exclusión de puertos y listas personalizadas
- Tratamiento más preciso de los estados TCP
- Mejoras del panel HTML
- Interfaz web local opcional
- Empaquetado y releases firmadas

## Política de seguridad

Para informar de una vulnerabilidad en privado, consulta [SECURITY.md](SECURITY.md).

## Licencia

[PolyForm Strict 1.0.0](LICENSE) ([página oficial](https://polyformproject.org/licenses/strict/1.0.0)). Gratis para uso no comercial. No puedes venderlo, redistribuirlo, modificarlo ni crear obras nuevas a partir de él. El código es público para leerlo y aprender, pero esta no es una licencia de código abierto.

Las versiones publicadas antes del 28 de diciembre de 2026 salieron con la licencia MIT y la conservan. Las dependencias de terceros mantienen sus propias licencias.

## Autor

Desarrollado por **Adrià Julián** como proyecto educativo de ciberseguridad.
