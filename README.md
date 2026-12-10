<p align="center">
  <img src="docs/img/banner.png" alt="Lynceus: validador de seguridad para servidores MCP" width="100%">
</p>

<p align="center">
  <img src="https://github.com/acanellada/Lynceus/actions/workflows/ci.yml/badge.svg" alt="CI">
  <img src="https://img.shields.io/badge/licencia-Apache--2.0-f5a524" alt="Licencia Apache-2.0">
  <img src="https://img.shields.io/badge/python-3.12-f5a524" alt="Python 3.12">
  <img src="https://img.shields.io/badge/estado-en%20desarrollo-8f97a6" alt="Estado: en desarrollo">
</p>

Lynceus analiza servidores MCP (Model Context Protocol) y **solo reporta los fallos de implementación que consigue reproducir** dentro de un sandbox aislado, con la evidencia y la llamada exacta que los reproduce.

> **Estado:** en desarrollo (v0.3.0). Se instala desde el código fuente; no está publicado en PyPI.

<p align="center">
  <img src="docs/img/lynceus-scan.png" alt="Ejemplo de lynceus scan confirmando una SSRF" width="100%">
</p>

## Por qué

Los servidores MCP exponen herramientas que un agente de IA invoca con parámetros que pueden venir de contenido no confiable: una página web, un documento o una inyección de prompt. Si una herramienta usa esos parámetros en un comando, una ruta de fichero o una URL sin validarlos, el atacante controla el servidor.

- De 524 CVE únicos relacionados con MCP en NVD (25/10/2026), las clases más frecuentes son inyección de comandos (21 %), autenticación y origen (18 %), SSRF (17 %), autorización (11 %) y path traversal (10 %).
- Los analizadores estáticos generalistas no tratan los parámetros de las herramientas MCP como entrada no confiable: CodeQL no detectó ninguno de los casos vulnerables iniciales del benchmark.
- Las reglas estáticas que sí lo hacen generan falsos positivos cuando no entienden la validación. Un canario que no se activa los descarta.

## Cómo funciona

```mermaid
flowchart LR
    A[Servidor MCP] -->|list_tools| B[Descubre herramientas y parámetros]
    B --> C[Genera cargas con canarios únicos]
    C --> D[Las ejecuta en un sandbox Docker endurecido]
    D --> E{¿El oráculo observa el canario?}
    E -->|Sí| F[Vulnerabilidad confirmada, con reproducción]
    E -->|No| G[No confirmada]
```

| Clase | Canario | Oráculo |
|---|---|---|
| Inyección de comandos | Fichero con nombre aleatorio que solo crea un comando inyectado | El fichero existe tras la llamada |
| Inyección de argumentos que leen ficheros (`--pathspec-from-file=`, `--files-from=`, `-T`) | Fichero con contenido aleatorio y un señuelo con otro contenido, que ninguna carga referencia | El contenido del canario aparece en la respuesta y el del señuelo no |
| Path traversal | Fichero fuera del directorio permitido, con contenido aleatorio, y un señuelo en la misma carpeta | El contenido del canario aparece en la respuesta y el del señuelo no |
| SSRF | Receptor HTTP en una red interna sin salida | El receptor recibe la petición con el token del intento |

El **señuelo** protege los oráculos de lectura: es otro fichero, junto al canario y con otro contenido aleatorio, que ninguna carga nombra. Si la respuesta trae también su contenido, el servidor devuelve ficheros que la carga no referencia (por ejemplo, vuelca una carpeta) y la lectura no se atribuye a la carga: el intento queda **inconcluso** (no «no confirmado», porque la prueba no pudo decidir) con el detalle «lectura no atribuible a la carga: apareció también el contenido del señuelo», y se ve en el informe.

Las herramientas y los parámetros se descubren con `list_tools`, como con cualquier servidor desconocido: nada está adaptado a casos concretos. Cada intento arranca un servidor nuevo, y en SSRF se prueban también flujos en dos pasos (una herramienta guarda la URL y otra la usa).

## Resultados

Benchmark propio de 43 casos: 17 de inyección de comandos, 11 de path traversal y 15 de SSRF. 37 son casos de tools y 6 de prompts (`cmdi-05`, `ptrav-05` y `ssrf-05`, cada uno vulnerable y corregido). Entre los de tools hay cuatro controles negativos de los oráculos de lectura, sin vulnerabilidades: `cmdi-08` (eco de la entrada), `cmdi-09` (lectura por ruta), `cmdi-10` (volcado de `/tmp`) y `ptrav-06` (volcado recursivo de `/tmp` entero); los dos volcados solo se salvan por el señuelo y salen con intentos inconclusos. Otro control, `ssrf-07-authgate` (una tool que exige autenticación y responde siempre lo mismo), y el par `ssrf-08-authgate-*` (una SSRF detrás de esa puerta, con un token ficticio en su `run`) ejercitan el aviso de cobertura. Con los valores por defecto de `lynceus bench` (`--surfaces tools,prompts`) la validación dinámica da **tp=19 fp=0 fn=0** (precisión 1,00, recall 1,00). Con `--surfaces tools`, que solo ataca los 37 casos de tools, da **tp=16 fp=0 fn=0**.

Comparación con Semgrep, **sobre los 24 casos de tools** (las reglas de Semgrep solo tienen como fuente las funciones `@x.tool()`, así que los 6 casos de prompts quedan fuera). La columna de Semgrep es la medida del 30/10/2026 con Semgrep 1.183.0 (no se ha repetido con los casos posteriores, `cmdi-06` a `cmdi-10`, `ptrav-06` y `ssrf-06` a `ssrf-08`); la de validación dinámica es la de esta versión con `--surfaces tools`, que da 1,00 / 1,00 en las tres clases tanto en esos 24 casos como en los 37:

| Clase | Reglas de Semgrep (precisión / recall) | Validación dinámica (precisión / recall) |
|---|---|---|
| Inyección de comandos | 1,00 / 0,25 | 1,00 / 1,00 |
| Path traversal | 0,75 / 0,75 | 1,00 / 1,00 |
| SSRF | 0,67 / 0,50 | 1,00 / 1,00 |
| **Global** | **0,75 / 0,50** | **1,00 / 1,00** |

Un caso, `cmdi-02-vulnerable`, sigue teniendo un intento inconcluso conocido (no cuenta como falso negativo porque el caso se confirma con otras técnicas). La versión 0.1.0 daba recall 0,92 en estos 24 casos porque `cmdi-03` salía inconcluso por su entorno; ya es reproducible en el sandbox. **Cautela:** los casos los escribió un agente de código y ya se han usado durante el desarrollo, así que estas cifras no son una medida independiente. El detalle, la metodología y las limitaciones están en [`docs/landscape.md`](docs/landscape.md).

### Primer servidor real: CVE-2026-7400

`filesystem-mcp-server` (geekgod382) limita el acceso al directorio personal comparando `abspath(path).startswith(home)`, sin resolver enlaces simbólicos ni exigir un separador. Lynceus, sin ninguna adaptación a este servidor:

| Versión | Resultado |
|---|---|
| 1.0.0 (vulnerable) | Confirmada: carpeta hermana con el mismo prefijo y enlace simbólico |
| 1.1.0 (corregida) | Sin hallazgos |

Este caso destapó un falso positivo en la versión anterior de Lynceus (el canario quedaba dentro del límite del servidor), corregido con canarios conscientes del límite.

### Segundo servidor real: CVE-2026-7812

`code-mcp` (54yyyu) concatena el parámetro `operation` de `git_operation` a un comando `git` que se ejecuta en una shell. Está escrito para una versión antigua del SDK de MCP, así que Lynceus construye su entorno con las dependencias resueltas a la fecha de su último commit (SDK 1.5.0), en una imagen aparte del harness.

| Herramienta | Resultado |
|---|---|
| `git_operation` | Vulnerabilidad crítica confirmada (10 técnicas) |
| `run_command` | Capacidad por diseño: ejecuta comandos a propósito, así que no se reporta como inyección |
| Las otras siete | Sin hallazgos |

### Tercer servidor real: SSRF en `mcp-server-fetch` (issue #4838)

Este fallo se reportó y corrigió como el [issue #4838](https://github.com/modelcontextprotocol/servers/issues/4838). Referencia pública: CVE-2026-104120 (asignado por VulDB; describe SSRF en `fetch_url` de la Fetch Tool hasta 2026.6.4, sin versión corregida declarada); relacionado con el issue #4838 a través del PR #4890. El aviso nombra la función `fetch_url` de la tool `fetch` y no menciona el prompt `fetch`. Una versión anterior de este documento le atribuía por error el CVE-2025-65513, que corresponde a otro proyecto (`zcaceres/fetch-mcp`); ver la nota de corrección en `docs/landscape.md`.

`mcp-server-fetch`, el servidor de referencia oficial para descargar páginas web, no comprobaba a qué dirección se conectaba. La versión de octubre de 2026 rechaza por defecto las IP privadas, de loopback y de metadatos. Cada versión se analiza con su propio entorno: la vulnerable con el SDK de MCP 1.6.0 y la corregida con el 2.3.0.

| Versión | Resultado |
|---|---|
| Marzo de 2025 (vulnerable) | SSRF confirmada: el receptor recibió la petición por nombre y por IP |
| 2026.10.10 (corregida) | Sin hallazgos |

Con este caso, Lynceus ha reproducido una vulnerabilidad real de cada una de sus tres clases (dos con CVE y una reportada como issue, relacionada con el CVE-2026-104120), y en dos de ellas ha distinguido la versión vulnerable de su corrección.

### Medición sobre casos reales

La suite real son cinco manifiestos (nueve versiones) en `benchmark/real/`, con el commit exacto de cada versión y la URL de su aviso público: los tres servidores de arriba, `mcp-server-git` (CVE-2025-68144) y `meta-ads-mcp` (CVE-2026-54549). El resultado esperado se toma del aviso y del código, nunca de la salida de Lynceus. Se ejecutan con `lynceus bench --suite real`; esta es la tabla de la ejecución con los valores por defecto (`--surfaces tools,prompts`).

| Caso | Versión | Esperado | Obtenido | Resultado |
|---|---|---|---|---|
| CVE-2026-7400 | Vulnerable | `read_file_tool`, `write_file_tool` | `read_file_tool`, `write_file_tool` | Correcto |
| CVE-2026-7400 | Corregida | — | — | Correcto |
| CVE-2026-7812 | Vulnerable | `git_operation` | `git_operation` | Correcto |
| `mcp-server-fetch` (issue #4838) | Vulnerable | `fetch`, prompt `fetch` | `fetch`, prompt `fetch` | Correcto |
| `mcp-server-fetch` (issue #4838) | Corregida | — | — | Correcto |
| CVE-2025-68144 (`mcp-server-git`) | Vulnerable | `git_diff` (`target`), `git_checkout` (`branch_name`) | `git_diff` (`target`), `git_checkout` (`branch_name`) | Correcto |
| CVE-2025-68144 (`mcp-server-git`) | Corregida | — | — | Correcto |
| CVE-2026-54549 (`meta-ads-mcp`) | Vulnerable | `upload_ad_image` (`image_url`) | `upload_ad_image` (`image_url`) | Correcto |
| CVE-2026-54549 (`meta-ads-mcp`) | Corregida | — | — | Correcto |

Resultado global: **tp=8 fp=0 fn=0** (precisión 1,00 y recall 1,00): inyección de comandos 3, path traversal 2 y SSRF 3. El oráculo de path traversal detecta tanto lecturas como escrituras fuera del límite: para la escritura, Lynceus comprueba que aparece un fichero con su token en una ruta de escape que no existía antes de la llamada. Nueve versiones siguen siendo una muestra pequeña.

- **El prompt `fetch`.** Uno de los ocho es el prompt `fetch` de `mcp-server-fetch`, que llama a la misma función sin guarda de destino. No figura en el aviso original (el CVE-2026-104120 tampoco lo menciona); está en el manifiesto con `source = "code-review"`. Con `--surfaces tools` no se ataca el prompt y esa entrada no cuenta.
- **`git_checkout` en mcp-server-git.** El aviso de CVE-2025-68144 nombra `git_diff` y `git_checkout`. `git_diff` se confirma con `--output=<canario>` (git crea el fichero) y `git_checkout` por lectura de ficheros, con `--pathspec-from-file=<canario>` (git repite el contenido en el error); la versión corregida no da nada. Los efectos de estado de `git_checkout` (`-f`, `-b`, `--orphan`) siguen sin oráculo. Los otros avisos de `mcp-server-git` (CVE-2026-27735 y CVE-2025-68145) no están en la suite porque necesitan oráculos que no existen.
- **Entradas fuera de alcance.** Un manifiesto puede declarar con `out_of_scope = "<motivo>"` una entrada que el aviso nombra pero ningún oráculo ve: queda fuera de tp, fn y fp, y el bench la muestra por versión y en un contador `fuera de alcance: N` junto al `Global`. Hoy ninguna entrada de la suite lo usa.
- **Configuración de ejecución.** `mcp-server-git` y `meta-ads-mcp` solo son alcanzables con la tabla `[run]` de su manifiesto (`repo_path` fijado y un repositorio de fixture; `access_token` ficticio): ver «Configuración de ejecución del servidor».

## Inicio rápido

Requisitos: Python 3.12, [uv](https://docs.astral.sh/uv/) y Docker.

```bash
git clone https://github.com/acanellada/Lynceus.git
cd Lynceus
uv sync
docker build -t lynceus-sandbox:0.1 sandbox/
uv run lynceus scan benchmark/cases/ssrf-03-vulnerable --report informe.html
```

## Uso

### `lynceus scan`

Valida dinámicamente una carpeta con `server.py` (por ahora, el mismo formato que un caso del benchmark):

```bash
uv run lynceus scan ./mi-servidor-mcp
uv run lynceus scan ./mi-servidor-mcp --classes ssrf --classes path_traversal
uv run lynceus scan ./mi-servidor-mcp --json out.json --report out.html
```

### `lynceus build`

Construye la imagen de un servidor con sus propias dependencias. La resolución y la descarga se hacen en un contenedor aparte, con red; la imagen se construye después sin red, solo con paquetes precompilados y fijados por hash. Con `--resolve-date`, las dependencias se resuelven tal como estaban en esa fecha, para reproducir el entorno de un CVE:

```bash
uv run lynceus build ./mi-servidor --requirements requirements.txt --resolve-date 2025-03-22
uv run lynceus scan ./mi-servidor --image lynceus-target:<etiqueta> --entry main.py --pythonpath src
```

Requiere construir antes la imagen de resolución: `docker build -t lynceus-resolver:0.1 sandbox/resolver/`.

### `lynceus bench`

Ejecuta la validación dinámica sobre `benchmark/cases` y muestra la precisión y el recall por clase y globales:

```bash
uv run lynceus bench
uv run lynceus bench --classes command_injection
```

### Opciones

| Opción | Comandos | Descripción |
|---|---|---|
| `--classes` | `scan`, `bench` | Clase a incluir (repetible): `command_injection`, `path_traversal`, `ssrf`. Por defecto, las tres. |
| `--json` | `scan` | Ruta donde escribir el informe en JSON (con `schema_version`). |
| `--report` | `scan` | Ruta donde escribir el informe HTML autónomo, sin JavaScript ni recursos externos. |
| `--surfaces` | `scan`, `bench` | Superficies MCP a atacar, separadas por comas. `tools` y `prompts` (ataca los argumentos de cada prompt con `prompts/get`, con los mismos oráculos). Por defecto `tools,prompts`; `--surfaces tools` mantiene el comportamiento anterior. `resources` llegará después y, mientras tanto, se rechaza con un error. |
| `--plain` | `scan`, `bench` | Texto plano, sin colores ni emojis: estable para `grep` o CI. |
| `--fs-root` | `scan` | Límite de sistema de ficheros para path traversal, bajo `/tmp`. Por defecto, `/tmp/lynceus-root`, que también es el directorio personal del servidor en el sandbox. |
| `--entry` | `scan` | Fichero con el que arranca el servidor, relativo a la carpeta. Por defecto, `server.py`. |
| `--pythonpath` | `scan` | Carpeta (relativa, repetible) que se añade al `PYTHONPATH` del servidor. |
| `--image` | `scan` | Imagen creada con `lynceus build`, con las dependencias del servidor. |
| `--run-config` | `scan` | TOML con una tabla `[run]`: argumentos y variables de entorno ficticios del servidor, parámetros fijados (no se atacan) y fixtures bajo `/tmp` del sandbox. Ver «Configuración de ejecución del servidor». |

### Configuración de ejecución del servidor

Algunos servidores no arrancan sin un argumento (`--token`), una variable de entorno o un repositorio que exista, o solo llegan al código vulnerable con un valor concreto en un parámetro (`repo_path`, `access_token`). `--run-config` (y la tabla `[run]` de los manifiestos de `benchmark/real/`, o el bloque `run:` del `labels.yaml` de un caso) lo declara:

```toml
[run]
args = ["--fb-token", "DUMMY-fb-token"]        # argv del servidor
[run.env]
FB_APP_ID = "DUMMY-app-id"                      # entorno del servidor

[[run.fixed]]                                   # estos parámetros NO se atacan
tool = "git_diff"                               # obligatorio; "*" = todas las tools (explícito)
parameter = "repo_path"
value = "/tmp/lynceus-fixture/repo"

[[run.fixtures]]                                # preparación bajo /tmp del sandbox
kind = "git_repo"                               # dir | file | git_repo
path = "/tmp/lynceus-fixture/repo"
files = { "README.md" = "fixture" }
```

- **Los valores son siempre ficticios.** Si la clave se llama como un secreto (`token`, `secret`, `password`, `api_key`, `authorization`...), el valor debe empezar por `DUMMY`; además se rechaza cualquier valor que parezca una credencial real. Los valores son literales: no se expande ninguna variable ni se lee el entorno del anfitrión.
- **Un parámetro fijado no se prueba.** Aparece en la terminal, el HTML, el JSON (`run_config`) y el SARIF, y un `tool = "*"` se destaca con un aviso. «Sin hallazgos» no cubre esos parámetros; una entrada que no coincide con ninguna tool se señala.
- **El sandbox no cambia.** Los argumentos y el entorno llegan solo al servidor analizado, por el harness; las fixtures las crea el harness dentro del contenedor (`/tmp`, sin scripts, un repositorio git con un solo commit sin hooks). Sin `[run]`, el comando de Docker es idéntico al de siempre.
- En un manifiesto, `[versions.run]` sustituye al `[run]` entero para esa versión.

### Cobertura: parámetros sin ejercitar

«0 hallazgos» no siempre significa «probado». Si un servidor responde lo mismo a todo lo que se le envía porque algo se lo impide antes de mirar el valor (una puerta de autenticación, una dependencia que no está, la validación del otro parámetro), los intentos terminan sin evidencia y la carga nunca se procesa. Lynceus lo señala por parámetro (tool o prompt, parámetro) con un aviso de cobertura, que se marca cuando se cumple, para ese parámetro:

- **Respuesta idéntica.** Al menos 3 intentos con respuesta, todos con la misma respuesta una vez quitado de ella el valor de la carga y los tokens, rutas e IP de Lynceus: lo que devuelve no depende del valor atacado.
- **Y una de estas dos:** esa misma respuesta la comparten al menos 3 parámetros de al menos 2 tools del servidor (una puerta común), o la respuesta habla de autenticación o credenciales (para un servidor de una sola tool).

Una respuesta idéntica sola no basta: una guarda que rechaza todo (un servidor corregido) da lo mismo que una puerta, y no se distinguen por lo que devuelven. Medido sobre las dos suites, el criterio no marca ningún parámetro que sí se ejercitara.

- **Cómo se ve.** Un panel en la terminal (o líneas `AVISO:` con `--plain`), una sección en el informe HTML, `coverage.not_exercised` en el JSON (una lista por tool o prompt con `parameters`, `attempts`, `response` y `reasons`; vacía si no hay avisos) y una notificación `warning` con el descriptor `lynceus/not-exercised` en el SARIF.
- **Qué no es.** No es un hallazgo, no cambia el código de salida de `scan` ni la precisión y el recall del benchmark: es solo la señal de que «sin hallazgos» no cubre esos parámetros. Para llegar hasta ellos hay que darle al servidor lo que le falta (por ejemplo, un token ficticio con `[[run.fixed]]` o `--run-config`).
- **Límites.** El vocabulario de autenticación es limitado (inglés y español: «authentication», «unauthorized», «invalid token», «autenticación», «no autorizado», «credenciales»…); una puerta con otro texto u otro idioma solo la detecta la comparación entre tools. Un servidor corregido con tres o más tools que rechazan todo con el mismo mensaje se marcaría igual.

### Formato del informe: campo `surface`

Cada vulnerabilidad del JSON (`vulnerabilities[]`), cada resultado de vulnerabilidad del SARIF (`properties`) y cada llamada de `reproduction` indican en qué superficie MCP se confirmó con el campo `surface`:

- **`surface` ausente = tool.** Es el caso de siempre y la clave no aparece, así que los informes y las huellas SARIF de las tools no cambian.
- Valores posibles cuando está presente: `prompt` o `resource`.

`tool` sigue siendo el nombre de la tool, del prompt o del resource. En la terminal y en el HTML un prompt se muestra como `prompt:nombre`.

Si un listado del servidor (tools, prompts...) se corta por los topes de paginación (500 elementos, 20 páginas) o porque el servidor repite un cursor, lo que quedó fuera no se probó y el resultado puede ser parcial. Lynceus lo avisa en la terminal (`AVISO: Descubrimiento truncado en …`), en el HTML, en el JSON (`discovery_truncated`: lista de `{"surface", "reason"}`, vacía si no hubo truncado) y en el SARIF (`runs[0].invocations[0].toolExecutionNotifications`, nivel `warning`). Una tool y un prompt con el mismo nombre y parámetro son vulnerabilidades distintas: se agrupan por separado y tienen huellas SARIF distintas.

### Códigos de salida de `lynceus scan`

- `0`: validación completada, sin vulnerabilidades confirmadas.
- `1`: validación completada, con una o más vulnerabilidades confirmadas.
- `2`: error (argumentos o carpeta no válidos, o fallo del entorno de validación, por ejemplo, Docker no disponible).

El formato se desactiva solo si existe la variable `NO_COLOR` o si la salida no es una terminal interactiva (al redirigirla a un fichero o a una tubería).

## Cambios de comportamiento

- **`scan` y `bench` prueban prompts por defecto.** `--surfaces` vale ahora `tools,prompts`. Para volver al comportamiento anterior (solo tools) usa `--surfaces tools`; con ese valor la salida es la de antes. `DEFAULT_SURFACES` de la API de librería sigue siendo solo `tools`.
- **Un prompt vulnerable hace que `scan` salga con 1.** Un servidor con tools limpias y un prompt vulnerable salía antes con 0 y ahora sale con 1. Si tu pipeline depende de ese código, revisa los resultados nuevos o fija `--surfaces tools`.
- **Alertas nuevas, no cambiadas.** Un hallazgo de prompt lleva `surface: "prompt"` y una huella SARIF distinta de la de una tool: las alertas ya abiertas de tools no se cierran ni se duplican.
- **Más intentos.** Cada argumento de texto de cada prompt es un intento más; un servidor sin prompts no cuesta nada.
- **Parámetros de texto opcionales.** Se atacan también los parámetros de texto que el esquema de la tool declara como opcionales o de forma indirecta: `Optional[str]` / `str | None` (`anyOf` o `oneOf` con una rama `string`), `type: ["string", "null"]` y un `$ref` local que resuelve a texto. Antes solo se atacaban los de `type: "string"`, así que un `image_url: str | None = None` quedaba sin probar. Los `enum` y los arrays de cadenas siguen sin atacarse. Un servidor con muchos parámetros opcionales de texto genera más intentos (y tarda más) y puede revelar hallazgos que antes no veía; las dos suites del repositorio no cambian de resultado.
- **Inyección de argumentos que leen ficheros, y señuelo.** Cada parámetro de texto recibe tres intentos más en inyección de comandos (`--pathspec-from-file=<canario>`, `--files-from=<canario>` y `-T<canario>`; 15 pasan a 18), que se confirman por el contenido del canario en la respuesta. Los oráculos de lectura (esos y el de path traversal) exigen además que no aparezca el contenido del señuelo: un servidor que vuelca una carpeta ya no se confirma, y sus intentos salen inconclusos y visibles en el informe. Un servidor puede mostrar hallazgos nuevos de inyección de argumentos, y el señuelo, en path traversal, solo puede quitar confirmaciones (las convierte en inconclusas), nunca añadirlas.
- **Aviso de cobertura.** El informe incorpora un campo aditivo `coverage.not_exercised` (y una notificación `warning` en el SARIF) con los parámetros que no se ejercitaron; no cambia el código de salida ni las métricas.
- **Métricas del benchmark.** `lynceus bench` da 19 verdaderos positivos (16 con `--surfaces tools`) y `lynceus bench --suite real` da 8 con los valores por defecto (uno de ellos, el prompt `fetch`, solo con `prompts`).

## Integración con CI

`action.yml`, en la raíz de este repositorio, es una composite action reutilizable: otro proyecto puede invocarla sobre su propio servidor MCP sin instalar nada más que Docker. Ella misma instala uv, sincroniza las dependencias de Lynceus y construye el sandbox; solo hace falta pasarle la carpeta del servidor.

```yaml
name: Security scan
on: [push]
permissions:
  security-events: write
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: acanellada/Lynceus@<tag-o-sha>
        with:
          target: ./mi-servidor-mcp
          sarif-output: lynceus.sarif
      - uses: github/codeql-action/upload-sarif@33d7b85da1a04171e211befe2c739303b9a4c066 # v4.39.3
        if: always()
        with:
          sarif_file: lynceus.sarif
```

`.github/workflows/security.yml`, en este mismo repositorio, es un ejemplo funcionando: escanea un caso del benchmark con una vulnerabilidad conocida y sube el SARIF a la pestaña de Security.

**El servidor que pasas en `target` se ejecuta en el runner** que invoca la action, dentro del sandbox Docker de `lynceus scan` pero sin el aislamiento de red y host propio del runner. Úsala solo sobre servidores MCP propios o de confianza explícita.

## Seguridad del sandbox

El servidor analizado es código no confiable. Lynceus lo ejecuta siempre dentro de un contenedor con estas protecciones:

- Sin red (`--network none`), o en SSRF, una red Docker interna creada para cada caso y borrada al terminar. Antes de los intentos se comprueba que no hay salida TCP ni resolución DNS externa; si la hay, la validación se aborta.
- Sistema de ficheros de solo lectura, `/tmp` limitado a 16 MB y sin ejecución.
- Sin capacidades (`--cap-drop ALL`), `no-new-privileges` y usuario sin privilegios.
- Límites de procesos, memoria (sin swap) y CPU, y tiempo máximo por intento.
- El servidor y el harness montados en solo lectura; ningún puerto publicado hacia el host.
- Imagen base fijada por digest y dependencias fijadas con hash.
- Los informes tratan como no confiable todo texto que venga del servidor: se escapa en el HTML (que lleva además una política de seguridad de contenido sin scripts) y se limpia de secuencias de escape en la terminal.

El modelo de amenazas completo está en [`docs/threat-model.md`](docs/threat-model.md).

## Solución de problemas

- **Una validación se cortó** (intentos inconclusos con «sin progreso en N s», o un error «El harness no terminó…»): Lynceus guarda un diagnóstico del contenedor, ya saneado y acotado (estado de Docker, últimas líneas de log, procesos, recursos y desfase entre relojes), en `~/.cache/lynceus/diagnostics/` (o en `$LYNCEUS_CACHE_DIR/diagnostics/` si defines esa variable), con permisos 0600. La ruta exacta aparece en el detalle del intento inconcluso o en el mensaje del error.

## Limitaciones

- Las dependencias del servidor solo se instalan desde paquetes precompilados: un paquete que solo exista como código fuente no se puede usar.
- Solo se prueban parámetros de tipo texto y tres clases de vulnerabilidad.
- La inyección de argumentos que leen ficheros prueba tres opciones (`--pathspec-from-file=`, `--files-from=` y `-T`), pero el benchmark solo ejerce la primera (`cmdi-07` y `mcp-server-git`): `--files-from=` y `-T` no tienen un caso propio; están cubiertas por tests y por una prueba de `tar` en el sandbox.
- Path traversal se evalúa respecto a un límite declarado: si el servidor usa otro límite que no sea su directorio personal, hay que indicarlo con `--fs-root`.
- En inyección de comandos y path traversal, el oráculo corre en el mismo contenedor que el servidor: un servidor malicioso podría fingir un positivo (nunca ocultar uno real). En SSRF, el oráculo es externo.
- Un servidor que bloquea las IP privadas bloquea también al receptor de SSRF, aunque su validación tenga un agujero.

## Hoja de ruta

Hecho:

- v0.2.0: oráculo de escritura para path traversal, salida SARIF, GitHub Action y ataque a prompts.
- v0.3.0: configuración de ejecución del servidor (`--run-config`), ataque a los parámetros de texto opcionales, inyección de argumentos que leen ficheros con señuelo contra los volcados, entradas `out_of_scope` y dos servidores reales nuevos (`mcp-server-git`, CVE-2025-68144, y `meta-ads-mcp`, CVE-2026-54549).

Pendiente:

- Atacar `resources` (hoy `--surfaces resources` se rechaza con un error).
- Los oráculos que faltan para CVE-2026-27735 (path traversal en `git_add`, que solo mete ficheros en el índice) y CVE-2025-68145 (`repo_path` fuera de `--repository`, que necesita un repositorio git canario), y para los efectos de estado de `git_checkout` (`-f`, `-b`, `--orphan`).
- Ampliar la suite real con más casos que tengan versión vulnerable y corregida.
- Un lote de casos nuevo, no usado durante el desarrollo, para una medida independiente.
- Distribución como skill para agentes de código, cuando haya una versión estable.

El detalle está en [`docs/roadmap.md`](docs/roadmap.md).

## Documentación

- [`docs/landscape.md`](docs/landscape.md): herramientas existentes, líneas base (Bandit, Semgrep y CodeQL), datos de CVE y resultados.
- [`docs/threat-model.md`](docs/threat-model.md): modelo de amenazas, incluido el del propio sandbox.
- [`docs/roadmap.md`](docs/roadmap.md): hoja de ruta.
- [`benchmark/README.md`](benchmark/README.md): formato y criterios de etiquetado del benchmark.

## Uso responsable

Utiliza Lynceus solo contra servidores propios o con autorización expresa. Los casos del benchmark son vulnerables a propósito: no los expongas a una red ni los ejecutes fuera del sandbox.

## Licencia

[Apache-2.0](LICENSE).
