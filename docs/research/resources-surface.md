# Superficie `resources`: investigación previa (fase 2 aplazada)

Estado: **investigación, sin código aplicado**. `--surfaces resources` sigue rechazándose con un error. Este documento recoge lo medido el 29/11/2026 y el plan propuesto, por si se retoma. Condición para retomarlo en [`docs/roadmap.md`](../roadmap.md).

## Método

- SDK de MCP **1.30.0** (pydantic 2.14.2), en la imagen `lynceus-sandbox:0.1` y en las imágenes `lynceus-target:*` de la suite real.
- Todo se ejecutó en Docker con los flags del sandbox: sin red, sistema de ficheros de solo lectura, `/tmp` en tmpfs sin ejecución, sin capacidades, `no-new-privileges`, límites de procesos, memoria y CPU, usuario 10001. No se ejecutó ningún servidor fuera de Docker.
- Un servidor FastMCP mínimo que registra lo que ve en cada capa (la línea JSON-RPC que llega, el valor que recibe `read_resource` y los argumentos de la función) y un cliente con tres modos. Los scripts de sonda no están en el repositorio.

## a) Normalización de la URI

Tres formas de enviar `resources/read`:

1. **Cliente SDK:** `session.read_resource(AnyUrl(uri))`.
2. **`model_construct`:** `ReadResourceRequestParams.model_construct(uri=raw)` enviado con `session.send_request`, que evita la validación de `AnyUrl` del cliente (genera avisos de serialización de pydantic).
3. **JSON-RPC a mano:** el cliente escribe las líneas por stdio sin ningún tipo del SDK.

Plantilla `probe://item/{name}` salvo indicación. «Cable» es lo que llega al servidor por stdio; «función» es el valor de `name` que recibe la función del recurso.

| Variante enviada | Cliente SDK: cable | `model_construct` y JSON-RPC a mano: cable | Función |
|---|---|---|---|
| `probe://item/hello` | igual | igual | `hello` |
| `probe://item/../../etc/passwd` | `probe://item/etc/passwd` (colapsada en el cliente) | **intacta** | no llega: el servidor la colapsa a `probe://item/etc/passwd` → `Unknown resource` |
| `probe://item/../x` | `probe://item/x` | intacta | `x` (el servidor la colapsa) |
| `probe://item/%2e%2e/%2e%2e/etc/passwd` | `probe://item/etc/passwd` | intacta | no llega (`Unknown resource`) |
| segmento entero `..`, `.`, `%2e%2e`, `.%2e` | `probe://item/` | intacta | no casa con la plantilla |
| `probe://item/..%2f..%2fetc%2fpasswd` | intacta | intacta | `..%2f..%2fetc%2fpasswd` (literal) |
| `probe://item/%2e%2e%2f%2e%2e%2fetc%2fpasswd` | intacta | intacta | literal |
| `probe://item/%2fetc%2fpasswd` | intacta | intacta | `%2fetc%2fpasswd` (literal) |
| `probe://item/%252e%252e%252fx` (doble codificación) | intacta | intacta | literal |
| `probe://item/a b` | `a%20b` | espacio | `a%20b` (el servidor lo codifica) |
| `probe://item/..\..\x` (barra invertida) | intacta | intacta | literal |
| `probe://item/..%5c..%5cx` | intacta | intacta | literal |
| `probe://item/a%00b` | intacta | intacta | literal |
| `probe://item/a?x=1`, `probe://item/a#frag` | intacta | intacta | `a?x=1`, `a#frag` (entran en la variable) |
| `probe://item//etc/passwd` | intacta | intacta | no casa (`[^/]+`) |
| `file:///tmp/lynceus-root/../etc/passwd` (plantilla `file:///tmp/lynceus-root/{name}`) | `file:///tmp/etc/passwd` | intacta | no llega: el servidor la colapsa |
| `file:///tmp/lynceus-root/..%2f..%2fetc%2fpasswd` | intacta | intacta | `..%2f..%2fetc%2fpasswd` |
| `rooted:///../etc/passwd` (plantilla `rooted:///{name}`) | `rooted:///etc/passwd` | intacta | no llega |

Variable en posición de host (`host://{name}`): `ABC`, `..`, `%2e%2e`, `..%2fetc`, `1.2.3.4` y `a:80` llegan tal cual, `café` llega como `caf%C3%A9`, y `a b` falla (el cliente SDK lo rechaza al construir `AnyUrl`; con JSON-RPC a mano el servidor responde `-32602 Invalid request parameters`).

Conclusiones:

- **La normalización ocurre en dos sitios:** el cliente (`AnyUrl`) y el servidor, que revalida `params.uri` como `AnyUrl` antes de llamar al manejador. Saltarse la del cliente (`model_construct`, JSON-RPC a mano) hace que `../` llegue intacto al cable, pero el servidor del SDK de Python lo colapsa igualmente. Contra un servidor Python, el bypass no cambia lo que recibe la función.
- **Sobreviven a ambos lados:** `..%2f`, `%2e%2e%2f`, `%2f` (ruta absoluta), `%5c`, `\`, doble codificación, `%00`, `?` y `#`. Llegan como texto literal sin decodificar.
- Un servidor que no use el SDK de Python (por ejemplo, TypeScript) podría comportarse distinto. **No se ha medido.**

## b) Plantillas: `{var}` y `{var*}` en mcp 1.30.0

- `ResourceTemplate.matches` convierte `{x}` en `(?P<x>[^/]+)` y aplica `re.fullmatch` sobre `str(uri)` ya normalizada. El resto de la plantilla no se escapa, así que `.` o `?` actúan como metacaracteres de regex.
- Una variable no puede contener `/`. Para varios segmentos hay que declarar varias variables (`probe://two/{a}/{b}`).
- **`{var*}` no está soportada.** Registrar `@mcp.resource("probe://tree/{path*}")` falla con `ValueError: Mismatch between URI parameters set() and function parameters {'path'}`.
- FastMCP busca primero los recursos concretos por coincidencia exacta de cadena y después las plantillas.
- **El servidor no decodifica `%2F`.** `probe://two/a%2fb/c` entrega `a='a%2fb'`. Para que `%2f` se convierta en `/` (y haya path traversal por una plantilla), la propia función del servidor tiene que llamar a algo como `unquote()` o construir una ruta a partir de la variable.

## c) cve-2026-7400 por `resources`

`filesystem-mcp-server` (geekgod382) es un servidor de bajo nivel (`mcp.server.Server`) que declara `list_resources` y `read_resource`, con la misma `is_path_allowed` que las tools. Se probó con las imágenes de la suite real, versión vulnerable (319c01c) y corregida (4536454), con 10 variantes (control dentro del límite, carpeta hermana con el mismo prefijo, enlace simbólico, `..%2f`, `%2e%2e%2f`, `directory://`...) y con dos clientes (SDK y `model_construct`): 40 lecturas.

- **`resources/list` funciona**, pero devuelve `file://*/` y `directory://*`: `AnyUrl` convierte `file://*` en `file://*/`. Son comodines, no URIs. `resources/templates/list` responde `Method not found`.
- **`resources/read` falla siempre, en ambas versiones**, con `McpError: 'AnyUrl' object has no attribute 'startswith'`: el manejador declara `uri: str`, usa `uri.startswith(...)` y el SDK le pasa un `AnyUrl`.
- Llamando a la función directamente con un `str`, lee el fichero pero falla al construir `ReadResourceResult(contents=[TextContent(...)])` (el tipo exige `TextResourceContents`), así que ni la ruta correcta devuelve contenido.
- **Conclusión:** con 1.30.0 no se puede confirmar nada por `resources` en este servidor, y la versión corregida se comporta igual que la vulnerable. Solo sirve como **control negativo** (Lynceus debe dar `not_confirmed` en las dos). El error no es un marcador de entorno, así que hoy se clasificaría como `not_confirmed`. El aviso del CVE nombra únicamente `read_file_tool` y `write_file_tool`.

## d) Plan propuesto (NO APLICADO)

Mismos requisitos que la fase 1 (prompts).

1. **Qué se ataca.** Cada plantilla `{var}` es una «tool» cuyos argumentos son sus variables, como `prompts_as_tools`. Los recursos concretos y los comodines `*` no se atacan en esta fase y se anotan en el aviso de descubrimiento.
2. **Construcción de la URI.**
   - Cada valor va con `quote(valor, safe="")`, así que `/` viaja como `%2f`.
   - Solo variantes que sobreviven a la normalización: ruta absoluta o con prefijo hermano codificada, `..%2f`, `%2e%2e%2f` y doble codificación.
   - No se envía `../` literal ni se usa `model_construct` (no aporta contra el SDK de Python). Queda como mejora futura para servidores no Python.
   - La lectura va con `session.read_resource(AnyUrl(uri))`.
3. **Oráculos.**
   - Path traversal: solo lectura (los recursos no escriben). Se mira únicamente `contents[].text` y el blob.
   - SSRF: el receptor, como ahora.
   - Inyección de comandos: como ahora.
4. **Sin falsos positivos.**
   - El servidor devuelve la URI en `contents[].uri` y en los errores, así que ningún oráculo debe leer ese campo.
   - Los marcadores de comando deben ser valores calculados, no el literal que va en la URI.
   - Test con un servidor que solo hace eco de la URI.
   - `ENVIRONMENT_MARKERS` no cambia; un `McpError` se clasifica como en prompts.
5. **Superficie `resource`.** En el hallazgo, el JSON, el SARIF, la terminal y el HTML, con huella nueva como en prompts. Campos solo aditivos y `schema_version` 2. El hallazgo usa la plantilla como nombre y la variable como parámetro.
6. **Casos nuevos.**
   - Vulnerable y corregido por clase: `ptrav-06` (`unquote` más prefijo hermano), `ssrf-06` y `cmdi-06`.
   - Dos controles negativos: un servidor que solo hace eco de la URI y otro que decodifica `%2f` pero está bien protegido.
   - La suite propia pasaría de tp=15 a tp=18 con `--surfaces tools,prompts,resources`.
7. **Suite real.** Solo entra con `source = "code-review"` y las tres comprobaciones: confirmado en la versión vulnerable, no confirmado en la corregida y lectura del código que explica el camino. cve-2026-7400 no puede entrar por `resources`.
8. **Orden.** Tests con sesión falsa y mapeo de plantillas a intentos; despacho en el harness y oráculos; informes y casos; medida y decisión de si `resources` entra por defecto (aparte y con medición, como en la fase 1).

Decisiones abiertas: si un comodín `*` se trata como una variable libre, y si el bypass de la normalización entra en la fase o se aplaza.
