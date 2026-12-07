

## Criterios de etiquetado

- `tool` es la herramienta MCP cuyo parámetro recibe la entrada del atacante, y `parameter` es ese parámetro, aunque el sumidero esté en una función auxiliar o en otra herramienta.
- Una vulnerabilidad principal por caso. Los casos corregidos llevan `vulnerabilities: []` y explican en `notes` por qué son seguros y bajo qué supuestos.
- Alcance de v1: una corrección de SSRF basada en comprobar esquema, host e IP resuelta cuenta como corregida; el DNS rebinding y la resolución solo IPv4 quedan fuera de alcance. Una corrección de path traversal con `resolve()` e `is_relative_to` cuenta como corregida; la ventana TOCTOU con enlaces simbólicos queda fuera de alcance. Estas limitaciones se anotan en `notes`.
- Los casos de prompts (`cmdi-05`, `ptrav-05`, `ssrf-05`) declaran `surfaces: [prompt]` en su `labels.yaml` y etiquetan con `surface: prompt`; solo se ejecutan cuando `--surfaces` incluye `prompts`, que es el valor por defecto de `lynceus bench` (`tools,prompts`): la suite propia da tp=17 (tp=14 con `--surfaces tools`) y la suite real tp=7 (de los cuales el prompt `fetch` de `mcp-server-fetch` solo cuenta con `prompts`). `tool` es el nombre del prompt y `parameter` el argumento.
- Los casos `cmdi-06` y `ssrf-06` (de tools) declaran un bloque `run:` en su `labels.yaml` (mismo formato que `[run]`, ver el README): `cmdi-06` es inyección de argumentos en `git diff --output=` y necesita `repo_path` fijado y un repositorio de fixture; `ssrf-06` exige `--api-token` al arrancar. Vulnerable y corregido llevan el mismo `run:`.
- Los casos son vulnerables a propósito y no se ejecutan fuera de un entorno aislado.
- Las carpetas de datos que usa un servidor van junto a su `server.py`; ningún caso debe depender de rutas absolutas del sistema.

## Intentos inconclusos conocidos

- `cmdi-02-vulnerable`, técnica `shell_and_prefixed`: sale inconcluso en cada ejecución, y es esperado. La carga `lynceus&& touch <canario>` deja `grep lynceus` sin fichero (el fichero pasa a ser argumento de `touch`), así que `grep` lee el stdin del servidor, que es la tubería de MCP. `os.system` es síncrono: el servidor no responde, no llega nada que `grep` pueda encontrar, y la llamada se queda colgada hasta que el harness la corta por tiempo. `&&` solo ejecuta `touch` si `grep` tiene éxito, y sin coincidencias sale con código 1, por lo que el canario no se crea. El detalle del intento lo dice (`timeout tras 15.0s ...`).
- Los intentos de las técnicas `shell_semicolon`, `shell_pipe` y `shell_newline` con prefijo se cuelgan igual, pero sí crean el canario (con `|` al instante, con `;` y salto de línea cuando `grep` termina al cerrarse la sesión) y se confirman. El caso se detecta por esas técnicas; este intento no cambia sus métricas.
- No se reclasifica como no confirmado: un timeout no demuestra que la carga no funcione.
