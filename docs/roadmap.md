# Hoja de ruta de Lynceus

Estado: actualizada para v0.3.0. Lo pendiente no tiene plazos; el orden no es un compromiso y se revisa tras las primeras conversaciones con desarrolladores de MCP.

## Objetivo

Validador de seguridad para servidores MCP que reporta solo los fallos de implementación que consigue reproducir, y los entrega de forma que un desarrollador pueda usarlos: reproducción, SARIF y test de regresión.

## Hecho (hasta v0.3.0)

- Confirmación dinámica de tres clases (inyección de comandos y argumentos, SSRF y path traversal) en un sandbox sin red ni credenciales del anfitrión, con canarios creados y comprobados por Lynceus.
- Benchmark propio con 5 variantes por clase, vulnerables y corregidas, y comparación con reglas taint de Semgrep.
- Suite real: servidores reales descritos en manifiestos, con avisos externos como verdad de referencia.
- Oráculo de escritura para path traversal.
- Salida SARIF 2.1.0 y GitHub Action reutilizable.
- Ataque a los prompts de los servidores MCP, además de a sus tools (`--surfaces tools,prompts` por defecto).
- Vigilante de inactividad y diagnóstico de validaciones cortadas.
- Configuración de ejecución del servidor (`[run]` en los manifiestos y en `labels.yaml`, y `scan --run-config`): argumentos y variables de entorno ficticios, parámetros fijados que no se atacan y fixtures bajo `/tmp` del sandbox.
- Ataque a los parámetros de texto opcionales (`Optional[str]`, uniones con texto, `$ref` a texto).
- Inyección de argumentos que leen ficheros (`--pathspec-from-file=`, `--files-from=`, `-T`), con un señuelo en los oráculos de lectura que convierte los volcados de ficheros en intentos inconclusos, y controles negativos en el benchmark.
- `out_of_scope` en los manifiestos reales, para lo que el aviso nombra y ningún oráculo ve.
- Dos servidores reales nuevos en la suite: `mcp-server-git` (CVE-2025-68144, incluido `git_checkout`, confirmado por lectura de ficheros) y `meta-ads-mcp` (CVE-2026-54549).

Criterio de calidad que se mantiene: en el benchmark, todo fallo reportado como validado tiene reproducción, y ningún caso corregido se reporta como validado.

## Pendiente

- Atacar `resources` (hoy `--surfaces resources` se rechaza con un error). Aplazado: la investigación y un plan sin aplicar están en [`docs/research/resources-surface.md`](research/resources-surface.md). Se retoma cuando se encuentre un servidor real con plantillas de resource que decodifiquen la variable o usen una ruta construida a partir de ella.
- Los oráculos que faltan para CVE-2026-27735 (path traversal en `git_add` de `mcp-server-git`: solo mete ficheros en el índice, no devuelve contenido) y CVE-2025-68145 (`repo_path` fuera de `--repository`: necesita un repositorio git canario fuera del límite), y para los efectos de estado de `git_checkout` (`-f`, `-b`, `--orphan`).
- Ampliar la suite real con más casos que tengan versión vulnerable y corregida.
- Un lote de casos nuevo, no usado durante el desarrollo, para una medida independiente.

## Ideas sin plazo

Hoy no se trabaja en ellas.

- Modo diferencial en pull requests.
- Del exploit al test de regresión.
- Formato de reglas abierto con etiquetas CWE.
- Autenticación, origen y autorización en servidores HTTP.
- Parche propuesto y validado repitiendo el ataque.
- Adaptador de TypeScript, si los datos lo justifican.

### Capa opcional de agentes

Solo después de tener una línea base sin LLM medida.

- Roles estrechos que proponen y no deciden: analista de código (fuentes y sumideros), generador de cargas y triaje con explicación.
- Pizarra compartida con hechos tipados; las solicitudes entre agentes son tipadas y las atienden servicios deterministas.
- Desactivada por defecto. Funciona con la clave o el modelo local del usuario.
- Puerta: se mantiene solo si mejora precisión o recall en el benchmark frente a la línea base y el coste por análisis es asumible.

### Distribución

- Empaquetar Lynceus como skill (formato SKILL.md) para que un agente de código lo use al desarrollar servidores MCP. Condición: versión estable, instalable y documentada, con las tres clases validadas dinámicamente.
- Canales a valorar entonces: el propio repositorio y marketplaces de skills (por ejemplo, Agensi). No listar antes de cumplir la condición.

## No objetivos

- Escaneo de metadatos y tool poisoning (ya cubiertos por otras herramientas).
- Proxy o firewall en ejecución.
- Informes firmados, hasta que exista demanda comprobada.

## Puertas de decisión

- Detector estático: si se añade, decidir entre reglas taint y un analizador propio. Hoy las reglas de Semgrep solo se usan como línea base de comparación.
- Tras las conversaciones con desarrolladores: si cambia el orden de lo pendiente.

## Preguntas abiertas

- Nivel mínimo de aislamiento del sandbox.
- Coste por análisis de la capa de agentes.
- Modelo de negocio: núcleo abierto con capa de pago, sin decidir.
