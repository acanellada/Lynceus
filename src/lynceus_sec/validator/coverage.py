"""Parámetros que no se llegaron a ejercitar: la señal para que «sin hallazgos» no
se lea como «probado».

Un servidor puede responder lo mismo a todo lo que se le envía porque algo se lo
impide antes de mirar el valor: una puerta de autenticación («Authentication
Required»), una dependencia que no está (la API externa a la que no hay red), una
validación del otro parámetro que rechaza la llamada. Los intentos terminan
`not_confirmed`, y el informe dice «0 hallazgos» sin que la carga se haya
procesado.

Criterio, por parámetro (tool o prompt, parámetro) y a partir del resumen de
respuesta que el harness devuelve por intento (`response`: digest de la respuesta
normalizada, sin el valor de la carga ni los tokens de Lynceus):

- **P1.** Al menos `MIN_ATTEMPTS` intentos con respuesta y todos con la misma
  respuesta normalizada: lo que se devuelve no depende del valor atacado.
- **P2 (puerta común).** P1, y esa misma respuesta la comparten al menos
  `MIN_SHARED_UNITS` parámetros de al menos `MIN_SHARED_TOOLS` tools del servidor.
- **P3 (vocabulario de autenticación).** P1, y la respuesta menciona autenticación
  o credenciales. Cubre a un servidor de una sola tool, donde P2 no puede actuar.

Se marca un parámetro si cumple P2 o P3. P1 sola no sirve: una guarda que rechaza
todo (un servidor corregido) da una respuesta idéntica igual que una puerta, y no
se pueden distinguir por lo que devuelven. Con esos criterios, medidos sobre las
dos suites, no se marca ningún parámetro que se hubiera ejercitado.

Límites que conviene conocer:

- El **vocabulario de P3 es limitado** (inglés y español, ver `AUTH_VOCABULARY`):
  una puerta con otro texto o en otro idioma solo la detecta P2, y solo si varias
  tools comparten la respuesta.
- Un servidor corregido con tres o más tools que rechazan todo con el mismo
  mensaje se marcaría igual (no hay forma de distinguirlo de una puerta).
- Es una señal de cobertura, no un hallazgo ni un fallo: no cambia el código de
  salida, la precisión ni el recall.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass
from typing import Any

MIN_ATTEMPTS = 3
MIN_SHARED_UNITS = 3
MIN_SHARED_TOOLS = 2

# Vocabulario de P3. Limitado a propósito: inglés y español, y solo términos que
# hablan de autenticación o credenciales (no «access denied», que es lo que dice
# también una guarda de ruta que sí se ejerció).
AUTH_VOCABULARY = re.compile(
    r"authenticat|unauthori[sz]ed|not logged in|login required|log in to|"
    r"(?:invalid|missing|no|expired) (?:api[ _-]?)?(?:token|key)|api[ _-]?key|credentials|access token|\b40[13]\b|"
    r"no autorizad[oa]|autenticaci[oó]n|autenticar|credenciales|inicia(?:r)? sesi[oó]n|"
    r"(?:token|clave)(?: de acceso| de api)? (?:no v[aá]lid[oa]|inv[aá]lid[oa]|ausente|requerid[oa]|caducad[oa])|"
    r"se requiere (?:un )?(?:token|clave)|sin (?:token|credenciales)",
    re.IGNORECASE,
)

Unit = tuple[str | None, str, str]  # (surface, tool/prompt, parámetro)


@dataclass(frozen=True)
class Observation:
    """Lo que dejó un intento: el digest y la muestra de su respuesta normalizada."""

    digest: str
    sample: str
    error: bool
    confirmed: bool


SHOWN_CHARS = 160


def _shown(sample: str) -> str:
    return sample if len(sample) <= SHOWN_CHARS else sample[: SHOWN_CHARS - 1] + "…"


def observations(attempts: list[dict[str, Any]], results: list[dict[str, Any]]) -> dict[Unit, list[Observation]]:
    """Agrupa por (superficie, tool, parámetro) los intentos que dejaron respuesta."""
    by_id = {result["id"]: result for result in results}
    units: dict[Unit, list[Observation]] = defaultdict(list)
    for attempt in attempts:
        result = by_id.get(attempt["id"])
        response = result.get("response") if result else None
        if not response:
            continue
        units[(attempt.get("surface"), attempt["tool"], attempt["parameter"])].append(
            Observation(
                digest=str(response.get("digest", "")), sample=str(response.get("sample", "")),
                error=bool(response.get("error")), confirmed=result.get("status") == "confirmed",
            )
        )
    return units


def not_exercised(units: dict[Unit, list[Observation]]) -> list[dict[str, Any]]:
    """Los parámetros marcados (P2 o P3) de un servidor, agrupados por tool o
    prompt y ordenados. `units` son las observaciones de UN servidor."""
    same: dict[Unit, Observation] = {}
    for unit, obs in units.items():
        if len(obs) >= MIN_ATTEMPTS and len({o.digest for o in obs}) == 1 and not any(o.confirmed for o in obs):
            same[unit] = obs[0]

    groups: dict[str, set[Unit]] = defaultdict(set)
    for unit, first in same.items():
        groups[first.digest].add(unit)

    # Un aviso por (tool o prompt, respuesta): los parámetros de una misma tool que reciben
    # respuestas distintas (uno choca con la puerta de autenticación y otro con un fallo de
    # red, por ejemplo) salen en avisos separados, cada uno con SU respuesta y SU motivo.
    flagged: dict[tuple[str | None, str, str], dict[str, Any]] = {}
    for unit, first in same.items():
        shared = groups[first.digest]
        common_gate = len(shared) >= MIN_SHARED_UNITS and len({(s, t) for s, t, _ in shared}) >= MIN_SHARED_TOOLS
        auth = bool(AUTH_VOCABULARY.search(first.sample))
        if not (common_gate or auth):
            continue
        surface, tool, parameter = unit
        entry = flagged.setdefault(
            (surface, tool, first.digest),
            {
                **({"surface": surface} if surface else {}),
                "tool": tool, "parameters": [], "attempts": 0, "response": _shown(first.sample), "reasons": [],
            },
        )
        entry["parameters"].append(parameter)
        entry["attempts"] += len(units[unit])
        for reason, holds in (("shared_response", common_gate), ("auth_vocabulary", auth)):
            if holds and reason not in entry["reasons"]:
                entry["reasons"].append(reason)
    for entry in flagged.values():
        entry["parameters"].sort()
    return [flagged[key] for key in sorted(flagged, key=lambda k: (k[0] or "", k[1], -len(flagged[k]["parameters"]), k[2]))]
