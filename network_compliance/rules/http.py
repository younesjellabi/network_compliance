"""
HTTP service compliance evaluation helpers.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Tuple


ParsedCommand = Tuple[str, bool]


def normalize_command(command: str) -> str:
    """Normalize whitespace and casing to allow easier comparisons."""
    return " ".join(command.strip().lower().split())


@dataclass(frozen=True)
class HttpEvaluation:
    http_server_enabled: bool
    http_active_none: bool | None
    https_secure_enabled: bool | None


def _summarize(parsed_commands: List[ParsedCommand]) -> HttpEvaluation:
    http_server_enabled = False
    http_active_none: bool | None = None
    https_secure_enabled: bool | None = None

    for command, negated in parsed_commands:
        if command == "ip http server":
            http_server_enabled = not negated
            continue

        if command.startswith("ip http active-session-modules"):
            if command in {
                "ip http active-session-modules none",
                "ip http active-session-modules non",
            }:
                http_active_none = not negated
            else:
                http_active_none = False
            continue

        if command.startswith("ip http secure-server"):
            https_secure_enabled = not negated
            continue

    return HttpEvaluation(
        http_server_enabled=http_server_enabled,
        http_active_none=http_active_none,
        https_secure_enabled=https_secure_enabled,
    )


def evaluate_http_services(parsed_commands: List[ParsedCommand]) -> dict:
    """
    Determine HTTP/HTTPS compliance status for a device.

    Rules:
      * If ``ip http server`` is enabled, the configuration must also include
        ``ip http active-session-modules none`` (or ``non``) to be HTTP compliant.
      * HTTPS must be explicitly disabled with ``no ip http secure-server`` to
        be HTTPS compliant. Any absence of this line or an enabled secure server
        makes the device non-compliant for HTTPS.
    """
    summary = _summarize(parsed_commands)

    http_missing: List[str] = []
    if summary.http_server_enabled:
        if summary.http_active_none is True:
            pass
        else:
            http_missing.append("ip http active-session-modules none")
    else:
        http_missing.append("ip http server")

    http_active_present = summary.http_active_none is True
    https_disabled = summary.https_secure_enabled is False

    https_missing: List[str] = []
    if summary.https_secure_enabled is False:
        pass
    else:
        https_missing.append("no ip http secure-server")

    http_compliant = len(http_missing) == 0
    https_compliant = len(https_missing) == 0
    overall_compliant = http_compliant and https_compliant

    return {
        "overall_compliant": overall_compliant,
        "http_compliant": http_compliant,
        "https_compliant": https_compliant,
        "http_missing": http_missing,
        "https_missing": https_missing,
        "http_server_enabled": summary.http_server_enabled,
        "http_active_session_none": http_active_present,
        "https_disabled": https_disabled,
    }
