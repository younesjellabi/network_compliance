"""
Parse IOS HTTP server directives using TextFSM.
"""

from __future__ import annotations

from pathlib import Path
from typing import Iterable, List, Tuple

import textfsm

from network_compliance.rules.http import normalize_command


class HttpServicesParser:
    """
    Translate raw configuration text into HTTP directive states.

    Each parsed record returns the normalized command and whether it was
    negated (``True`` indicates the command is disabled via ``no``).
    """

    def __init__(self, template_path: Path | None = None) -> None:
        if template_path is None:
            template_path = (
                Path(__file__).resolve().parent.parent
                / "templates"
                / "http_services.textfsm"
            )
        with template_path.open("r", encoding="utf-8") as handle:
            self._fsm = textfsm.TextFSM(handle)

    def parse(self, text: str) -> List[Tuple[str, bool]]:
        records = self._fsm.ParseText(text)
        parsed: List[Tuple[str, bool]] = []
        for negation, command in records:
            parsed.append(
                (
                    normalize_command(command),
                    bool(negation.strip()) if negation is not None else False,
                )
            )
        return parsed

    def parse_lines(self, lines: Iterable[str]) -> List[Tuple[str, bool]]:
        """
        Helper that accepts an iterable of lines to avoid joining large files.
        """
        text = "".join(lines)
        return self.parse(text)

