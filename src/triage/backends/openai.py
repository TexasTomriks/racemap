"""OpenAI backend: chat completions via the OpenAI API. Requires OPENAI_API_KEY."""

from __future__ import annotations

import os
from typing import Optional

from src.triage.backends.base import TriageBackend


class OpenAIBackend(TriageBackend):
    name = "openai"

    def __init__(self, model: str = "gpt-4o-mini", timeout: int = 120) -> None:
        super().__init__(timeout)
        self.model = model

    @property
    def model_id(self) -> str:
        return f"openai:{self.model}"

    def is_available(self) -> bool:
        # Every failure path records last_error, for the same reason as the other
        # backends: the pipeline warning and the web UI's backend note are built from
        # it, and "openai unavailable" with no cause is not an answer.
        if not os.environ.get("OPENAI_API_KEY"):
            self.last_error = "OPENAI_API_KEY not set"
            return False
        try:
            import openai  # noqa: F401
        except Exception as exc:
            self.last_error = f"openai SDK not installed ({exc})"
            return False
        return True

    def _complete(self, system: str, user: str) -> Optional[str]:
        try:
            from openai import OpenAI
        except Exception as exc:
            self.last_error = f"openai SDK not installed ({exc})"
            return None
        try:
            client = OpenAI(api_key=os.environ["OPENAI_API_KEY"], timeout=self.timeout)
            resp = client.chat.completions.create(
                model=self.model,
                temperature=0.0,
                response_format={"type": "json_object"},
                messages=[
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
            )
            return resp.choices[0].message.content
        except Exception as exc:
            self.last_error = f"{type(exc).__name__}: {exc}"
            return None
