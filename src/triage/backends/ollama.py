"""Ollama backend: local, private LLM via the Ollama HTTP API. Default backend."""

from __future__ import annotations

import os
from typing import Optional

from src.triage.backends.base import TriageBackend

try:  # optional dependency
    import requests
except Exception:  # pragma: no cover
    requests = None  # type: ignore


class OllamaBackend(TriageBackend):
    name = "ollama"

    def __init__(
        self,
        model: str = "llama3.2",
        host: str = "http://localhost:11434",
        timeout: int = 120,
    ) -> None:
        super().__init__(timeout)
        self.model = model
        self.host = host.rstrip("/")
        self._up: Optional[bool] = None

    @property
    def model_id(self) -> str:
        return f"ollama:{self.model}"

    def is_available(self) -> bool:
        """Whether an Ollama server is actually reachable, not merely whether the
        HTTP client is importable.

        The pipeline calls this once per candidate, and answering it from the import
        alone sent one refused HTTP request per candidate, each with urllib3's retry
        backoff: a 23-candidate tree that scans in under a second took 94 seconds with
        no server listening. It also costs every other engine, because AUTO_CHAIN tries
        ollama first. The probe result is cached on the instance, and the pipeline
        builds a fresh instance per run, so a server started later is still picked up
        by the next scan.
        """
        if requests is None:
            self.last_error = "the requests package is not installed"
            return False
        if self._up is None:
            self._up = self._probe()
        return self._up

    def _probe(self) -> bool:
        """One short request through the SAME client this backend uses for real work.

        Deliberately not a raw socket probe: this module's tests mock `requests` in
        order to exercise the backend without a server, and a socket would bypass the
        mock, reach the real network, and report the backend unusable -- a check that
        reads through a different channel than the work it is checking is not a check.
        Probing through `requests` keeps both on one path.
        """
        try:
            resp = requests.get(f"{self.host}/api/tags", timeout=0.5)
        except Exception as exc:                      # noqa: BLE001
            self.last_error = (f"no Ollama server reachable at {self.host} "
                               f"({type(exc).__name__}); start one with 'ollama serve'")
            return False
        # A reachable server still cannot answer for a model it has not pulled, and that
        # failure would otherwise arrive once per candidate as a raw API error. The tag
        # list comes back in this same request, so read it here. If it cannot be read as
        # a list of names -- a mocked client, or a payload shape we do not know -- do not
        # block on it: refusing on an unrecognised response would be worse than trying.
        try:
            names = [m.get("name", "") for m in (resp.json().get("models") or [])]
            names = [n for n in names if isinstance(n, str) and n]
        except Exception:                             # noqa: BLE001
            names = []
        if names and not any(n == self.model or n.startswith(f"{self.model}:")
                             for n in names):
            self.last_error = (f"Ollama is reachable at {self.host} but model "
                               f"'{self.model}' is not pulled; available: "
                               f"{', '.join(sorted(names))}. Set RACEMAP_OLLAMA_MODEL "
                               f"or pass --ollama-model.")
            return False
        return True

    def _complete(self, system: str, user: str) -> Optional[str]:
        if requests is None:
            return None
        try:
            resp = requests.post(
                f"{self.host}/api/chat",
                json={
                    "model": self.model,
                    "messages": [
                        {"role": "system", "content": system},
                        {"role": "user", "content": user},
                    ],
                    "stream": False,
                    "format": "json",
                    "options": {"temperature": 0.0},
                },
                timeout=self.timeout,
            )
            resp.raise_for_status()
            payload = resp.json()
            content = payload.get("message", {}).get("content")
            # Debug: surface the raw model response before JSON parsing.
            if os.environ.get("RACEMAP_DEBUG"):
                print(f"[ollama] raw response: {content!r}")
            if content is None:
                self.last_error = f"ollama response had no message.content: {payload!r}"
            return content
        except Exception as exc:
            self.last_error = f"{type(exc).__name__}: {exc}"
            return None
