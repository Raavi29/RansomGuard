"""Local language model access (Ollama) plus an offline stand-in.

Plain words
-----------
All AI runs on the host, offline: no evidence goes to a cloud service
(Bedrock/SageMaker stay parked). Two backends:

* ``ollama``  a model served by Ollama on the host (http://127.0.0.1:11434),
              temperature 0 and a fixed seed, so runs can be repeated;
* ``mock``    no model at all: deterministic code that writes from the
              facts. Used by the tests and when no model is installed. It is
              the "perfect writer" reference, not a result to report.

Ollama's chat API (``POST /api/chat`` with ``model``, ``messages``,
``stream: false``, ``options``) is used as documented by Ollama; check the
model name and version in the lab and record them in the run manifest.
"""

from __future__ import annotations

import hashlib
import json
import urllib.request


class LLM:
    name = "base"

    def chat(self, system: str, user: str) -> str:  # pragma: no cover - interface
        raise NotImplementedError

    def info(self) -> dict:
        return {"backend": self.name}


class OllamaLLM(LLM):
    name = "ollama"

    def __init__(self, model: str, url: str = "http://127.0.0.1:11434", seed: int = 42, timeout: float = 300):
        self.model, self.url, self.seed, self.timeout = model, url.rstrip("/"), seed, timeout

    def chat(self, system: str, user: str) -> str:
        body = {"model": self.model, "stream": False, "options": {"temperature": 0, "seed": self.seed},
                "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}
        req = urllib.request.Request(self.url + "/api/chat", data=json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=self.timeout) as r:
            return json.loads(r.read())["message"]["content"]

    def info(self) -> dict:
        return {"backend": self.name, "model": self.model, "seed": self.seed, "temperature": 0}


class MockLLM(LLM):
    """Writes one sentence per fact and cites it; answers checker questions by code."""

    name = "mock"

    def chat(self, system: str, user: str) -> str:
        if "TASK: CHECK" in user:  # no model: fall back to the lexical rule
            from ransomguard.ai.report import lexical_support

            sent = user.split("SENTENCE:", 1)[1].split("FACTS:", 1)[0]
            facts = user.split("FACTS:", 1)[1]
            return "SUPPORTED" if lexical_support(sent, facts) >= 0.6 else "UNSUPPORTED"
        facts = json.loads(user.split("FACTS:", 1)[1].split("END FACTS", 1)[0])
        lines = ["# Incident report (draft, machine-written)", ""]
        for f in facts:
            text = f["text"]
            if f.get("untrusted"):
                text = text.replace("\n", " ")
            lines.append(f"- {text} [{f['id']}]")
        return "\n".join(lines) + "\n"

    def info(self) -> dict:
        return {"backend": self.name, "sha": hashlib.sha256(b"mock-v1").hexdigest()[:12]}


def make(backend: str, model: str | None = None) -> LLM:
    if backend == "mock":
        return MockLLM()
    if backend == "ollama":
        if not model:
            raise ValueError("--model is required for the ollama backend")
        return OllamaLLM(model)
    raise ValueError(f"unknown backend {backend}")
