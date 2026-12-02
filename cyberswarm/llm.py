"""LLM decision layer (local Ollama only).

Each call sends the agent's system prompt + current situation and requires a JSON object that
matches the role's decision schema (Ollama structured outputs). The reply is validated; on
failure the model is told what was wrong and asked again (bounded). If it still fails, the
caller receives None and the agent performs no action this turn -- there is no scripted
fallback policy, so every action taken in a run was chosen by the LLM.

Every attempt (prompts, raw reply, latency, token counts, validation error) is written to the
run's decision log.
"""
from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Protocol

import ollama

from .config import LLMSection
from .netpolicy import NetPolicy


@dataclass
class DecisionOutcome:
    decision: Any
    attempts: int
    latency_s: float
    errors: List[str] = field(default_factory=list)


class Decider(Protocol):
    def decide(self, agent: str, iteration: int, system: str, user: str, schema: Dict[str, Any],
               validator: Callable[[Any], Any]) -> DecisionOutcome: ...


class JsonlWriter:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def write(self, record: Dict[str, Any]) -> None:
        line = json.dumps(record, ensure_ascii=False, default=str)
        with self._lock, open(self.path, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")


class OllamaDecider:
    def __init__(self, cfg: LLMSection, log: JsonlWriter, policy: NetPolicy):
        policy.check_url(cfg.host)  # LLM endpoint must be local
        self.cfg = cfg
        self.log = log
        self.client = ollama.Client(host=cfg.host, timeout=cfg.timeout_s)

    def _chat(self, messages: List[Dict[str, str]], schema: Dict[str, Any]) -> Dict[str, Any]:
        resp = self.client.chat(model=self.cfg.model, messages=messages, format=schema,
                                options={"temperature": self.cfg.temperature, "num_ctx": self.cfg.num_ctx})
        return {
            "content": resp.message.content or "",
            "eval_count": getattr(resp, "eval_count", None),
            "prompt_eval_count": getattr(resp, "prompt_eval_count", None),
            "total_duration_ns": getattr(resp, "total_duration", None),
        }

    def decide(self, agent: str, iteration: int, system: str, user: str, schema: Dict[str, Any],
               validator: Callable[[Any], Any]) -> DecisionOutcome:
        messages = [{"role": "system", "content": system}, {"role": "user", "content": user}]
        errors: List[str] = []
        t_start = time.time()
        for attempt in range(1, self.cfg.max_retries + 2):
            t0 = time.time()
            record: Dict[str, Any] = {"ts": round(t0, 3), "agent": agent, "iteration": iteration,
                                      "attempt": attempt, "model": self.cfg.model}
            if attempt == 1:
                record["system_prompt"] = system
            record["user_prompt"] = messages[-1]["content"]
            try:
                reply = self._chat(messages, schema)
            except Exception as exc:  # network/model errors are logged and retried
                record.update(error=f"llm_call_failed: {exc.__class__.__name__}: {exc}",
                              latency_s=round(time.time() - t0, 3))
                self.log.write(record)
                errors.append(record["error"])
                time.sleep(1.0)
                continue
            record.update(raw_response=reply["content"], latency_s=round(time.time() - t0, 3),
                          eval_count=reply["eval_count"], prompt_eval_count=reply["prompt_eval_count"])
            try:
                decision = validator(json.loads(reply["content"]))
                record["valid"] = True
                record["decision"] = decision.model_dump() if hasattr(decision, "model_dump") else decision
                self.log.write(record)
                return DecisionOutcome(decision, attempt, round(time.time() - t_start, 3), errors)
            except Exception as exc:  # invalid JSON or schema/argument validation failure
                err = f"{exc.__class__.__name__}: {str(exc)[:400]}"
                record.update(valid=False, error=err)
                self.log.write(record)
                errors.append(err)
                messages += [
                    {"role": "assistant", "content": reply["content"]},
                    {"role": "user", "content": f"Your reply was rejected: {err}\n"
                                                "Reply again with ONE corrected JSON object."},
                ]
        return DecisionOutcome(None, self.cfg.max_retries + 1, round(time.time() - t_start, 3), errors)
