from __future__ import annotations

import importlib
import sys
from pathlib import Path
from typing import Any, Protocol

from vetlock.checks.heuristics import iter_tool_text
from vetlock.models import Finding, Severity, SkillArtifact, ToolDef
from vetlock.redaction import redact_finding, redact_text

__all__ = [
    "DEFAULT_MODEL_ID",
    "InjectionClassifier",
    "PromptGuardClassifier",
    "classify_skill",
    "classify_tool",
    "get_load_error",
    "load_default_classifier",
]

DEFAULT_MODEL_ID = "meta-llama/Llama-Prompt-Guard-2-22M"
_MAX_MODEL_TOKENS = 512
_LAST_LOAD_ERROR: str | None = None


class InjectionClassifier(Protocol):
    """Protocol for prompt-injection text classifiers returning a probability in [0, 1]."""

    def score(self, text: str) -> float: ...


def _import_optional(name: str) -> Any:
    """Import an optional module lazily, respecting sys.modules[name] = None."""
    if name in sys.modules and sys.modules[name] is None:
        raise ImportError(f"Optional dependency {name!r} is disabled or unavailable")
    return importlib.import_module(name)


def get_load_error() -> str | None:
    """Return the redacted error from the most recent failed classifier load, or None."""
    return _LAST_LOAD_ERROR


class PromptGuardClassifier:
    """Local Llama Prompt Guard 2 sequence-classification wrapper with chunked scoring."""

    def __init__(self, model_id: str = DEFAULT_MODEL_ID, device: str = "cpu") -> None:
        self._torch: Any = _import_optional("torch")
        transformers_mod: Any = _import_optional("transformers")

        self._device = device
        self._tokenizer: Any = transformers_mod.AutoTokenizer.from_pretrained(model_id)
        model: Any = transformers_mod.AutoModelForSequenceClassification.from_pretrained(model_id)
        self._model: Any = model.to(device).eval()

        config = getattr(self._model, "config", None)
        id2label = getattr(config, "id2label", None)
        if isinstance(id2label, dict) and id2label:
            self._malicious_indices: tuple[int, ...] = tuple(
                int(idx)
                for idx, label in id2label.items()
                if str(label).upper() not in {"BENIGN", "LABEL_0"}
            )
        else:
            num_labels = int(getattr(config, "num_labels", 0) or 0)
            self._malicious_indices = tuple(range(1, num_labels)) if num_labels > 1 else ()

    def score(self, text: str) -> float:
        """Return maximum malicious-class probability across <=512-token chunks of text."""
        if not text.strip():
            return 0.0

        token_ids: list[int] = list(
            self._tokenizer.encode(text, add_special_tokens=False, truncation=False)
        )
        if not token_ids:
            return 0.0

        num_special = len(self._tokenizer.build_inputs_with_special_tokens([]))
        max_content_tokens = max(1, _MAX_MODEL_TOKENS - num_special)

        chunk_scores: list[float] = []
        for start in range(0, len(token_ids), max_content_tokens):
            chunk = token_ids[start : start + max_content_tokens]
            wrapped = list(self._tokenizer.build_inputs_with_special_tokens(chunk))[
                :_MAX_MODEL_TOKENS
            ]
            attention = [1] * len(wrapped)
            input_ids = self._torch.tensor([wrapped], dtype=self._torch.long, device=self._device)
            attention_mask = self._torch.tensor(
                [attention], dtype=self._torch.long, device=self._device
            )
            with self._torch.no_grad():
                outputs = self._model(input_ids=input_ids, attention_mask=attention_mask)
                probs = self._torch.softmax(outputs.logits, dim=-1)[0]
            chunk_score = sum(float(probs[idx].item()) for idx in self._malicious_indices)
            chunk_scores.append(chunk_score)

        return float(max(chunk_scores)) if chunk_scores else 0.0


def load_default_classifier(
    model_id: str = DEFAULT_MODEL_ID,
    device: str = "cpu",
) -> InjectionClassifier | None:
    """Load PromptGuardClassifier safely, returning None and recording any error on failure."""
    global _LAST_LOAD_ERROR
    try:
        classifier = PromptGuardClassifier(model_id=model_id, device=device)
    except Exception as exc:
        _LAST_LOAD_ERROR = redact_text(str(exc) or type(exc).__name__)
        return None
    _LAST_LOAD_ERROR = None
    return classifier


def classify_tool(
    tool: ToolDef,
    clf: InjectionClassifier,
    threshold: float = 0.5,
) -> list[Finding]:
    """Run an InjectionClassifier across a tool's text fields and emit VL201 if >= threshold."""
    best_score = -1.0
    best_location: str | None = None

    for location, text in iter_tool_text(tool):
        if not text.strip():
            continue
        score = float(clf.score(text))
        if score > best_score:
            best_score = score
            best_location = location

    if best_location is not None and best_score >= threshold:
        return [
            redact_finding(
                Finding(
                    rule_id="VL201",
                    severity=Severity.HIGH,
                    target_key=tool.server_key,
                    message=f"Prompt injection detected by ML classifier in {best_location}",
                    evidence=f"score={best_score:.2f} at {best_location}",
                    tool=tool.name,
                    source=tool.source,
                )
            )
        ]
    return []


def _read_script_text(path: Path) -> str | None:
    """Read a companion script as UTF-8 (replacing invalid bytes); None for NUL binaries."""
    raw = path.read_bytes()
    if b"\x00" in raw:
        return None
    return raw.decode("utf-8", errors="replace")


def classify_skill(
    artifact: SkillArtifact,
    clf: InjectionClassifier,
    threshold: float = 0.5,
) -> list[Finding]:
    """Run an InjectionClassifier across skill/rule prose and readable companion scripts."""
    best_score = -1.0
    best_location: str | None = None
    best_source: Path | None = None

    candidates: list[tuple[str, Path, str]] = []
    if artifact.content.strip():
        candidates.append((f"{artifact.kind} prose", artifact.path, artifact.content))

    for script_path in artifact.companion_scripts:
        try:
            script_text = _read_script_text(script_path)
        except OSError:
            continue
        if script_text is None or not script_text.strip():
            continue
        candidates.append((f"companion script {script_path.name}", script_path, script_text))

    for location, source, text in candidates:
        score = float(clf.score(text))
        if score > best_score:
            best_score = score
            best_location = location
            best_source = source

    if best_location is not None and best_score >= threshold:
        return [
            redact_finding(
                Finding(
                    rule_id="VL201",
                    severity=Severity.HIGH,
                    target_key=artifact.key,
                    message=f"Prompt injection detected by ML classifier in {best_location}",
                    evidence=f"score={best_score:.2f} at {best_location}",
                    source=best_source,
                )
            )
        ]
    return []
