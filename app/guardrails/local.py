"""Offline CPU inference. Model specifications come from trusted deployment code."""
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from threading import Lock

from app.guardrails.pipeline import Blocked, Pipeline, SECRET


@dataclass(frozen=True)
class DetectorSpec:
    model: Path
    model_sha256: str
    tokenizer: Path
    tokenizer_sha256: str
    labels: tuple[str, ...]
    safe_label: str
    threshold: float
    max_tokens: int


def _verified(path: Path, digest: str, limit: int) -> bytes:
    if not path.is_absolute() or path.is_symlink() or not path.is_file():
        raise ValueError("Expected a local regular file")
    size = path.stat().st_size
    if not 0 < size <= limit:
        raise ValueError("Invalid artifact size")
    with path.open("rb") as stream:
        data = stream.read(size + 1)
    if len(data) != size or sha256(data).hexdigest() != digest:
        raise ValueError("Unapproved artifact")
    return data


class LocalDetector:
    """Single-label softmax heads only. PII models produce one label per token."""

    def __init__(self, spec: DetectorSpec):
        import onnxruntime as ort
        from tokenizers import Tokenizer

        if (len(spec.labels) < 2 or len(set(spec.labels)) != len(spec.labels)
                or spec.safe_label not in spec.labels or not 0 < spec.threshold < 1
                or not 1 <= spec.max_tokens <= 4096):
            raise ValueError("Invalid label mapping, threshold or token budget")
        self.spec = spec
        self.safe = spec.labels.index(spec.safe_label)
        self.encoder = Tokenizer.from_buffer(_verified(spec.tokenizer, spec.tokenizer_sha256,
                                                       32 * 1024**2))
        self.encoder.no_padding()
        self.encoder.no_truncation()
        opts = ort.SessionOptions()
        opts.intra_op_num_threads = 1
        opts.inter_op_num_threads = 1
        opts.log_severity_level = 3
        self.session = ort.InferenceSession(_verified(spec.model, spec.model_sha256, 1024**3),
                                            sess_options=opts, providers=["CPUExecutionProvider"])
        self.inputs = {item.name for item in self.session.get_inputs()}
        if ("input_ids" not in self.inputs or
                self.inputs - {"input_ids", "attention_mask", "token_type_ids"} or
                "logits" not in {item.name for item in self.session.get_outputs()}):
            raise ValueError("Unsupported model contract")
        self.lock = Lock()

    def _scores(self, text: str, token_level: bool):
        import numpy as np

        if not 0 < len(text) <= 16384:
            raise Blocked()
        with self.lock:
            encoded = self.encoder.encode(text)
            size = len(encoded.ids)
            if not 0 < size <= self.spec.max_tokens or all(encoded.special_tokens_mask):
                raise Blocked()
            inputs = {"input_ids": encoded.ids, "attention_mask": encoded.attention_mask,
                      "token_type_ids": encoded.type_ids}
            feed = {key: np.asarray([inputs[key]], dtype=np.int64) for key in self.inputs}
            logits, = self.session.run(["logits"], feed)
        shape = (1, size, len(self.spec.labels)) if token_level else (1, len(self.spec.labels))
        if logits.shape != shape or not np.isfinite(logits).all():
            raise Blocked()
        values = logits.astype(np.float64)
        weights = np.exp(values-values.max(axis=-1,keepdims=True))
        unsafe = 1 - weights[...,self.safe]/weights.sum(axis=-1)
        if not np.isfinite(unsafe).all():
            raise Blocked()
        return encoded, unsafe[0]

    def _infer(self, text: str, token_level: bool):
        encoded, scores = self._scores(text, token_level)
        return encoded, scores >= self.spec.threshold

    def detect(self, text: str) -> bool:
        return bool(self._infer(text, False)[1])

    def redact(self, text: str) -> str:
        encoded, hits = self._infer(text, True)
        spans = []
        for (start,end), special, hit in zip(encoded.offsets, encoded.special_tokens_mask,
                                             hits, strict=True):
            if special:
                continue
            if not 0 <= start < end <= len(text):
                raise Blocked()
            if hit:
                # Protect entire words if a subword alone is flagged.
                while start and text[start-1].isalnum():
                    start -= 1
                while end < len(text) and text[end].isalnum():
                    end += 1
                spans.append((start,end))
        # Consecutive flagged tokens form one masked run. Preserve punctuation,
        # line breaks and every unflagged word between separate runs.
        parts, cursor = [], 0
        for start,end in sorted(spans):
            if start >= cursor:
                gap = text[cursor:start]
                if not parts or gap.strip(" \t"):
                    parts.extend((gap, "[REDACTED]"))
            cursor = max(cursor,end)
        return "".join(parts)+text[cursor:]


def local_pipeline(*, pii: DetectorSpec, injection: DetectorSpec, jailbreak: DetectorSpec,
                   toxicity: DetectorSpec) -> Pipeline:
    """Load all mandatory detectors before accepting any request."""
    return Pipeline(anonymize=LocalDetector(pii).redact,
                    secrets=lambda text: bool(SECRET.search(text)),
                    injection=LocalDetector(injection).detect,
                    jailbreak=LocalDetector(jailbreak).detect,
                    toxicity=LocalDetector(toxicity).detect)
