"""Pinned offline MiniLM mean pooling and pair scoring. No truncation."""
from pathlib import Path
import numpy as np
import onnxruntime as ort
from tokenizers import Tokenizer
from langchain_core.embeddings import Embeddings

from app.guardrails.local import _verified

MODELS = (
    ("sentence-transformers/all-MiniLM-L6-v2", "1110a243fdf4706b3f48f1d95db1a4f5529b4d41",
     "be50c3628f2bf5bb5e3a7f17b1f74611b2561a3a27eeab05e5aa30f411572037",
     "6fd5d72fe4589f189f8ebc006442dbb529bb7ce38f8082112682524616046452"),
    ("cross-encoder/ms-marco-MiniLM-L6-v2", "233902d25c440f23af6f7d6e94d2946bac0bee0a",
     "d241a60d5e8f04cc1b2b3e9ef7a4921b27bf526d9f6050ab90f9267a1f9e5c66",
     "5d3e70fd0c9ff14b9b5169a51e957b7a9c74897afd0a35ce4bd318150c1d4d4a"),
)


class MiniLM(Embeddings):
    size = 384
    revision = MODELS[0][1]

    def __init__(self, cache: Path):
        options = ort.SessionOptions()
        options.intra_op_num_threads = 2
        options.inter_op_num_threads = 1
        self.models = []
        for _, _, tok, model in MODELS:
            encoder = Tokenizer.from_buffer(_verified(cache / (tok + ".json"), tok, 2_000_000))
            encoder.no_padding()
            encoder.no_truncation()
            session = ort.InferenceSession(_verified(cache / (model + ".onnx"), model, 100_000_000),
                                           sess_options=options, providers=["CPUExecutionProvider"])
            self.models.append((encoder, session))

    def offsets(self, text: str):
        return self.models[0][0].encode(text, add_special_tokens=False).offsets

    def _run(self, text, pair=None):
        encoder, session = self.models[int(pair is not None)]
        encoded = encoder.encode(text, pair)
        if not 2 < len(encoded.ids) <= (512 if pair else 256):
            raise ValueError("Model token limit")
        inputs = dict(input_ids=encoded.ids, attention_mask=encoded.attention_mask,
                      token_type_ids=encoded.type_ids)
        data = {i.name: np.asarray([inputs[i.name]], dtype=np.int64) for i in session.get_inputs()}
        result = session.run(None, data)[0]
        if not np.isfinite(result).all():
            raise ValueError("Invalid inference")
        return result

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        return [self.embed_query(text) for text in texts]

    def embed_query(self, text: str) -> list[float]:
        # One unpadded sequence, so every token participates in the mean.
        vector = self._run(text)[0].mean(axis=0)
        norm = np.linalg.norm(vector)
        if vector.shape != (self.size,) or not norm:
            raise ValueError("Invalid embedding")
        return (vector / norm).tolist()

    def rank(self, query: str, text: str) -> float:
        return float(self._run(query, text).item())
