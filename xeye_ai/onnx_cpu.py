"""CPU-only model execution using verified local ONNX and tokenizer files."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import onnxruntime as ort
from tokenizers import Tokenizer


def unit(rows: np.ndarray) -> np.ndarray:
    """Normalize vectors for exact inner-product similarity."""
    norm = np.linalg.norm(rows, axis=-1, keepdims=True)
    return np.ascontiguousarray(rows / np.maximum(norm, 1e-12), dtype=np.float32)


class CpuModel:
    """Run a token model without network access or Python training libraries."""

    def __init__(self, model: Path, tokenizer: Path, length: int, threads: int = 2) -> None:
        options = ort.SessionOptions()
        options.intra_op_num_threads = threads
        options.inter_op_num_threads = 1
        self.session = ort.InferenceSession(str(model), sess_options=options, providers=["CPUExecutionProvider"])
        self.input_names = {item.name for item in self.session.get_inputs()}
        self.tokenizer = Tokenizer.from_file(str(tokenizer))
        self.tokenizer.enable_truncation(max_length=length)
        self.tokenizer.enable_padding(pad_id=self.tokenizer.token_to_id("[PAD]") or 0, pad_token="[PAD]")

    def batches(self, texts: list[str], batch_size: int = 16):
        """Return values and tokenizer offsets in small bounded batches."""
        for start in range(0, len(texts), batch_size):
            encodings = self.tokenizer.encode_batch(texts[start:start + batch_size])
            inputs = {
                "input_ids": np.asarray([item.ids for item in encodings], dtype=np.int64),
                "attention_mask": np.asarray([item.attention_mask for item in encodings], dtype=np.int64),
            }
            if "token_type_ids" in self.input_names:
                inputs["token_type_ids"] = np.asarray([item.type_ids for item in encodings], dtype=np.int64)
            values = self.session.run(None, inputs)[0]
            yield values, [item.offsets for item in encodings], inputs["attention_mask"]

    def encode(self, texts: list[str]) -> np.ndarray:
        """Produce unit-normalized MiniLM vectors from text."""
        if not texts:
            return np.empty((0, 384), dtype=np.float32)
        pooled = []
        for vectors, _, mask in self.batches(texts):
            if vectors.ndim == 3:
                vectors = (vectors * mask[:, :, None]).sum(axis=1) / np.maximum(mask.sum(axis=1)[:, None], 1)
            pooled.append(vectors)
        return unit(np.concatenate(pooled, axis=0))

    def ner(self, texts: list[str]):
        """Yield token offsets and softmax values for entity decoding."""
        for logits, offsets, _ in self.batches(texts):
            weighted = np.exp(logits - logits.max(axis=-1, keepdims=True))
            distribution = weighted / weighted.sum(axis=-1, keepdims=True)
            yield from zip(offsets, distribution)
