"""Pinned public checkpoints and CPU-only ONNX execution for the short-query experiment."""
from dataclasses import dataclass
from pathlib import Path

import numpy as np


@dataclass(frozen=True)
class Model:
    repo: str
    revision: str
    licence: str
    dim: int
    pad: int
    pool: str
    graph: str
    fp32: str | None


MODELS = {
    "e5": Model("Xenova/multilingual-e5-small", "761b726dd34fb83930e26aab4e9ac3899aa1fa78",
                "mit", 384, 0, "mean", "model_int8.onnx", "model.onnx"),
    "bge": Model("Xenova/bge-m3", "4de13258303883538bd53b696b452bf8099f0858",
                 "mit", 1024, 1, "cls", "model_int8.onnx", "model.onnx"),
    "granite": Model("ibm-granite/granite-embedding-97m-multilingual-r2", "835ad14087e140460703cf0fae09f97d469d65c2",
                     "apache-2.0", 384, 50283, "cls", "model_quint8_avx2.onnx", "model.onnx"),
    "hindsight": Model("hindsight-ai/hs-embed-1", "3164caa4db95a03faac8a327f914f7c8f42d2f98",
                       "mit", 384, 0, "mean", "model.onnx", None),
    "bekko": Model("hotchpotch/bekko-embedding-v1-a8m", "c721113d59a1d91b447450324f51c4b3332c924a",
                   "mit", 384, 0, "mean", "model.onnx", "model_fp32_not_recommended.onnx"),
    "static": Model("hotchpotch/bekko-static-embedding-v1", "c18167b8f244c1bc6de21ce9b710bac8a29c4615",
                    "mit", 512, 0, "static", "model_int8_dim512.onnx", None),
}


def verify_pin(name, pin):
    from huggingface_hub import HfApi

    api = HfApi()
    info = api.model_info(pin.repo, revision=pin.revision)
    licence = getattr(info.card_data, "license", None)
    if name == "e5" and licence is None:
        origin = "intfloat/multilingual-e5-small"
        origin_revision = "614241f622f53c4eeff9890bdc4f31cfecc418b3"
        primary = api.model_info(origin, revision=origin_revision)
        if f"base_model:quantized:{origin}" in info.tags and primary.sha == origin_revision:
            licence = getattr(primary.card_data, "license", None)
    if info.sha != pin.revision or licence != pin.licence:
        raise RuntimeError(f"{name}: model revision or licence mismatch")
    print(f"{name}: {pin.revision} licence={licence}", flush=True)


def prepare(name, dest, reference=False):
    from huggingface_hub import snapshot_download

    pin = MODELS[name]
    verify_pin(name, pin)
    files = ["tokenizer.json", "tokenizer_config.json", "config.json", "onnx/" + pin.graph + "*"]
    if reference:
        if pin.fp32:
            files.append("onnx/" + pin.fp32 + "*")
        else:
            files.append("model.safetensors")
    snapshot_download(pin.repo, revision=pin.revision, local_dir=dest, allow_patterns=files)
    for file in ("tokenizer.json", "onnx/" + pin.graph):
        if not (dest / file).is_file():
            raise RuntimeError("required pinned model file missing")


class Encoder:
    def __init__(self, name, dest, threads, precision="quant", max_length=512):
        import json

        import onnxruntime as ort
        from tokenizers import Tokenizer

        self.name = name
        self.pin = MODELS[name]
        self.tokenizer = Tokenizer.from_file(str(dest / "tokenizer.json"))
        self.tokenizer.enable_truncation(max_length=max_length)
        self.tokenizer.no_padding()
        config = dest / "config.json"
        pad_from_config = json.loads(config.read_text()).get("pad_token_id") if config.exists() else None
        self.pad = self.pin.pad if pad_from_config is None else pad_from_config
        graph = self.pin.graph if precision == "quant" else self.pin.fp32
        self.cpu_model = None
        self.table = None
        if graph is None and self.pin.pool == "static":
            from safetensors.numpy import load_file
            self.table = load_file(str(dest / "model.safetensors"))["embedding.weight"][:, :self.pin.dim].astype(np.float32)
        elif graph is None:
            import torch
            from transformers import AutoModel
            self.torch = torch
            torch.set_num_threads(threads)
            self.cpu_model = AutoModel.from_pretrained(str(dest), dtype=torch.float32, local_files_only=True).eval()
        else:
            options = ort.SessionOptions()
            options.intra_op_num_threads = threads
            options.inter_op_num_threads = 1
            options.log_severity_level = 4
            # These sessions share a four-vCPU runner with the other sessions.
            options.add_session_config_entry("session.intra_op.allow_spinning", "0")
            self.session = ort.InferenceSession(str(dest / "onnx" / graph), options, providers=["CPUExecutionProvider"])
            self.inputs = {item.name: item.type for item in self.session.get_inputs()}
            outputs = {item.name for item in self.session.get_outputs()}
            self.output = next((key for key in ("sentence_embedding", "last_hidden_state", "token_embeddings") if key in outputs), None)
            if self.output is None:
                raise RuntimeError("no named embedding output")

    def tokenize(self, texts, query):
        if self.name == "e5":
            role = "query: " if query else "passage: "
            texts = [role + text for text in texts]
        return [row.ids for row in self.tokenizer.encode_batch(texts, add_special_tokens=self.pin.pool != "static")]

    def vectors(self, rows):
        lengths = np.asarray([len(row) for row in rows])
        if not len(lengths) or lengths.min() == 0:
            raise ValueError("empty token input")
        if self.table is not None:
            result = np.stack([self.table[row].mean(axis=0) for row in rows])
        else:
            ids = np.full((len(rows), lengths.max()), self.pad, dtype=np.int64)
            for i, row in enumerate(rows):
                ids[i, :len(row)] = row
            mask = (np.arange(ids.shape[1]) < lengths[:, None]).astype(np.int64)
            if self.cpu_model is not None:
                with self.torch.inference_mode():
                    hidden = self.cpu_model(input_ids=self.torch.from_numpy(ids),
                                            attention_mask=self.torch.from_numpy(mask)).last_hidden_state.numpy()
            else:
                feed = {"input_ids": ids, "attention_mask": mask, "token_type_ids": np.zeros_like(ids),
                        "position_ids": np.broadcast_to(np.arange(ids.shape[1]), ids.shape)}
                dtypes = {"tensor(int64)": np.int64, "tensor(int32)": np.int32,
                          "tensor(float)": np.float32, "tensor(bool)": bool}
                hidden, = self.session.run([self.output], {k: feed[k].astype(dtypes[t], copy=False)
                                                           for k, t in self.inputs.items()})
            if hidden.ndim == 2:
                result = hidden
            elif self.pin.pool == "cls":
                result = hidden[:, 0]
            else:
                result = np.einsum("bsd,bs->bd", hidden.astype(np.float32), mask) / lengths[:, None]
        result = result.astype(np.float32)
        norm = np.linalg.norm(result, axis=1, keepdims=True)
        if result.shape != (len(rows), self.pin.dim) or not np.isfinite(norm).all() or (norm == 0).any():
            raise ValueError("invalid embedding")
        return result / norm


def encode_many(encoder, rows, batch=8):
    order = sorted(range(len(rows)), key=lambda i: len(rows[i]))
    out = np.empty((len(rows), encoder.pin.dim), dtype=np.float32)
    for start in range(0, len(rows), batch):
        indices = order[start:start + batch]
        out[indices] = encoder.vectors([rows[i] for i in indices])
    return out
