"""Pinned CPU encoder for the public native-seam fixture. Protocol stays on pipes."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys

from short_models import Encoder, MODELS, prepare

GRAPH = {
    "bekko": "96d8cc6199e96357b21b2fb12f6d7ffd2d4abc7b182fe94b5468fbd6dc819af7",
    "hindsight": "ad880bb19889113774d139ca02c20d4eeda936ebefb3e0d647492b20968ce432",
}
BEKKO_VOCAB_SHA256 = "8bd47075711f75a143d1b78e01a41cc65c1c591b00d3cfeffc23db07adce1392"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("prepare", "serve"))
    parser.add_argument("model", choices=GRAPH)
    parser.add_argument("dest", type=Path)
    a = parser.parse_args()
    pin = MODELS[a.model]
    if a.mode == "prepare":
        prepare(a.model, a.dest)
    graph = sha256((a.dest / "onnx" / pin.graph).read_bytes()).hexdigest()
    tokenizer = sha256((a.dest / "tokenizer.json").read_bytes()).hexdigest()
    assert graph == GRAPH[a.model] and (a.model != "bekko" or tokenizer == BEKKO_VOCAB_SHA256)
    if a.mode == "prepare":
        print(f"model_revision={pin.revision} graph_sha256={graph} tokenizer_sha256={tokenizer}")
        return
    enc = Encoder(a.model, a.dest, 1)
    for line in sys.stdin:
        item = json.loads(line)
        rows = enc.tokenize(item["text"], item["query"])
        vectors = enc.vectors(rows).tolist()
        print(json.dumps({"tokens": sum(map(len, rows)), "vectors": vectors}, allow_nan=False), flush=True)


if __name__ == "__main__":
    main()
