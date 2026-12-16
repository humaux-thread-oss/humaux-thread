import hashlib
import json
from pathlib import Path

import shadow


DATASET = Path(__file__).resolve().parent.parent / "REUSE-HOLDOUT"
MANIFEST_SHA256 = "d918df2d239007d5500df4e9f798c46d654b106f4fda484e94ad654b5a481ccc"
INPUTS = ("corpus.json", "tasks.json", "customer-oracle.json")


def read_frozen_inputs(directory):
    manifest = (directory / "SHA256SUMS").read_bytes()
    if hashlib.sha256(manifest).hexdigest() != MANIFEST_SHA256:
        raise ValueError("frozen holdout manifest SHA-256 mismatch")
    checksums = {name: digest for digest, name in (line.split() for line in manifest.decode().splitlines())}
    documents = []
    for name in INPUTS:
        raw = (directory / name).read_bytes()
        if hashlib.sha256(raw).hexdigest() != checksums[name]:
            raise ValueError(f"frozen holdout SHA-256 mismatch: {name}")
        documents.append(json.loads(raw))
    return documents, checksums


def adapt(corpus, tasks):
    projects = {
        key: project | {"serves": [
            (relation["revision"], relation["business"], relation["active"])
            for relation in project["serves"]
        ]}
        for key, project in corpus["projects"].items()
    }
    memories = {
        key: memory | {"sources": [
            (source["project"], source["revision"], source["active"])
            for source in memory["sources"]
        ]}
        for key, memory in corpus["memories"].items()
    }
    adapted_tasks = []
    for task in tasks:
        facts = task.get("facts", {})
        if facts.keys() & (task.keys() | {"channel"}):
            raise ValueError(f"task facts overlap reserved fields: {task['id']}")
        adapted_tasks.append(task | facts)
    return corpus | {"projects": projects, "memories": memories}, adapted_tasks


def main():
    (corpus, tasks, labels), checksums = read_frozen_inputs(DATASET)
    adapted_corpus, adapted_tasks = adapt(corpus, tasks)
    report = shadow.evaluate(adapted_corpus, adapted_tasks, {
        key: set(customers) for key, customers in labels.items()
    })
    report["sha256"] = checksums | {
        "SHA256SUMS": MANIFEST_SHA256,
        "holdout.py": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "shadow.py": hashlib.sha256(Path(shadow.__file__).read_bytes()).hexdigest(),
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))
    shadow.verify(report)


if __name__ == "__main__":
    main()
