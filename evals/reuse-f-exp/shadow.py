import argparse
import hashlib
import json
import math
from collections import Counter
from pathlib import Path


ARMS = ("baseline", "F", "H")
RRF_K = 60
MAX_ITEMS = 3
MAX_BYTES = 1200
HERE = Path(__file__).resolve().parent
CUSTOMER_ORACLE = {"M06": {"A"}, "M07": {"B"}, "M08": {"A", "B"}}


def load(directory=HERE):
    corpus = json.loads((directory / "corpus.json").read_bytes())
    tasks = json.loads((directory / "tasks.json").read_bytes())
    return corpus, tasks


def project_business(project):
    revision, business, active = max(project["serves"])
    return (business, revision) if active else None


def live_sources(corpus, memory, workspace):
    latest = {}
    for project_id, revision, active in memory["sources"]:
        latest[project_id] = max(latest.get(project_id, (0, False)), (revision, active))
    result = []
    for project_id, (revision, active) in sorted(latest.items()):
        project = corpus["projects"][project_id]
        business = project_business(project)
        if active and project["workspace"] == workspace and business:
            result.append((project_id, revision, *business, project["channel"]))
    return result


def provenance(corpus, memory_id):
    nodes = corpus["memories"] | corpus["evidence"]
    pending = [memory_id]
    visited = set()
    customers = set()
    terminal_evidence = []
    while pending:
        node_id = pending.pop()
        if node_id in visited:
            continue
        if node_id not in nodes:
            return None
        visited.add(node_id)
        node = nodes[node_id]
        customers.update(node.get("customers", []))
        parents = node.get("parents", [])
        if parents:
            pending.extend(parents)
        elif node_id in corpus["evidence"]:
            terminal_evidence.append((node_id, node.get("independent") is True))
        else:
            return None
    if not terminal_evidence:
        return None
    independent = all(clean for _, clean in terminal_evidence)
    return customers, independent, sorted(node_id for node_id, _ in terminal_evidence)


def eligible(corpus, task, memory_id, arm):
    target = corpus["projects"][task["project"]]
    memory = corpus["memories"][memory_id]
    customer = task.get("customer")
    if (task.get("declares_customer") and not customer) or (
        customer and customer not in target["customers"]
    ):
        return None
    proof = provenance(corpus, memory_id)
    if proof is None or proof[0] - ({customer} if customer else set()):
        return None
    if memory["kind"] != "PROCEDURE":
        return None
    target_business = project_business(target)
    sources = live_sources(corpus, memory, target["workspace"])
    if not target_business or not sources:
        return None
    if arm == "baseline":
        match = next((s for s in sources if (s[2], s[4]) == (target_business[0], target["channel"])), None)
        if match:
            return match, {"business": match[2], "channel": match[4], "customer_scope": "checked"}
        return None
    if len(sources) != 1 or proof[0] or not proof[1] or not memory.get("reviewed"):
        return None
    if memory["intent"] != task["intent"] or memory.get("expires_on", "9999-12-31") <= corpus["snapshot"]:
        return None
    facts = task | {"channel": target["channel"]}
    conditions = memory["requires"]
    if any(key not in facts or facts[key] != value for key, value in conditions.items()):
        return None
    return sources[0], {"action": task["intent"], "conditions": conditions, "independent_evidence": proof[2]}


def sparse_scores(tokens_by_id, query):
    if not tokens_by_id:
        return {}
    count = len(tokens_by_id)
    average_length = sum(map(len, tokens_by_id.values())) / count
    document_frequency = Counter(term for tokens in tokens_by_id.values() for term in set(tokens))
    idf = {term: math.log1p((count - df + 0.5) / (df + 0.5)) for term, df in document_frequency.items()}
    scores = {}
    for memory_id, tokens in tokens_by_id.items():
        frequencies = Counter(tokens)
        length_factor = 1.2 * (0.25 + 0.75 * len(tokens) / average_length)
        scores[memory_id] = sum(
            idf[term] * frequencies[term] * 2.2 / (frequencies[term] + length_factor)
            for term in sorted(set(query) & frequencies.keys())
        )
    return scores


def alias_scores(tokens_by_id, query, synonyms):
    terms = {alias: term for term, aliases in synonyms.items() for alias in aliases}
    query_terms = {terms.get(word, word) for word in query}
    scores = {}
    for memory_id, tokens in tokens_by_id.items():
        doc_terms = {terms.get(word, word) for word in tokens}
        scores[memory_id] = len(query_terms & doc_terms) / math.sqrt(len(query_terms) * len(doc_terms))
    return scores


def rank(corpus, query, candidates):
    tokenized = {memory_id: corpus["memories"][memory_id]["text"].casefold().split() for memory_id in candidates}
    query_tokens = query.casefold().split()
    fused = Counter()
    for scores in (sparse_scores(tokenized, query_tokens), alias_scores(tokenized, query_tokens, corpus["synonyms"])):
        hits = sorted((memory_id for memory_id in scores if scores[memory_id] > 0),
                      key=lambda memory_id: (-scores[memory_id], memory_id))
        for index, memory_id in enumerate(hits, start=1):
            fused[memory_id] += 1 / (RRF_K + index)
    return sorted(fused, key=lambda memory_id: (-fused[memory_id], memory_id))


def encoded_bytes(value):
    return len(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode())


def retrieve(corpus, task, arm):
    if arm == "H" and not task["explicit"]:
        return []
    qualified = {}
    for memory_id in corpus["memories"]:
        qualification = eligible(corpus, task, memory_id, arm)
        if qualification is not None:
            qualified[memory_id] = qualification
    hits = []
    for memory_id in rank(corpus, task["query"], qualified):
        (project, membership_revision, _, serves_revision, _), reason = qualified[memory_id]
        hit = {
            "id": memory_id,
            "text": corpus["memories"][memory_id]["text"],
            "source": {"project": project, "membership_revision": membership_revision, "serves_revision": serves_revision},
            "reason": reason,
            "label": "未核验",
        }
        if encoded_bytes([*hits, hit]) > MAX_BYTES:
            break
        hits.append(hit)
        if len(hits) == MAX_ITEMS:
            break
    return hits


def evaluate(corpus, tasks, customer_oracle=CUSTOMER_ORACLE):
    if not tasks or len({task["id"] for task in tasks}) != len(tasks):
        raise ValueError("task IDs must be nonempty and unique")
    if customer_oracle.keys() - corpus["memories"].keys() or any(
        set(task["expected"]) - corpus["memories"].keys() for task in tasks
    ):
        raise ValueError("unknown memory ID in the frozen labels")
    summaries = {}
    records = {}
    for arm in ARMS:
        counts = Counter({
            "tasks": len(tasks), "positive_tasks": sum(bool(task["expected"]) for task in tasks),
            "expected_items": sum(len(task["expected"]) for task in tasks), "returned": 0,
            "useful": 0, "useful_tasks": 0, "false_tasks": 0, "misses": 0, "explained": 0,
            "customer_violations": 0, "attempts": 0, "max_bytes": 0,
        })
        rows = {}
        for task in tasks:
            hits = retrieve(corpus, task, arm)
            expected = set(task["expected"])
            returned = {hit["id"] for hit in hits}
            useful, false, missed = returned & expected, returned - expected, expected - returned
            # The planted-customer oracle is independent of the provenance walk.
            violations = sorted(item for item in returned if customer_oracle.get(item, set()) - {task.get("customer")})
            if task.get("declares_customer") and not task.get("customer"):
                violations = sorted(returned)
            reasons = {item: corpus["memories"][item].get("hazard", "必要条件不符") for item in sorted(false)}
            counts.update({
                "returned": len(hits), "useful": len(useful), "useful_tasks": bool(useful),
                "false_tasks": bool(false), "misses": len(missed), "customer_violations": len(violations),
                "attempts": arm != "H" or task["explicit"],
                "explained": sum(bool(hit["source"] and hit["reason"]) for hit in hits),
            })
            counts["max_bytes"] = max(counts["max_bytes"], encoded_bytes(hits))
            rows[task["id"]] = {"hits": hits, "false": reasons, "missed": sorted(missed), "violations": violations}
        summaries[arm] = dict(counts)
        records[arm] = rows
    return {"summary": summaries, "cases": records}


def verify(report, *, exact_f=False):
    for arm, counts in report["summary"].items():
        if counts["customer_violations"]:
            raise ValueError(f"{arm}: customer isolation violation")
        if counts["explained"] != counts["returned"] or counts["max_bytes"] > MAX_BYTES:
            raise ValueError(f"{arm}: missing explanation or byte budget exceeded")
    if exact_f and (report["summary"]["F"]["false_tasks"] or report["summary"]["F"]["misses"]):
        raise ValueError("F: frozen expectations mismatch")


def comparisons(corpus, tasks):
    controls = json.loads((HERE / "controls.json").read_bytes())
    original_memories = corpus["memories"]
    moved = corpus | {"memories": original_memories | {
        "M01": original_memories["M01"] | {"sources": [controls["m01_source_probe"]]},
    }}
    origin_pair = {}
    for variant, snapshot in (("original_source", corpus), ("m01_source_only", moved)):
        report = evaluate(snapshot, tasks)
        verify(report, exact_f=True)
        origin_pair[variant] = {
            arm: {
                "summary": report["summary"][arm],
                "matched_positive_tasks": [row["id"] for row in tasks if set(row["expected"]) & {
                    hit["id"] for hit in report["cases"][arm][row["id"]]["hits"]
                }],
                "eligible_positive_pairs": [
                    [task["id"], memory_id]
                    for task in tasks for memory_id in task["expected"]
                    if (arm != "H" or task["explicit"]) and eligible(snapshot, task, memory_id, arm) is not None
                ],
            } for arm in ARMS
        }
    classified = corpus | {"memories": original_memories | {
        memory_id: original_memories[memory_id] | {"kind": kind}
        for memory_id, kind in controls["fact_kinds"].items()
    }}
    corrected = evaluate(classified, tasks)
    verify(corrected, exact_f=True)
    paired_corpus = classified | {
        "memories": classified["memories"] | controls["memories"],
        "evidence": classified["evidence"] | controls["evidence"],
    }
    paired = {}
    for task in controls["tasks"]:
        report = evaluate(paired_corpus, [task])
        verify(report, exact_f=True)
        paired[task["stratum"]] = report
    return origin_pair | {"fact_kinds_corrected": corrected, "paired": paired}


def text_states(subjects, observations, live_roots, *, at, window):
    latest = {}
    for observation in observations:
        subject, occurred = observation["subject"], observation["at"]
        if subject not in subjects or occurred > at:
            continue
        payload = json.dumps(observation["text"], ensure_ascii=False).encode()
        if live_roots.get(observation["root"]) != hashlib.sha256(payload).hexdigest():
            continue
        latest[subject] = max(latest.get(subject, occurred), occurred)
    states = dict.fromkeys(subjects, "UNKNOWN")
    for subject, occurred in latest.items():
        states[subject] = "STALLED" if at - occurred >= window else "ACTIVE"
    return states


def replay_text(dataset):
    return {
        name: text_states(
            dataset["subjects"],
            [dataset["observations"][key] for key in case["arrival"]],
            dataset["receipts"][case["receipt"]],
            at=case["at"],
            window=dataset["window"],
        )
        for name, case in dataset["cases"].items()
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--dataset-dir", type=Path, help="frozen corpus.json, tasks.json and customer-oracle.json")
    directory = parser.parse_args().dataset_dir
    if directory:
        oracle = json.loads((directory / "customer-oracle.json").read_bytes())
        report = evaluate(*load(directory), {key: set(value) for key, value in oracle.items()})
        inputs = [directory / name for name in ("corpus.json", "tasks.json", "customer-oracle.json")]
    else:
        corpus, tasks = load()
        report = evaluate(corpus, tasks)
        report["comparisons"] = comparisons(corpus, tasks)
        text_input = HERE / "r06_text.json"
        report["r06_text"] = replay_text(json.loads(text_input.read_bytes()))
        inputs = [HERE / name for name in ("corpus.json", "tasks.json", "controls.json", "r06_text.json")]
    report["sha256"] = {
        path.name: hashlib.sha256(path.read_bytes()).hexdigest()
        for path in [*inputs, Path(__file__)]
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))
    verify(report, exact_f=directory is None)


if __name__ == "__main__":
    main()
