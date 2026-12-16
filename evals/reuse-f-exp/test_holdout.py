import copy
import unittest

import holdout


class HoldoutAdapterTest(unittest.TestCase):
    def test_frozen_shapes_change_without_relabeling_or_filling_attestations(self):
        (corpus, tasks, _), _ = holdout.read_frozen_inputs(holdout.DATASET)
        before = copy.deepcopy((corpus, tasks))
        adapted, queries = holdout.adapt(corpus, tasks)
        self.assertEqual((corpus, tasks), before)
        for key, project in adapted["projects"].items():
            self.assertEqual(project["serves"], [
                (row["revision"], row["business"], row["active"]) for row in corpus["projects"][key]["serves"]
            ])
        for key, memory in adapted["memories"].items():
            self.assertEqual(memory["sources"], [
                (row["project"], row["revision"], row["active"]) for row in corpus["memories"][key]["sources"]
            ])
            self.assertEqual(memory.keys(), corpus["memories"][key].keys())
        self.assertEqual(adapted["evidence"], corpus["evidence"])
        self.assertEqual(adapted["synonyms"], corpus["synonyms"])
        self.assertEqual(len(queries), 25)
        for task, query in zip(tasks, queries, strict=True):
            self.assertEqual({key: query[key] for key in task}, task)
            self.assertEqual({key: query[key] for key in task["facts"]}, task["facts"])

    def test_flattening_cannot_replace_task_or_project_fields(self):
        (corpus, tasks, _), _ = holdout.read_frozen_inputs(holdout.DATASET)
        for reserved in ("expected", "channel"):
            task = tasks[0] | {"facts": {reserved: None}}
            with self.assertRaisesRegex(ValueError, "overlap reserved fields"):
                holdout.adapt(corpus, [task])
