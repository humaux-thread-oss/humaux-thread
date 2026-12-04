# H2 comparison mutation receipts

Local fixture uses the same comparison and assertions as CI. The mutations modify comparison inputs. The position mutation keeps the aggregate verdict counts equal and swaps the verdicts of two definitions at one coordinate.

## cross-file-allow-red.log

SHA-256 `770e06a7aad13483323861e9450d7cb657b40fe7e22aeed0309f3a359bac9031`

```text
/opt/homebrew/opt/python@3.14/bin/python3.14 -B /Volumes/data/humaux-thread/shovelnose/xtask/tests/gate_h2/compare.py verify-delta < fault.json
EXIT=1
Traceback (most recent call last):
  File "/Volumes/data/humaux-thread/shovelnose/xtask/tests/gate_h2/compare.py", line 200, in <module>
    check(delta(payload["base"], payload["head"], {}))
    ~~~~~^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
  File "/Volumes/data/humaux-thread/shovelnose/xtask/tests/gate_h2/compare.py", line 114, in check
    assert not report["added_cross_file_allow"], "H2 new cross-file ALLOW"
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
AssertionError: H2 new cross-file ALLOW
```

## cross-file-allow.patch

SHA-256 `174e672f19b8695c85e0beec60600cc3bce26a0c704d2bc9fcabb12b16f7c74c`

```text
--- clean.json
+++ fault.json
@@ -321,6 +321,46 @@
         ""
       ],
       "verdict": "DENY"
+    },
+    {
+      "declared": {
+        "crate": "adapter",
+        "path": "adapter::callee",
+        "span": {
+          "column": 1,
+          "file": "crates/adapter/src/lib.rs",
+          "line": 1
+        }
+      },
+      "expansion_span": null,
+      "kind": "call",
+      "owner": "demo::main",
+      "reason": "qualified-application-port",
+      "selected": {
+        "crate": "demo",
+        "path": "demo::local",
+        "span": {
+          "column": 1,
+          "file": "bins/demo/src/main.rs",
+          "line": 1
+        }
+      },
+      "source_role": "inbound",
+      "span": {
+        "column": 1,
+        "file": "bins/demo/src/main.rs",
+        "line": 3
+      },
+      "spelling": "local",
+      "target_role": "inbound",
+      "unit": [
+        "bins/demo/src/main.rs",
+        "demo",
+        "",
+        "test-target",
+        ""
+      ],
+      "verdict": "ALLOW"
     }
   ]
 }
```

## deny-multiset-red.log

SHA-256 `ca8038f413e74a152a6d10a3b2e05de49671adb5c46ea2097a576a6bfb35f840`

```text
/opt/homebrew/opt/python@3.14/bin/python3.14 -B /Volumes/data/humaux-thread/shovelnose/xtask/tests/gate_h2/compare.py verify-delta < fault.json
EXIT=1
Traceback (most recent call last):
  File "/Volumes/data/humaux-thread/shovelnose/xtask/tests/gate_h2/compare.py", line 200, in <module>
    check(delta(payload["base"], payload["head"], {}))
    ~~~~~^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
  File "/Volumes/data/humaux-thread/shovelnose/xtask/tests/gate_h2/compare.py", line 115, in check
    assert not (report["deny_added"] or report["deny_removed"]), "H2 DENY multiset changed"
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
AssertionError: H2 DENY multiset changed
```

## deny-multiset.patch

SHA-256 `38f4d52f7018003d61f2e08a43921f197d176b0bc4b6b696b596c0c41fd462f5`

```text
--- clean.json
+++ fault.json
@@ -281,46 +281,6 @@
         ""
       ],
       "verdict": "DENY"
-    },
-    {
-      "declared": {
-        "crate": "adapter",
-        "path": "adapter::callee",
-        "span": {
-          "column": 1,
-          "file": "crates/adapter/src/lib.rs",
-          "line": 1
-        }
-      },
-      "expansion_span": null,
-      "kind": "call",
-      "owner": "demo::main",
-      "reason": "direct-layer-direction",
-      "selected": {
-        "crate": "adapter",
-        "path": "adapter::callee",
-        "span": {
-          "column": 1,
-          "file": "crates/adapter/src/lib.rs",
-          "line": 1
-        }
-      },
-      "source_role": "inbound",
-      "span": {
-        "column": 1,
-        "file": "bins/demo/src/main.rs",
-        "line": 2
-      },
-      "spelling": "local",
-      "target_role": "inbound",
-      "unit": [
-        "bins/demo/src/main.rs",
-        "demo",
-        "",
-        "test-target",
-        ""
-      ],
-      "verdict": "DENY"
     }
   ]
 }
```

## position-verdict-red.log

SHA-256 `27d3aaa0a38eada759ea61df87c5c56162c900bd9a74d0fd6f07ec6de4f01c92`

```text
/opt/homebrew/opt/python@3.14/bin/python3.14 -B /Volumes/data/humaux-thread/shovelnose/xtask/tests/gate_h2/compare.py verify-delta < fault.json
EXIT=1
Traceback (most recent call last):
  File "/Volumes/data/humaux-thread/shovelnose/xtask/tests/gate_h2/compare.py", line 200, in <module>
    check(delta(payload["base"], payload["head"], {}))
    ~~~~~^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
  File "/Volumes/data/humaux-thread/shovelnose/xtask/tests/gate_h2/compare.py", line 116, in check
    assert not report["changed_verdict_positions"], "H2 aligned position verdict changed"
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
AssertionError: H2 aligned position verdict changed
```

## position-verdict.patch

SHA-256 `b0a45112d5fb94c558ae3e5f349acb7f157c0b7d5c163e36d63be4332b5b23de`

```text
--- clean.json
+++ fault.json
@@ -175,10 +175,50 @@
       "expansion_span": null,
       "kind": "call",
       "owner": "demo::main",
+      "reason": "unproved-facade-route",
+      "selected": {
+        "crate": "demo",
+        "path": "demo::local",
+        "span": {
+          "column": 1,
+          "file": "bins/demo/src/main.rs",
+          "line": 1
+        }
+      },
+      "source_role": "inbound",
+      "span": {
+        "column": 1,
+        "file": "bins/demo/src/main.rs",
+        "line": 1
+      },
+      "spelling": "local",
+      "target_role": "inbound",
+      "unit": [
+        "bins/demo/src/main.rs",
+        "demo",
+        "",
+        "test-target",
+        ""
+      ],
+      "verdict": "H"
+    },
+    {
+      "declared": {
+        "crate": "demo",
+        "path": "demo::local_alt",
+        "span": {
+          "column": 1,
+          "file": "bins/demo/src/main.rs",
+          "line": 1
+        }
+      },
+      "expansion_span": null,
+      "kind": "call",
+      "owner": "demo::main",
       "reason": "same-file-role",
       "selected": {
         "crate": "demo",
-        "path": "demo::local",
+        "path": "demo::local_alt",
         "span": {
           "column": 1,
           "file": "bins/demo/src/main.rs",
@@ -201,46 +241,6 @@
         ""
       ],
       "verdict": "ALLOW"
-    },
-    {
-      "declared": {
-        "crate": "demo",
-        "path": "demo::local_alt",
-        "span": {
-          "column": 1,
-          "file": "bins/demo/src/main.rs",
-          "line": 1
-        }
-      },
-      "expansion_span": null,
-      "kind": "call",
-      "owner": "demo::main",
-      "reason": "unproved-facade-route",
-      "selected": {
-        "crate": "demo",
-        "path": "demo::local_alt",
-        "span": {
-          "column": 1,
-          "file": "bins/demo/src/main.rs",
-          "line": 1
-        }
-      },
-      "source_role": "inbound",
-      "span": {
-        "column": 1,
-        "file": "bins/demo/src/main.rs",
-        "line": 1
-      },
-      "spelling": "local",
-      "target_role": "inbound",
-      "unit": [
-        "bins/demo/src/main.rs",
-        "demo",
-        "",
-        "test-target",
-        ""
-      ],
-      "verdict": "H"
     },
     {
       "declared": {
```

## Command and result

```text
python3 -B xtask/tests/gate_h2/compare.py controls /var/folders/qx/wvgvsnwd3lj772dq24n0sz040000gn/T/h2-controls-bulbb4eb
FIRST RED cross-file-allow EXIT=1 H2 new cross-file ALLOW
RESTORED GREEN cross-file-allow EXIT=0
FIRST RED deny-multiset EXIT=1 H2 DENY multiset changed
RESTORED GREEN deny-multiset EXIT=0
FIRST RED position-verdict EXIT=1 H2 aligned position verdict changed
RESTORED GREEN position-verdict EXIT=0
EXIT=0
```
