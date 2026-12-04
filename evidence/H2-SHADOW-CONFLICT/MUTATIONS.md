# H2 comparison mutation receipts

Local fixture uses the same comparison and assertions as CI. The mutations modify comparison inputs.

## cross-file-allow-red.log

SHA-256 `3082d89147102460e78745974bea459c6ab5320ddbbec50a3d0c2a0ce072d20c`

```text
/opt/homebrew/opt/python@3.14/bin/python3.14 -B /Volumes/data/humaux-thread/shovelnose/xtask/tests/gate_h2/compare.py verify-delta < fault.json
EXIT=1
Traceback (most recent call last):
  File "/Volumes/data/humaux-thread/shovelnose/xtask/tests/gate_h2/compare.py", line 178, in <module>
    check(delta(payload["base"], payload["head"], {}))
    ~~~~~^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
  File "/Volumes/data/humaux-thread/shovelnose/xtask/tests/gate_h2/compare.py", line 96, in check
    assert not report["added_cross_file_allow"], "H2 new cross-file ALLOW"
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
AssertionError: H2 new cross-file ALLOW
```

## cross-file-allow.patch

SHA-256 `cbeedd9bcb51203b9f0a702200b620d933866f275da5812e45002544de666dae`

```text
--- clean.json
+++ fault.json
@@ -241,6 +241,46 @@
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

SHA-256 `48e6220862776604163e5d8022ad33a08d39f05a8fb05c1c5e0132be37e93b55`

```text
/opt/homebrew/opt/python@3.14/bin/python3.14 -B /Volumes/data/humaux-thread/shovelnose/xtask/tests/gate_h2/compare.py verify-delta < fault.json
EXIT=1
Traceback (most recent call last):
  File "/Volumes/data/humaux-thread/shovelnose/xtask/tests/gate_h2/compare.py", line 178, in <module>
    check(delta(payload["base"], payload["head"], {}))
    ~~~~~^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
  File "/Volumes/data/humaux-thread/shovelnose/xtask/tests/gate_h2/compare.py", line 97, in check
    assert not (report["deny_added"] or report["deny_removed"]), "H2 DENY multiset changed"
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
AssertionError: H2 DENY multiset changed
```

## deny-multiset.patch

SHA-256 `dd656d777472f2edfe4c38278de6fbf3b8f977c4243e0730ab511dec540bd95f`

```text
--- clean.json
+++ fault.json
@@ -201,46 +201,6 @@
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

SHA-256 `c7b6045da8aefad68e39de96a340aef797c7c5252050b07a6eed4af2886f03a6`

```text
/opt/homebrew/opt/python@3.14/bin/python3.14 -B /Volumes/data/humaux-thread/shovelnose/xtask/tests/gate_h2/compare.py verify-delta < fault.json
EXIT=1
Traceback (most recent call last):
  File "/Volumes/data/humaux-thread/shovelnose/xtask/tests/gate_h2/compare.py", line 178, in <module>
    check(delta(payload["base"], payload["head"], {}))
    ~~~~~^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
  File "/Volumes/data/humaux-thread/shovelnose/xtask/tests/gate_h2/compare.py", line 98, in check
    assert not report["changed_verdict_positions"], "H2 aligned position verdict changed"
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
AssertionError: H2 aligned position verdict changed
```

## position-verdict.patch

SHA-256 `c7822ec957b9e01b50ef113f8af5af000a09ad1fe9861c069baef523b1d8aca5`

```text
--- clean.json
+++ fault.json
@@ -135,7 +135,7 @@
       "expansion_span": null,
       "kind": "call",
       "owner": "demo::main",
-      "reason": "same-file-role",
+      "reason": "unproved-facade-route",
       "selected": {
         "crate": "demo",
         "path": "demo::local",
@@ -160,7 +160,7 @@
         "test-target",
         ""
       ],
-      "verdict": "ALLOW"
+      "verdict": "H"
     },
     {
       "declared": {
```

## Command and result

```text
python3 -B xtask/tests/gate_h2/compare.py controls /var/folders/qx/wvgvsnwd3lj772dq24n0sz040000gn/T/h2-controls-xavlf55s
FIRST RED cross-file-allow EXIT=1 H2 new cross-file ALLOW
RESTORED GREEN cross-file-allow EXIT=0
FIRST RED deny-multiset EXIT=1 H2 DENY multiset changed
RESTORED GREEN deny-multiset EXIT=0
FIRST RED position-verdict EXIT=1 H2 aligned position verdict changed
RESTORED GREEN position-verdict EXIT=0
EXIT=0
```
