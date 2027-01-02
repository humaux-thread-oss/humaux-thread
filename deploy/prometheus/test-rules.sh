#!/bin/sh
# test-rules.sh — the `promtool_test_rules` gate (ADR-0061 D-E).
#
# 1. Runs the pinned `promtool test rules` over every tests/*.yml (rule_files are relative to tests/).
# 2. Coverage: every `- alert: X` in *.rules.yml must appear as `alertname: X` at least twice across
#    tests/*.yml (a firing and a silent check). promtool alone stays green when a test block is
#    deleted; this grep is what turns that deletion red (card 34 fault "delete one rule test").
#
# Exit codes: 0 = all tests pass and every alert is covered; 1 = a test failed or an alert is
#             under-covered (named); 2 = not_applicable (promtool pin unset, from pinned-tool.sh).
set -u
here=$(cd "$(dirname "$0")" && pwd)

sh "$here/pinned-tool.sh" promtool test rules "$here"/tests/*.yml
rc=$?
[ "$rc" -eq 0 ] || exit "$rc"

fail=0
for a in $(sed -n 's/^[[:space:]]*- alert:[[:space:]]*\([^[:space:]]*\).*$/\1/p' "$here"/*.rules.yml); do
  n=$(cat "$here"/tests/*.yml | grep -cE "^[[:space:]]*alertname:[[:space:]]*${a}[[:space:]]*$")
  if [ "$n" -lt 2 ]; then
    echo "test-rules: fail — alert $a has $n alertname checks in tests/*.yml, need >= 2 (firing + silent)"
    fail=1
  fi
done
[ "$fail" -eq 0 ] || exit 1
echo "test-rules: pass — every alert in *.rules.yml has >= 2 checks"

run_evidence_case() {
  junit=$(mktemp "${TMPDIR:-/tmp}/prometheus-evidence.XXXXXX") || exit 1
  if ! sh "$here/pinned-tool.sh" promtool test rules --junit="$junit" --run "$1" "$here/tests/capacity-instance.test.yml" ||
     ! grep -q ' tests="1" failures="0"' "$junit"; then
    rm -f "$junit"
    echo "test-rules: fail — fixture evidence $2 (expected exactly one passing test case)" >&2
    exit 1
  fi
  rm -f "$junit"
  echo "test-rules: pass — fixture evidence $2"
}
run_evidence_case '^PSI headroom ' 'psi_headroom=2.105263157894739'
run_evidence_case '^Missing same-instance PSI stays silent at 4m$' 'missing_same_instance_psi_4m=silent'
run_evidence_case '^Missing same-instance PSI stays silent at 5m$' 'missing_same_instance_psi_5m=silent'
run_evidence_case '^Missing same-instance PSI stays silent at 6m$' 'missing_same_instance_psi_6m=silent'
run_evidence_case '^Label consistency across scrape jobs$' 'scrape_label_consistency=same_instance_across_jobs'
run_evidence_case '^Label consistency excludes other instances$' 'scrape_label_consistency=other_instances_excluded'
