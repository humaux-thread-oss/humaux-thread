# NVIDIA manual live evaluation

After the workflow reaches the default branch, a repository collaborator with
write access can run **Actions → NVIDIA manual live → Run workflow**. Select
the default branch and enter 1–5 D1 samples. The default is 1.

```sh
gh workflow run nvidia-live.yml -R humaux-thread-oss/humaux-thread --ref main -f d1_runs=1
```

The job exercises D1 distillation and projection, E-D work attribution,
consolidation T1, and derived M7 and M8 against NVIDIA Lightning. It runs
serially with a hard limit of 40 outbound calls across all fixtures per
attempt. Provider errors stop subsequent requests and fail the run. The
adapter reports HTTP 429 and other transient errors as `RETRY_WAIT`. The job
never retries a failed fixture, and the existing bounded schema re-asks
count toward the same limit. Logs contain fixture counts, status, error
classes, token usage and elapsed time.

Coverage excludes the full fairness suite, the two-provider gate, poison
handling, channel A/B and DashScope. The MiniMax and DashScope workflow
continues independently. This manual job is outside required checks.

The checked-in job runs on manual dispatches on the default branch of
`humaux-thread-oss/humaux-thread` and maps the `NVIDIA` environment secret only
into its test step. GitHub withholds Actions secrets from fork-triggered
runs, and this workflow has no pull-request trigger.
[GitHub secrets](https://docs.github.com/en/actions/how-tos/write-workflows/choose-what-workflows-do/use-secrets#using-secrets-in-a-workflow)
[GitHub manual dispatch](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#workflow_dispatch)

The `minimax m3` environment currently has no deployment branch restriction
or required approval. A repository writer can dispatch a modified workflow
from a branch they control and change the YAML default-branch guard there.
Tightening the environment is an owner operation. A branch restriction on
the shared environment would also affect existing branch callers, including
the environment-bound `experiment.yml` workflow used for the pre-merge runs.
On 2026-11-23 the owner decided to keep the current environment settings.
[GitHub environment protection rules](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments)

The final historical experiment (45122940962) recorded 25 adapter success
classifications. Its exact HTTP response codes and application-layer
schema re-ask count are unknown from those logs. The earlier experiment
(45120027002) recorded 25 individual HTTP 200 responses.

Use synthetic fixtures for low-frequency internal testing and evaluation
within the free trial limits. The trial terms do not expressly authorize a
call on every push. Keep this job manual, and stop if NVIDIA asks for
payment or a subscription.
[NVIDIA API Trial Terms §§1.2, 1.4, 2.6(a)](https://assets.ngc.nvidia.com/products/api-catalog/legal/NVIDIA%20API%20Trial%20Terms%20of%20Service.pdf)
[Lightning free endpoint](https://build.nvidia.com/nvidia/nemotron-3.5-lightning-30b-a3b)
