# NVIDIA manual live evaluation

After the workflow reaches the default branch, a repository collaborator with
write access can run **Actions → NVIDIA manual live → Run workflow**. Select
the default branch and enter 1–5 D1 samples. The default is 1.

```sh
gh workflow run nvidia-live.yml -R humaux-Thread/humaux-thread --ref main -f d1_runs=1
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

The upstream workflow accepts only manual dispatches on the default branch
of `humaux-Thread/humaux-thread`. The `minimax m3` environment supplies
`NVIDIA` only to the test step. GitHub withholds Actions secrets from
fork-triggered runs, and this workflow has no pull-request trigger.
[GitHub secrets](https://docs.github.com/en/actions/how-tos/write-workflows/choose-what-workflows-do/use-secrets#using-secrets-in-a-workflow)
[GitHub manual dispatch](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#workflow_dispatch)

Use synthetic fixtures for low-frequency internal testing and evaluation
within the free trial limits. The trial terms do not expressly authorize a
call on every push. Keep this job manual, and stop if NVIDIA asks for
payment or a subscription.
[NVIDIA API Trial Terms §§1.2, 1.4, 2.6(a)](https://assets.ngc.nvidia.com/products/api-catalog/legal/NVIDIA%20API%20Trial%20Terms%20of%20Service.pdf)
[Lightning free endpoint](https://build.nvidia.com/nvidia/nemotron-3.5-lightning-30b-a3b)
