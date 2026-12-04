# 第二批宿主本地联调

## 启动网关和 S-M6 自检

前置条件为 Apple silicon、运行中的本地 Docker Desktop、共享给 Docker 的 `/Volumes/data`、GitHub CLI、Python 3.10 或更新版本和 Node.js 24.15.0。每次实验使用新目录，联调固定占用宿主的 `127.0.0.1:18171`。

1. 由主控在 GitHub Actions 选择本仓库的可信 ref，手动运行 **Host E2E artifact**。记录成功的 run ID、attempt 和 head SHA。**Host E2E rig check** 也由主控手动运行，使用同一构建和启动脚本，上传脱敏的参考客户端回执。
2. 在对应 SHA 的干净 checkout 中执行以下命令。下载件保留 3 天。启动脚本在解包前核对 checkout SHA 和归档 SHA-256。

   ```sh
   repo=humaux-thread-oss/humaux-thread
   run_id=填写成功的运行编号
   gh run view "$run_id" -R "$repo" --json workflowName,event,headSha,conclusion,url
   sha=$(git rev-parse HEAD)
   rig=deploy/host-e2e/rig.sh
   rig_root=$(bash "$rig" init)
   gh run download "$run_id" -R "$repo" --name "host-e2e-linux-arm64-$sha" --dir "$rig_root/artifact"
   bash "$rig" up "$rig_root"
   bash "$rig" smoke "$rig_root"
   ```

PG19、Qdrant、网关及 private RPC worker 共享一个本地容器网络命名空间。只有网关端口对宿主回环发布。迁移和 `e2e-seed --no-lane` 只对该命名空间的回环库运行。邮件留在合成 outbox，CIMD 外部抓取关闭，推理 worker 使用空凭证、出口收件方和区域白名单。

`evidence/reference.json` 记录 artifact SHA、构建 run、合成 workspace、两种 MCP profile 的协议版本、Context 摘要与快照序号。自检复用 S-M3 合成用户登录和 consent 路径，以 S-M6 TypeScript SDK 做 `context assemble`。实际宿主的 HTTP MCP 先用 `http://127.0.0.1:18171/mcp/legacy`。宿主发起浏览器 OAuth 时，使用 `host-e2e@example.test`，向隔离浏览器输入 `bash "$rig" code "$rig_root"` 给出的当次登录码，只同意本次 rig workspace。登录码、授权码和访问/刷新令牌不进证据文件。测试 client 走本地 DCR + PKCE，需 CIMD 的宿主表面单列能力差异。

## 隔离宿主和安装 S-H2 签名 profile

每种宿主每种表面建独立目录。以下以 Codex 为例，`host` 可改为 `claude`、`qwen` 或 `gemini`。记录实际宿主 build，也记录启动前后的配置摘要。CLI 从干净工作目录启动，IDE/桌面要用独立实例重新证明生效的配置路径。

```sh
repo_root=$(pwd -P)
host=codex
sandbox="$rig_root/$host"
mkdir -m 700 -p "$sandbox"/{home,cwd,tmp,xdg-config,xdg-data,xdg-cache,xdg-state,config,runtime,evidence}
host_env() {
  python3 -B -c '
import os
import sys

root, *command = sys.argv[1:]
paths = {
    "HOME": "home", "TMPDIR": "tmp", "XDG_CONFIG_HOME": "xdg-config",
    "XDG_DATA_HOME": "xdg-data", "XDG_CACHE_HOME": "xdg-cache", "XDG_STATE_HOME": "xdg-state",
    "CLAUDE_CONFIG_DIR": "config", "CODEX_HOME": "config", "QWEN_HOME": "config",
    "QWEN_RUNTIME_DIR": "runtime", "QWEN_CONVERSATIONS_DIR": "runtime/conversations",
}
env = {key: os.path.join(root, path) for key, path in paths.items()}
for key in ("PATH", "HUMAUX_STARTUP_OAUTH_BEARER"):
    if key in os.environ:
        env[key] = os.environ[key]
os.chdir(os.path.join(root, "cwd"))
os.execvpe(command[0], command, env)
' "$sandbox" "$@"
}
```

所有宿主用本轮合成模型 key。需要原生 OAuth 的对照使用宿主自带的凭证存储，并把存储限定在本轮沙箱。使用系统钥匙串的构建须在独立系统会话使用一次性钥匙串，随沙箱清理一并删除。无法隔离或清理凭证时，该表面记 `HOLD`。

在 `$sandbox/crypto` 保存以下启动器并 `chmod 700`。将两个占位符替换为当前 checkout 和 rig 的绝对路径。

```sh
#!/bin/sh
set -eu
[ "$1" = startup-adapter-crypto ]
exec bash '/绝对路径/deploy/host-e2e/rig.sh' crypto '/绝对路径/host-e2e.XXXXXXXX' "$2"
```

签发本次合成测试专用的 Ed25519 版本 1、2，将同一 checkout 的 S-M1 契约锁散列作为预期合同。记录安装、升级、回滚状态和签名验证回执。

```sh
contract=$(shasum -a 256 contracts/mcp/contract-lock.json | cut -d ' ' -f1)
package="$repo_root/clients/startup_adapter/package.py"
profile() { python3 -B "$package" --crypto-tool "$sandbox/crypto" "$@"; }
profile publish-test --adapter "host-e2e-$host" --version 1 2 --contract "$contract" --out "$sandbox/releases"
activate() {
  action=$1
  shift
  profile "$action" --state "$sandbox/config/profile.json" \
    --trust-key "$sandbox/releases/test-publisher.pub" --contract "$contract" "$@"
}
activate install --artifact "$sandbox/releases/1.json" > "$sandbox/evidence/install.json"
activate upgrade --artifact "$sandbox/releases/2.json" > "$sandbox/evidence/upgrade.json"
activate rollback > "$sandbox/evidence/rollback.json"
activate inspect > "$sandbox/evidence/active.json"
```

在沙箱写入下例的 `SessionStart` 和 `SessionEnd`。Claude Code 写 `$sandbox/config/settings.json`，Codex 写 `$sandbox/config/hooks.json`。用宿主原生信任界面批准这两个命令。Qwen 的 S-H2 模板另按本节末尾的约束验证。

```json
{
  "hooks": {
    "SessionStart": [
      {"hooks": [{"type": "command", "command": "/绝对路径/host-e2e.XXXXXXXX/codex/session-hook"}]}
    ],
    "SessionEnd": [
      {"hooks": [{"type": "command", "command": "/绝对路径/host-e2e.XXXXXXXX/codex/session-hook", "timeout": 3}]}
    ]
  }
}
```

把启动器保存到示例中的绝对路径并执行 `chmod 700`。无登录模式也使用这份启动器。

```sh
#!/bin/sh
exec python3 -B /绝对路径/clients/startup_adapter/session_start.py --plan /绝对路径/sandbox/startup-plan.json
```

启动宿主前，用同一合成 workspace 的 OAuth grant 走 MCP `tools/call` 认领待办任务。该 grant 要有 `coordination:manage`、协调角色和 `context:read`。使用与 startup HTTP 路由配对的 MCP audience。例如 `/mcp/legacy` 配 `/startup/v1/legacy`。

```json
{"name":"coordinate","arguments":{"action":"task_claim","task_id":"待办任务 UUID"}}
```

从成功的结构化回执取 `task_run_id` 和 `fencing_token`。用该任务、合成 workspace 和新生成的独立会话 UUID 填写启动计划，保存到本轮私有沙箱并执行 `chmod 600`。整个会话保留该计划，恢复沿用原计划。取得授权的启动器从内存把同一 grant 的 OAuth access token 放入宿主和 Hook 的 `HUMAUX_STARTUP_OAUTH_BEARER`。令牌值省略 `Bearer` 前缀。命令参数、配置、历史和证据只使用变量名或脱敏摘要。

```json
{
  "host": "H-02",
  "host_build": "本轮 CLI 版本与构建摘要",
  "endpoint": "http://127.0.0.1:18171/startup/v1/legacy",
  "cwd": "/绝对路径/sandbox/cwd",
  "task_id": "已领取任务的 UUID",
  "claim": {
    "workspace_id": "合成 workspace UUID",
    "session_id": "启动器给本次逻辑开工生成的 UUID",
    "task_run_id": "coordinate.task_claim 返回的 UUID",
    "fencing_token": 1
  },
  "query": "本轮合成工作任务的参考查询",
  "supplemental_tokens": 0,
  "base_path": "/绝对路径/sandbox/base-context.json",
  "base_status": "established",
  "base_sha256": "基础 Context 原始字节的 SHA-256",
  "profile": "/绝对路径/sandbox/config/profile.json",
  "trust_key": "/绝对路径/sandbox/releases/test-publisher.pub",
  "contract_sha256": "本轮 S-M1 契约锁的 SHA-256",
  "crypto_tool": "/绝对路径/sandbox/crypto",
  "receipt_path": "/绝对路径/sandbox/evidence/hooks.jsonl"
}
```

`base_path` 取同一 grant、workspace、任务的普通 Context 路径原始字节。确认基础路径已建立且 Mandatory/Pinned 可用后才设 `base_status` 为 `established`。按宿主输入的剩余补充预算填写 `supplemental_tokens`。预算未知保留 0，走显式核验。普通 Context 继续由宿主基础路径消费。新会话登记并读取一次，成功且未过期才输出 S-H2 补充段。恢复、压缩及清除的启动事件只写事件回执。`SessionEnd` 读取本会话的私有登记状态并调用 `retire`，成功后清除该状态。会话未正常结束时由服务端租约限制读位有效期。诊断写 stderr。H-01 使用对应的 host 编号和 OAuth profile，实际宿主验收由主控安排。

rig 默认关闭语义召回。验证补充包时，用新 rig 目录和本节对应构建执行 `bash "$rig" up "$rig_root" --startup-fixture`。该选项为合成 workspace 创建一个项目、待办任务和参考条目，经现有网关本地 embedding RPC 和 Qdrant 查询。fixture 的 Unix socket 只为该租户和随机合成查询返回固定向量，没有 provider 凭证。以 `$rig_root/startup-fixture/seed.json` 的 `task` 认领任务，以 `marker` 填启动计划的 `query`。保持启动计划与该次授权绑定。确认首次读回执为 `included` 且首请求含该 marker，再做恢复和撤权。语义召回不可用时保留 `HOLD`。

厂家配置参考：[Claude Code hooks](https://code.claude.com/docs/en/hooks)、[Codex hooks](https://developers.openai.com/codex/hooks)、[Qwen hooks](https://qwenlm.github.io/qwen-code-docs/en/users/features/hooks/) 和 [Qwen 环境变量](https://qwenlm.github.io/qwen-code-docs/en/users/configuration/settings/)。

## 无登录宿主模式

模型后端默认用回环录制端点，使用合成数据和假 key，模型费用为零。先按上节在隔离目录安装 SessionStart 和 SessionEnd、认领任务及创建启动计划。MCP 仍走本地合成 workspace 的授权。需要实模行为对照时另报模型预算，等批准后单独运行。

每个宿主、表面和对照使用新的沙箱目录和录制进程。复制示例场景到本轮沙箱，填入已授权的 MCP 工具在模型请求目录中的准确 wire name 和参数。示例调用 `context` 的 `assemble`，按当前 MCP 合同在需要时加入本轮合成 `workspace_id`。Codex Responses 的命名空间工具用 `<namespace>__<function>` 填写，例如 `mcp__humaux__context`。录制器依据首请求目录核对，回复分别携带 `namespace` 和子函数名。第一条生成请求须已暴露该工具，否则返回 422，并保留首条请求供排查。移除 `tool` 可做不调用工具的反事实对照。

```sh
cp "$repo_root/deploy/host-e2e/model-scenario.json" "$sandbox/model-scenario.json"
# 在这里按本轮工具目录编辑沙箱内的场景副本，然后在独立终端保持录制器运行。
python3 -B "$repo_root/deploy/host-e2e/model_recorder.py" \
  --scenario "$sandbox/model-scenario.json" --evidence "$sandbox/evidence/model"
```

录制器打印本轮 `http://127.0.0.1:<port>`。把该地址填入下例的 `model_origin`。录制目录最后一级必须全新，退出用 Ctrl-C，下一次运行另建目录。

- **Claude Code** 通过 `host_env env ANTHROPIC_BASE_URL="$model_origin" ANTHROPIC_API_KEY=dummy-key DISABLE_NONESSENTIAL_TRAFFIC=1 DISABLE_AUTOUPDATER=1 ENABLE_TOOL_SEARCH=false claude -p "$synthetic_prompt"` 启动。Base URL 末尾不加 `/v1`。需要跳过首次设置界面的构建，沿用 `tests/clients/terminal_clients.py` 的本地合成初始化；本卡的参考协议测试不启动 Claude Code。
- **Codex** 将以下设置合入 `$sandbox/config/config.toml`。配置通过变量名取同一 grant，在本轮免登录对照中只从进程环境传递 bearer。启动器可直接导出该变量后调用 `host_env`。手工启动示例从终端无回显输入已取得的合成 access token。恢复臂对同一会话使用相同的环境传递方式。

```toml
model = "host-recorder"
model_provider = "host-recorder"
web_search = "disabled"

[model_providers.host-recorder]
name = "Host Recorder"
base_url = "http://127.0.0.1:<port>/v1"
env_key = "HOST_RECORDER_KEY"
wire_api = "responses"
requires_openai_auth = false
supports_websockets = false

[mcp_servers.humaux]
url = "http://127.0.0.1:18171/mcp/legacy"
bearer_token_env_var = "HUMAUX_STARTUP_OAUTH_BEARER"
```

```sh
(
  set +x
  IFS= read -r -s HUMAUX_STARTUP_OAUTH_BEARER
  printf '\n'
  test -n "$HUMAUX_STARTUP_OAUTH_BEARER" || exit 1
  export HUMAUX_STARTUP_OAUTH_BEARER
  host_env env HOST_RECORDER_KEY=dummy-key codex exec --skip-git-repo-check "$synthetic_prompt"
)
```

若 Codex 合成 MCP 对照被工具审批挡住，只在本轮沙箱合入以下单工具设置：

```toml
[mcp_servers.humaux.tools.context]
approval_mode = "approve"
```

沿用上节的白名单环境和全新 HOME、XDG、宿主配置及运行目录，从 `$sandbox/cwd` 启动。只用已安装、钉版的可执行文件，沙箱内只配置本地模型和合成 MCP。不要复制现有账号文件、`.env`、项目配置或连接器。验证宿主时在仅允许回环的测试环境运行。CLI 配置未被 IDE 或桌面实际读取、或宿主不能锁定回环时，该表面保持 `HOLD`。

`*.body` 保存原始 HTTP 请求体字节，配对的 `*.json` 保存请求目标、时点、SHA-256、保留的头和生成序号。Authorization、代理授权、API key（含 `x-goog-api-key`）和 Cookie 头不保存。查询仅保留协议所需的已知值。原始正文只允许合成材料，归档前再核对内容和可见范围。目录查询和 token 计数的生成序号为 null。用 `turn: 1` 对照同次 Hook 的标记在实际输入字段的位置，`turn: 2` 对照同一 tool call ID 和 MCP 结果。只有看到工具调用回执才能确认真实 MCP 执行。容器的参考对照验证录制和协议，真实宿主 Hook、授权 MCP 及 §69 实模另按 ADR-0142 验收。

厂家配置参考：[Codex model providers](https://developers.openai.com/codex/config-reference) · [Qwen OpenAI-compatible provider](https://qwenlm.github.io/qwen-code-docs/en/users/configuration/model-providers/) · [Anthropic Messages streaming](https://platform.claude.com/docs/en/build-with-claude/streaming)。

### OpenAI Chat Completions（H-14 / H-11 / H-12）

每个宿主用独立回环录制进程和 Hook 回执，启动录制器时加 `--startup-receipts "$sandbox/evidence/hooks.jsonl"`。启动计划的 `host` 与下表宿主一致。三个 CLI 均登记 `SessionStart` 和 `SessionEnd`，开工 stdout 使用 `hookSpecificOutput.hookEventName` 和 `hookSpecificOutput.additionalContext`。安装命令及合成授权沿用上节。

| 宿主 | 无登录模型配置 | Hook 配置 |
|---|---|---|
| Qwen Code CLI 1.0.0-preview（H-14） | 沿用 HOST-B2 的原生 **Custom Provider**，选择 OpenAI Chat Completions，填 `$model_origin/v1`、`host-recorder` 和本轮假 key。在隔离会话用 `/model` 确认 provider，再运行 `qwen -p "$synthetic_prompt"`。做合成 MCP 对照时将 `mcpServers.humaux.exposure` 设为 `direct`，首轮目录核对 `mcp__humaux__context`。 | 在沙箱的 Qwen settings 中登记命令 Hook。 |
| CodeBuddy Code CLI 2.189.0（H-11） | `CODEBUDDY_BASE_URL` 必须带 `/v1`，否则该构建请求 `/chat/completions` 并得到 404。用下方命令。 | 在沙箱的 CodeBuddy settings 中登记命令 Hook，用 `/hooks` 核对注册。 |
| Kimi Code CLI 2.9.0（H-12） | 启动前设 `KIMI_CODE_WATCH=false`，避免曾阻断模型请求的文件监听 `EMFILE`。先写配置再启动。 | 在 `$KIMI_CODE_HOME/config.toml` 用 `[[hooks]]` 添加两条规则，每条填写 `event` 和上节的沙箱 `command`。 |

```sh
host_env env CODEBUDDY_BASE_URL="$model_origin/v1" CODEBUDDY_API_KEY=synthetic-key \
  CODEBUDDY_MODEL=host-recorder CODEBUDDY_SMALL_FAST_MODEL=host-recorder \
  CODEBUDDY_BIG_SLOW_MODEL=host-recorder DISABLE_TELEMETRY=1 DISABLE_AUTOUPDATER=1 \
  DISABLE_ERROR_REPORTING=1 python3 -B "$repo_root/clients/startup_adapter/session_start.py" \
    --plan "$sandbox/startup-plan.json" --launch codebuddy -p "$synthetic_prompt"
```

将以下 Kimi 配置写入 `$sandbox/home/.kimi-code/config.toml`，用本轮 `model_origin` 替换示例地址的端口并加入 Hook 规则。

```toml
default_model = "recorder"

[providers.recorder]
type = "openai"
base_url = "http://127.0.0.1:<port>/v1"
api_key = "synthetic-key"

[models.recorder]
provider = "recorder"
model = "host-recorder"
max_context_size = 131072
```

```sh
host_env env KIMI_CODE_HOME="$sandbox/home/.kimi-code" KIMI_CODE_WATCH=false \
  KIMI_DISABLE_TELEMETRY=1 KIMI_CODE_NO_AUTO_UPDATE=1 \
  kimi --model recorder --prompt "$synthetic_prompt"
```

首个生成请求应走 `POST /v1/chat/completions`。CodeBuddy 和 Kimi 分别使用 `--bind-host H-11` 和 `--bind-host H-12`。Kimi 请求头绑定使用 Python 3.11 或更新版本。以权限为 0600 的 `$KIMI_CODE_HOME/config.toml` 作为模板，只配置一个 `openai` provider。在该 provider 表中加入 `custom_headers = { "X-Humaux-H12-Launch" = "" }`。使用 `session_start.py --launch` 签发每次开工的头值和私有 Kimi 配置目录。Qwen 继续记录候选段，绑定为 `UNKNOWN`。实际预算未测时，计划中保留 `supplemental_tokens: 0`。

厂家配置参考见 [Qwen Hooks](https://qwenlm.github.io/qwen-code-docs/en/users/features/hooks/)、[CodeBuddy Hooks](https://www.codebuddy.ai/docs/cli/hooks) 和 [Kimi Hooks](https://github.com/MoonshotAI/kimi-code/blob/827dc5f507be6660e63b772b3d28fa64bbedfea2/docs/en/customization/hooks.md)。

### Gemini CLI 0.38.2（H-03）

在 `$sandbox/home/.gemini/settings.json` 设置以下配置，并合入本轮沙箱的 `SessionStart`、`SessionEnd` 与合成 MCP 配置。两种 Hook 沿用上节的命令格式，启动计划设 `"host": "H-03"`。Gemini 的 Hook 超时以毫秒计，`SessionEnd` 用 `"timeout": 3000`。

```json
{
  "security": {"auth": {"selectedType": "gemini-api-key"}},
  "privacy": {"usageStatisticsEnabled": false},
  "general": {"enableAutoUpdate": false, "enableAutoUpdateNotification": false, "maxAttempts": 1}
}
```

按 HOST-H03 预检，把以下 macOS Seatbelt 配置保存为 `$sandbox/gemini.sb`，将三个路径改为本机真实用户目录的绝对路径。运行前确认 `127.0.0.1` 的 TCP 和 mDNSResponder socket 可连接，`127.0.0.2` 及测试网 IPv4/IPv6 的 TCP、UDP 均被拒；偏离则保留 `HOLD`。

```scheme
(version 1)
(allow default)
(deny network*)
(allow network-outbound (remote tcp4 "localhost:*"))
(allow network-inbound (local tcp4 "localhost:*"))
(deny mach-lookup)
(deny file-read* file-write*
  (subpath "/Users/真实用户/.gemini")
  (subpath "/Users/真实用户/.config/gcloud")
  (subpath "/Users/真实用户/Library/Keychains"))
(allow network-outbound (remote unix-socket (path "/private/var/run/mDNSResponder")))
```

给录制器指定本轮 `--startup-receipts` 和 `--bind-host H-03`。使用 loopback 的 `model_origin`，末尾不加 `/v1beta`。启动前记录 `gemini_bin` 的已安装绝对路径和构建摘要。

```sh
printf '{}\n' > "$sandbox/config/gemini-system-defaults.json"
printf '{}\n' > "$sandbox/config/gemini-system-settings.json"
host_env env GEMINI_CLI_HOME="$sandbox/home" \
  GEMINI_CLI_SYSTEM_DEFAULTS_PATH="$sandbox/config/gemini-system-defaults.json" \
  GEMINI_CLI_SYSTEM_SETTINGS_PATH="$sandbox/config/gemini-system-settings.json" \
  GEMINI_API_KEY=synthetic-host-recorder GEMINI_TELEMETRY_ENABLED=false \
  GOOGLE_GEMINI_BASE_URL="$model_origin" \
  /usr/bin/sandbox-exec -f "$sandbox/gemini.sb" \
  python3 -B "$repo_root/clients/startup_adapter/session_start.py" \
  --plan "$sandbox/startup-plan.json" --launch \
  "$gemini_bin" --model gemini-2.5-flash --prompt "$synthetic_prompt" </dev/null
```

录制器接收 `/v1beta/models/{model}:streamGenerateContent?alt=sse`。核对首轮 `tools[].functionDeclarations` 中的场景工具，以及次轮实际回传的 `functionResponse` 名称、ID 和对象结果。开工回执中的 `frames` 保留 `systemInstruction.parts` 和 `contents[].parts` 中 Hook 包裹段的位置。和 Hook 的 `model_template_sha256` 对照时，散列覆盖包含 Gemini 转义后的开工段及外层 `<hook_context>` 的实际文本。即使散列匹配，只要请求缺乏独立的会话与开工序号绑定，`startup_delivery` 就保持 `unknown_hook`（`UNKNOWN`），且不创建 `.observed`。另核对退出时同会话的 `SessionEnd` 回执。

钉版参考：[Gemini CLI 配置](https://github.com/google-gemini/gemini-cli/blob/v0.38.2/docs/reference/configuration.md) · [Gemini CLI Hooks](https://github.com/google-gemini/gemini-cli/blob/v0.38.2/docs/hooks/reference.md)。

## 首请求消费见证

启动适配器和录制器共用 `config/startup_hosts.json`。原生与扩展行登记事件入口、Hook 输出、模型协议及输入字段。降级行登记实际模式。可选 `bind` 记录提供一种关联来源及其开工段位置。请求头来源用 `bind.bind_header`，登记 Gemini H-03、Antigravity H-04、OpenCode H-08、ZCode H-10、CodeBuddy H-11 和 Kimi H-12。原生会话来源预留 `bind.session_field`，值为实际出站字段名（如 `prompt_cache_key`）。原生字段仍需实测证明能绑定本次 launch、会话、开工序号和代次。

H-03 与 H-04 的开工段在 `contents[1].parts[0]`，H-10、H-11 和 H-12 的开工段分别位于 `messages[1].content`、`messages[1].content[1]` 和 `messages[2].content`，角色均为 `user`。H-08 的开工段位于 `messages[0].content` 的 `system` 字符串末尾。散列相同的段落在其他位置时判为 `mismatch`。

使用上方 `--launch` 入口和已经限制外网的独立沙箱。录制器在同一私有沙箱以 `--startup-receipts "$sandbox/evidence/hooks.jsonl" --bind-host "$host"` 启动。每次 launch 使用新的计划路径、开工 UUID、回执路径和录制器，计划权限为 0600，回执目录权限为 0700。启动器验证模型配置中的回环 URL，覆盖同名自定义头，并将本次签发摘要写到回执旁。Hook 校验签发后才登记成功读取的原生会话、开工序号与代次。录制器仅保留头摘要、正文摘要及结构化判定。此模式不保存原始正文。

1. 在沙箱配置中把该宿主的模型 profile 指到受控回环模型端点，使用一次性合成 key。先验证该构建确实把请求送到回环端点。按上节启动录制器，分别用 Messages、Responses、Chat Completions 或 Gemini SSE 采集相应宿主的首轮。如果宿主无法锁定回环端点，本轮停在 `HOLD`。
2. 每轮冻结新的不可猜合成标记和任务/见证 ID，分别运行干净开工、恢复及替换标记的反事实对照。记录运行构建、配置摘要、授权目标、启动事件、read slot/package 摘要、Hook stdout 摘要和时序。
3. 启动录制器时传 `--startup-receipts "$sandbox/evidence/hooks.jsonl"`。头绑定模式每次 launch 仅给第一条业务请求写判定。首条失败、缺证或不匹配时均占用首位。独立录制回执须显示 `observed` 才能签收，恢复不补记首投。Codex 的 `prompt_cache_key` 必须与 Hook 会话摘要一致，匹配的开工序号只接受一次。Codex 恢复保留同一会话的 Hook JSONL 和 `.observed`，应得到 `resume_no_reinjection`。缺少可核关联的宿主保留 `UNKNOWN`。
4. 在模型端点接收首个生成请求时散列原始请求字节，并从解析后的模型输入字段定位标记、角色与消息序号。回执绑定同一 session/见证 ID、请求序号、SHA-256 和标记匹配，记录预期的恢复/去重结果。保存必要的合成片段，从回执和日志剔除授权头和 cookie。只收到 Hook ACK 或只在后续请求找到标记时，首请求消费是 `UNKNOWN`。回环端点见证记录宿主投递，§69 实模行为另验。

### H-08 OpenCode CLI 2.4.4 扩展

1. 执行 `opencode --version`，核对 `v2.4.4` 和已审阅的本仓 checkout。插件使用该构建内置的 `@opencode/plugin` 2.4.4 V2 server context API。保持 `clients/startup_adapter/opencode` 与同 checkout 的 Python 适配器相邻。
2. 在隔离配置 `opencode.json` 的 `plugins` 数组加入 `"/绝对路径/clients/startup_adapter/opencode"`。确认该条路径指向已审阅的插件目录，并在适用的 `policies` 中只允许该路径的 `plugin.use`。CLI standalone 会自动加载获准的本地插件。启动前由操作者确认路径和策略；默认加载没有交互式信任确认。
3. 照上文创建私有启动计划，设置 `host=H-08`、`host_build=2.4.4` 与新的开工 UUID、回执路径。计划文件设为 0600，回执父目录设为 0700。使用名为 `local` 的 OpenAI Chat Completions provider，把 `settings.baseURL` 指向受控回环的 `/v1` 并使用合成 key。限制非回环出站。启动器设置 `OPENCODE_CONFIG_PROJECT_DISABLE=1`，避免祖先项目的 `opencode.json` 覆盖 launch 配置中的签发头。由已授权的启动器提供 `HUMAUX_STARTUP_OAUTH_BEARER`，从计划的 `cwd` 执行：

   ```sh
   OPENCODE_CONFIG="$sandbox/opencode.json" \
     HUMAUX_OPENCODE_STARTUP_PLAN="$sandbox/startup-plan.json" \
     python3 -B "$repo_root/clients/startup_adapter/session_start.py" \
       --plan "$sandbox/startup-plan.json" --launch \
       opencode --standalone run --model local/host-recorder "$synthetic_prompt"
   ```

4. 使用 `--bind-host H-08` 检查首个业务请求的 system 字符串和 Hook 回执。录制器依据钉定构建实测的两消息结构、system 摘要和 user 模板排除独立标题请求。恢复检查使用同一私有配置和原计划直接运行宿主并追加 `--continue`，确认无开工段。正常退出后对照 `retired` 回执。读位经撤权拒绝时只能看到 `http_refused`，业务请求不带开工段。保留 `.extension-started` 标记直至本轮清理，防止失败或退场后重新投递。
5. 卸载时先结束 standalone 进程，再从 `plugins` 删除该路径及其专用允许规则，清除启动计划环境变量。确认重新启动没有 H-08 Hook 回执。归档脱敏证据后按下文清理专用状态。

钉版接口：[OpenCode V2 server hooks](https://opencode.ai/docs/build/plugins/server/) · [插件安装](https://opencode.ai/docs/build/plugins/) · [插件策略](https://opencode.ai/docs/policies/)。

### ZCode、Antigravity 与 Grok Build 的免登录回环接法

每次使用隔离 HOME、合成 key 和随机回环端口，拒绝非回环出站。ZCode 与 Antigravity 各用独立录制器、开工计划和 `--startup-receipts "$sandbox/evidence/hooks.jsonl"`。未启用头绑定的探针只记录帧形状和摘要，判定为 `UNKNOWN`。

- H-04 首包绑定使用 `host_build=1.5.24` 与独立 Enterprise Gateway 配置。沙箱的 CLI 设置移除 `modelProvider`，将 `AGY_LLM_GATEWAY_URL` 指向录制器的裸回环 origin，指定 `AGY_LLM_GATEWAY_WIRE_PROTOCOL=genai` 并使用合成 `AGY_LLM_GATEWAY_API_KEY`。用 `--launch` 运行 `agy` 以签发 `AGY_LLM_GATEWAY_HEADERS` 中的 `X-Host-H04-Probe`，录制器传 `--bind-host H-04`。核对 `contents[1].parts[0]` 的 `<USER_REQUEST>` 开工段，动态本地时间放在后续独立的元数据段。
- H-10 首包绑定使用 `host_build=ZCode CLI 0.18.0` 与权限为 0600 的个人 provider JSON。`--launch` 生成该 JSON 的私有副本，在选定 provider 的 `config.api.headers` 写入 `X-Humaux-H10-Candidate`，并把 `ZCODE_PERSONAL_PROVIDER_CONFIG_FILE` 指向副本。录制器传 `--bind-host H-10`，核对 `messages[1].content` 中的 SessionStart 开工段。

运行 Antigravity 1.5.24 的两轮工具场景时，在录制器的场景 JSON 中设置 `"host": "H-04"`。该构建的 Gemini SSE 次轮工具结果位于 `model` content 中，录制器仍核对工具名称、调用 ID 和对象结果。首包开工段仍按登记的 `user` 位置核对。

| 宿主 | 模型配置及启动 | Hook 与复核 |
|---|---|---|
| H-10 ZCode App 4.0.0 内置 CLI 0.18.0 | 用 `ZCODE_PERSONAL_PROVIDER_CONFIG_FILE` 加载个人 provider。设置 `config.api.type=openai-chat-completions`、`config.api.baseUrl=$model_origin/v1`、合成 API key 与 `defaultModelSelection`。将 App 的 `Resources/config/provider/zcode-builtin.json` 复制到沙箱，并将 `ZCODE_BUILTIN_PROVIDER_CONFIG_FILE` 指向副本。执行 `node "$zcode_resources/glm/zcode.cjs" --mode plan --prompt "$synthetic_prompt"`。 | 在沙箱 `~/.zcode/cli/config.json` 的 `hooks.events.SessionStart` 注册同步 `process` Hook，启动适配器返回 `hookSpecificOutput.additionalContext`。首个 Chat 请求见证为 user 消息中的 `<system-reminder>` 开工段。实发 `x-session-id` 与 Hook ID 去掉 `sess_` 后一致，保持会话字段候选。 |
| H-04 Antigravity `agy` 1.5.24 | 沙箱 `~/.gemini/antigravity-cli/settings.json` 设 `{"modelProvider":"gemini"}`。导出合成 `GEMINI_API_KEY`，将 `GOOGLE_GEMINI_BASE_URL` 设为裸回环 origin。执行 `agy --mode plan --model gemini-3.8-flash --print "$synthetic_prompt"`。 | 在 `~/.gemini/config/hooks.json` 的命名组内注册 `SessionStart` 命令。适配器以 `conversationId` 写 Hook 回执，stdout 为 `injectSteps[].userMessage`。对照 Gemini SSE 首包的 user `contents[].parts[].text` 中 `<USER_REQUEST>` 帧。用原 HOME、原计划及 `--resume "$conversation_id"` 恢复，检查原帧在历史中只出现一次。 `PreInvocation` 的探针可以记录事件，适配器入口仅配置给 `SessionStart`。 |
| H-07 Grok Build CLI 2.0.9 | 沙箱 `$GROK_HOME/config.toml` 设 `[models] default = "host-recorder"`，在 `[model.host-recorder]` 设置 `model = "host-recorder"`、`base_url = "$model_origin/v1"`、`api_backend = "chat_completions"`、`env_key = "FIXTURE_PROVIDER_KEY"`，环境变量用合成值。将 Unix bind/listen/connect 许可限于此臂的 `$GROK_HOME`、`$TMPDIR`。在一次性可信项目执行 `grok --trust --model host-recorder --session-id "$session_id" -p "$synthetic_prompt"`。 | 登记为显式档，首包可核原生 `x-grok-session-id` 候选。适配器没有原生开工事件及绑定入口。按 ADR-0142 H1 另行取显式选择、真实授权调用及工具结果进模型的回执。 |

钉版参考：[ZCode 4.0.0 配置](https://github.com/zai-org/ZCode/blob/v4.0.0/apps/zcode-cli/docs/usage/03-config.md) · [ZCode Hooks](https://zcode.z.ai/en/docs/hooks) · [Antigravity CLI Hooks](https://antigravity.google/docs/hooks?tab=cli) · [Grok Build CLI 配置](https://docs.grok.com/build/settings/reference)。

## 停止和清理

`bash "$rig" down "$rig_root"` 停容器并保留本轮数据。归档脱敏的 `evidence/` 后，运行 `bash "$rig" clean "$rig_root"` 清除本轮临时数据、宿主状态和沙箱内的原生凭证存储。若使用独立系统会话的钥匙串，同时删除该次专用钥匙串。合成租户的配额夹具有效期为 24 小时，跨日对照新建 rig。
