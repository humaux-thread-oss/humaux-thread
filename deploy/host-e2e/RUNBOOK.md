# 第二批宿主本地联调

## 启动网关和 S-M6 自检

前置条件为 Apple silicon、运行中的本地 Docker Desktop、共享给 Docker 的 `/Volumes/data`、GitHub CLI、Python 3 和 Node.js 24.15.0。每次实验使用新目录，联调固定占用宿主的 `127.0.0.1:18171`。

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

每种宿主每种表面建独立目录。以下以 Codex 为例，`host` 可改为 `claude` 或 `qwen`。记录实际宿主 build，也记录启动前后的配置摘要。CLI 从干净工作目录启动，IDE/桌面要用独立实例重新证明生效的配置路径。

```sh
repo_root=$(pwd -P)
host=codex
sandbox="$rig_root/$host"
mkdir -m 700 -p "$sandbox"/{home,cwd,tmp,xdg-config,xdg-data,xdg-cache,xdg-state,config,runtime,evidence}
host_env() {
  env -i PATH="$PATH" HOME="$sandbox/home" TMPDIR="$sandbox/tmp" \
    XDG_CONFIG_HOME="$sandbox/xdg-config" XDG_DATA_HOME="$sandbox/xdg-data" \
    XDG_CACHE_HOME="$sandbox/xdg-cache" XDG_STATE_HOME="$sandbox/xdg-state" \
    CLAUDE_CONFIG_DIR="$sandbox/config" CODEX_HOME="$sandbox/config" \
    QWEN_HOME="$sandbox/config" QWEN_RUNTIME_DIR="$sandbox/runtime" \
    QWEN_CONVERSATIONS_DIR="$sandbox/runtime/conversations" "$@"
}
```

Codex 在本轮 `config.toml` 中设置 `mcp_oauth_credentials_store = "file"`。所有宿主用本轮合成模型 key，若实际构建要求读取或写入系统账号存储，该表面改用隔离的系统会话后再验。

在 `$sandbox/crypto` 保存以下启动器并 `chmod 700`。将两个占位符替换为当前 checkout 和 rig 的绝对路径。

```sh
#!/bin/sh
set -eu
[ "$1" = startup-adapter-crypto ]
exec bash '/绝对路径/deploy/host-e2e/rig.sh' crypto '/绝对路径/host-e2e.XXXXXXXX' "$2"
```

签发本次合成测试专用的 Ed25519 版本 1、2，将同一 checkout 的 manifest 散列作为预期合同。记录安装、升级、回滚状态和签名验证回执。

```sh
contract=$(shasum -a 256 contracts/mcp/manifest.json | cut -d ' ' -f1)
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

在沙箱的配置目录注册同一绝对路径的 `SessionStart` command。Claude Code 和 Qwen 写 `settings.json`，Codex 写 `hooks.json`。用宿主原生信任界面审核命令，在新开和恢复各读一份实际事件。

```json
{
  "hooks": {
    "SessionStart": [
      {"hooks": [{"type": "command", "command": "/绝对路径/host-e2e.XXXXXXXX/codex/session-start"}]}
    ]
  }
}
```

`session-start` 的 stdin 是宿主事件。校验事件、当前工作目录和会话后，把身份交给本轮批准的可信启动桥。该桥需返回普通 Context 原始字节、reference 原始字节（可为空）、read receipt 和 `server_clipped`。包装的核心如下。引导脚本将 `repo_root`、`sandbox` 和合同散列写为此轮固定绝对路径和常量，再把 wrapper 设为可执行文件。

```python
import json
import sys

sys.path.insert(0, str(repo_root / "clients/startup_adapter"))
from package import compose_active

base, wire, receipt = compose_active(
    sandbox / "config/profile.json", base_bytes, base_status, reference_bytes, read_receipt,
    host=host_id, server_clipped=server_clipped,
    trust_key=(sandbox / "releases/test-publisher.pub").read_bytes(),
    expected_contract=contract, crypto_tool=sandbox / "crypto",
)
with (sandbox / "evidence/hooks.jsonl").open("a") as log:
    log.write(json.dumps({"witness_id": witness_id, "session_id": session_id, **receipt}) + "\n")
if wire is not None:
    sys.stdout.buffer.write(wire)
```

保留普通 `base` 在宿主自己的开工路径上。无 hook 字节时 stdout 留空，诊断走 stderr。

当前 checkout 的 `GatewayMcpApplication::{begin_startup,read_startup,retire_startup}` 由进程内边界测试调用。此 rig 对外提供标准 MCP Context，S-H1 可信开工读的宿主传输由后续宿主卡接入。可用 S-H2 测试夹具独立试装和检验 framing，回执标 `FIXTURE`。Qwen 的 S-H2 宿主模板当前返回 `budget_unknown`，签名安装和 Qwen 的实际注入证据分别签收。H-01 执行归 Claude 车道。

厂家配置参考：[Claude Code hooks](https://code.claude.com/docs/en/hooks)、[Codex hooks](https://developers.openai.com/codex/hooks)、[Qwen hooks](https://qwenlm.github.io/qwen-code-docs/en/users/features/hooks/) 和 [Qwen 环境变量](https://qwenlm.github.io/qwen-code-docs/en/users/configuration/settings/)。

## 无登录宿主模式

模型后端默认用回环录制端点，使用合成数据和假 key，模型费用为零。MCP 仍按上文走本地合成 workspace 的授权；模型账号和 rig 的 OAuth 是两条路径。需要实模行为对照时另报模型预算，等批准后单独运行。

每个宿主、表面和对照使用新的沙箱目录和录制进程。复制示例场景到本轮沙箱，填入已授权的 MCP 工具在模型请求目录中的准确 wire name 和参数。示例调用 `context` 的 `assemble`，按当前 MCP 合同在需要时加入本轮合成 `workspace_id`。Codex Responses 的命名空间工具用 `<namespace>__<function>` 填写，例如 `mcp__humaux__context`。录制器依据首请求目录核对，回复分别携带 `namespace` 和子函数名。第一条生成请求须已暴露该工具，否则返回 422，并保留首条请求供排查。移除 `tool` 可做不调用工具的反事实对照。

```sh
cp "$repo_root/deploy/host-e2e/model-scenario.json" "$sandbox/model-scenario.json"
# 在这里按本轮工具目录编辑沙箱内的场景副本，然后在独立终端保持录制器运行。
python3 -B "$repo_root/deploy/host-e2e/model_recorder.py" \
  --scenario "$sandbox/model-scenario.json" --evidence "$sandbox/evidence/model"
```

录制器打印本轮 `http://127.0.0.1:<port>`。把该地址填入下例的 `model_origin`。录制目录最后一级必须全新，退出用 Ctrl-C，下一次运行另建目录。

- **Claude Code** 通过 `host_env env ANTHROPIC_BASE_URL="$model_origin" ANTHROPIC_API_KEY=dummy-key DISABLE_NONESSENTIAL_TRAFFIC=1 DISABLE_AUTOUPDATER=1 ENABLE_TOOL_SEARCH=false claude -p "$synthetic_prompt"` 启动。Base URL 末尾不加 `/v1`。需要跳过首次设置界面的构建，沿用 `tests/clients/terminal_clients.py` 的本地合成初始化；本卡的参考协议测试不启动 Claude Code。
- **Codex** 将以下设置合入沙箱 `$sandbox/config/config.toml` 的对应表和根键。用 `host_env env HOST_RECORDER_KEY=dummy-key codex exec --skip-git-repo-check "$synthetic_prompt"` 从沙箱工作目录启动。
- **Qwen** 在沙箱 `$sandbox/config/settings.json` 设 `security.auth.selectedType` 为 `openai`。用 `host_env env OPENAI_BASE_URL="$model_origin/v1" OPENAI_API_KEY=dummy-key OPENAI_MODEL=host-recorder QWEN_USAGE_STATISTICS_ENABLED=false qwen -p "$synthetic_prompt"` 启动。若构建需要显式模型条目，沿用 `tests/clients/client_probes.py` 的 `modelProviders.openai`，将 `baseUrl` 指到 `$model_origin/v1`。

```toml
model = "host-recorder"
model_provider = "host-recorder"
cli_auth_credentials_store = "file"
mcp_oauth_credentials_store = "file"
web_search = "disabled"

[model_providers.host-recorder]
name = "Host Recorder"
base_url = "http://127.0.0.1:<port>/v1"
env_key = "HOST_RECORDER_KEY"
wire_api = "responses"
requires_openai_auth = false
supports_websockets = false
```

沿用上节的 `env -i`、全新 HOME、XDG、宿主配置和运行目录，从 `$sandbox/cwd` 启动。只用已安装、钉版的可执行文件，沙箱内只配置本地模型和合成 MCP。不要复制现有账号文件、`.env`、项目配置或连接器。验证宿主时在仅允许回环的测试环境运行；需要系统钥匙串的构建用干净系统会话。CLI 配置未被 IDE 或桌面实际读取、或宿主不能锁定回环时，该表面保持 `HOLD`。

`*.body` 保存原始 HTTP 请求体字节，配对的 `*.json` 保存请求目标、时点、SHA-256、保留的头和生成序号。Authorization、代理授权、API key 和 Cookie 头不保存。原始正文只允许合成材料，归档前再核对内容和可见范围。目录查询和 token 计数的生成序号为 null。用 `turn: 1` 对照同次 Hook 的标记在实际输入字段的位置，`turn: 2` 对照同一 tool call ID 和 MCP 结果。只有看到工具调用回执才能确认真实 MCP 执行。容器的参考对照验证录制和协议，真实宿主 Hook、授权 MCP 及 §69 实模另按 ADR-0142 验收。

厂家配置参考：[Codex model providers](https://developers.openai.com/codex/config-reference) · [Qwen OpenAI-compatible provider](https://qwenlm.github.io/qwen-code-docs/en/users/configuration/model-providers/) · [Anthropic Messages streaming](https://platform.claude.com/docs/en/build-with-claude/streaming)。

## 首请求消费见证

1. 在沙箱配置中把该宿主的模型 profile 指到受控回环模型端点，使用一次性合成 key。先验证该构建确实把请求送到回环端点。按上节启动录制器，分别用 Messages、Responses 或 Chat Completions 采集相应宿主的首轮。如果宿主无法锁定回环端点，本轮停在 `HOLD`。
2. 每轮冻结新的不可猜合成标记和任务/见证 ID，分别运行干净开工、恢复及替换标记的反事实对照。记录运行构建、配置摘要、授权目标、启动事件、read slot/package 摘要、Hook stdout 摘要和时序。
3. 在模型端点接收首个生成请求时散列原始请求字节，并从解析后的模型输入字段定位标记、角色与消息序号。回执绑定同一 session/见证 ID、请求序号、SHA-256 和标记匹配，记录预期的恢复/去重结果。保存必要的合成片段，从回执和日志剔除授权头和 cookie。只收到 Hook ACK 或只在后续请求找到标记时，首请求消费是 `UNKNOWN`。回环端点见证记录宿主投递，§69 实模行为另验。

## 停止和清理

`bash "$rig" down "$rig_root"` 停容器并保留本轮数据。归档脱敏的 `evidence/` 后，运行 `bash "$rig" clean "$rig_root"` 清除本轮临时数据和宿主状态。合成租户的配额夹具有效期为 24 小时，跨日对照新建 rig。
