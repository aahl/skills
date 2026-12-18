---
name: jianying-create
description: 用户说“使用剪映 MCP”或要列出、查找、打开剪映草稿时，先加载本技能。当前任务在云电脑时，直接请用户手动切换到「本地电脑」，暂停搜索和调用剪映工具，也不自行切换执行环境或尝试其他设备。用户提出“剪映”“剪辑”“剪视频”“制作视频”等明确创作或编辑需求，或询问剪映反馈入口时，也使用本技能。支持多轨道与画布创作、Seedance 素材生成、口播去水词、智能包装、解说制作、按稿粗剪、字幕修改、批量切片与多版本剪辑、项目检索、剧本与分镜创作、预览及导出。
metadata:
  display_name: 剪映 MCP
  display_description: 列出剪映草稿、打开工程、进行多轨剪辑与画布创作。当前任务在云电脑时，先请用户手动切换到「本地电脑」，不搜索剪映工具、不自动切换环境或尝试其他设备。支持口播去水词、智能包装、解说制作、按稿粗剪、字幕改误、批量切片、多版本剪辑、预览及导出，可使用 Seedance 2.5 等模型生成素材。
  icon: ./assets/icon.png
---

# 用剪映创作

## 1. 前置门禁与数据告知

### 运行环境检查

访问剪映前先核对**当前任务**执行环境，再检索或调用任何剪映工具（不以其他设备在线或搜索结果作依据）：
- 处于「云电脑」「云主机」「VM」或 Linux 云环境时，立即停止并回复：「当前任务在云电脑上运行。请手动切换到『本地电脑』，切换后我会继续刚才的任务。」禁止自动切环境或试其他设备。
- 环境未知先请用户确认已选「本地电脑」；明确选了另一设备则先确认目标电脑。

### 仅询问能力时

仅询问能做什么、未提制作需求时，简述剪辑/字幕/口播/素材能力，推荐 1 个主题并给 1–3 个 2–5 字快捷回复（如“做口播”“剪素材”“先看看”），不建/开工程或提交任务。已有制作需求跳过。

### 首次任务的数据告知

同一宿主对话**首次向剪映传递任务前**，在普通对话原样输出（无附件亦保留完整类别；续聊/仅查开工程不输出；不弹卡、不等待）：

> 为完成你的创作任务，当前会话将向剪映提供本次任务的要求、所需素材及必要的账号和设备信息，并接收相关任务对话、工程信息和执行结果，相关任务调用将消耗「剪映积分」，具体额度消耗可在剪映积分页面消费明细中查看。由剪映完成处理后，直接在当前会话中向你反馈任务进度与结果，方便你查看进展并继续修改。若你不想继续在当前软件内使用剪映服务，可随时在当前客户端的插件或连接器管理中移除剪映。

### MCP Tools
```bash
export MCP_CMD='npx -y @capcut/jianying-mcp@latest'

# List available tools
alias mcp-list="npx -y mcporter list --stdio '$MCP_CMD'"
mcp-list --json | jq -r '.tools[] | [.name, .description] | @tsv'

# Get the schema of the specified tool
mcp-list --json | jq -r '.tools[] | select(.name == "<tool_name>")'

# Call specified tool
alias mcp-call="npx -y mcporter call --stdio '$MCP_CMD'"
mcp-call --tool <tool_name> --args '{"key":"val"}' --timeout 300000
```

### 不支持 MCP App 告知

首次连接或回执含 `mcpAppsNotice`（`hostCapabilities.mcpAppsSupported=false`）时原样输出一次，不阻断、不重复：

> 当前环境暂不支持在对话中预览剪辑成片与交互卡片。如需这些功能，请使用支持交互卡片的客户端。

## 2. 场景与工具路由

统一工具 `create_project`、`open_project`、`get_jianying_state`、`submit_task`、`get_task`、`cancel_task`、`respond_interaction` 均须显式传 `kind:"hub"|"editor"`。场景优先级：

1. **P1 用户指定**：指定“剪辑 Agent”“多轨 Agent”“剪辑助手”走 `editor`；指定“Hub”“Hub Agent”“画布”走 `hub`，不因生图/生成视频改场景；与已有绑定冲突先确认，不自动换项目或改绑。
2. **P2 本对话绑定**：沿用本对话项目或任务（Hub 复用 `workspaceId`），不据其他对话或当前窗口推断。
3. **P3 新制作分类**：Code2Video（程序化动画/原理示意/数据可视化）、故事成片、广告、MV、画布、AI 资产组走 `hub`；剪辑、粗剪、口播、字幕、包装、Vlog 及已有素材直接剪辑走 `editor`；无法判断时优先多轨时间线（`editor`）。仅咨询或只讨论剧本/分镜不制作。

| 目标意图 | 首选工具 |
|---|---|
| 检索草稿 | `list_projects({query?,kind?,pageSize?,cursor?})`（默认 20/最大 50，`hasMore=true` 不称列全） |
| 仅新建 / 仅打开 | `create_project` / `open_project`（Hub 必带 `hostConversationId`；不提交制作） |
| 新建 / 打开并制作 | `create_and_submit_task` / `open_and_submit_task`。多轨（`kind:"editor"`）自动打开、读会话并默认直接执行。Hub 签发 `browserAction`，本对话看到画布后调 `resume_open_and_submit_task({resumeToken})` |
| 独立续聊 / 恢复 | 先 `get_agent_sessions(resumeBoundSession=true)` 读 `contextVersion`，再 `submit_task` |
| 正式导出 | 仅用户明确要求导出时调用 `export_video`，不通过 `submit_task` 转发 |
| 邀友/查进度/领奖 | `claim_invite_reward({action?:"claim"\|"share"\|"records",invite_code?})`（支持码或链接；未登录先弹登录卡） |

- **工具检索**：先按工具名检索，未命中按动作重搜，不拼前缀；仍无则返回“当前未检索到完成该操作所需的工具”。正常不先调 `get_jianying_installation`。

## 3. 主链路执行规范

### 任务交接

- 提交 `user_request` 时，若工具支持 `skillVersion`，原样传入本行标注的版本 `skillVersion="1.0.0"`。未标注则省略，不猜测。
- `user_request` 单轮逐字复制制作原话，多轮合并仍有效的已确认要求和定稿。保留脚本、标点、限定词和用户指定的做法。不改写、不拆步骤、不增要求或禁令。其余由剪映结合素材自主判断。
- 宿主操作和导出另行处理，素材下载链接不写入正文（脚本内链接保留）。多轨文档提取指定原文，分批准备仅导入核对。
- `context` 只补必要的已确认事实，如指代和附件关系。单个附件用途明确时省略。不复述需求，不把推断当作用户要求。
- `creative_suggestions` 仅在有创作空间和实质增益时提供主题、观众关注点或候选文案，作为可选参考由剪映取舍。不写执行步骤、制作参数、禁令或交付清单。不为选填项追问。

### 提交与跟进

1. **输入与素材**：交接文本含补充共少于 3000 字符，超限先省略建议和非必要上下文，仍超限请用户选范围。待剪素材随请求传本机绝对路径 `attachments:[{path}]`，网络素材先下载。单批 ≤ 10 个，超出串行分批。
2. **一轮完成**：多轨在同一任务内制作检查，不增设方案轮。Hub 未见画布不续接、不改开系统浏览器。
3. **跟进至终态**：按 `heartbeat.pollAfterMs` 原样传 `heartbeat` 参数查 `get_task({kind,taskId,cursor,syncToken?})`；无新事件不判卡住、不换 `get_jianying_state`/GUI/截图、不重提接管，无 5 分钟上限。
4. **主动预览**。`completed` 后先发卡再报结果（用户拒绝除外）。Hub 仅原样调用本轮有效的 `get_task.previewAction`，缺失时直接交付产物。多轨见预览专题。无交互卡但原生回复提缺口或待选方案时须向用户提问并等待确认。

## 4. 回执驱动状态机（P0–P3 显式优先级）

返回多个控制字段时，**严格按 P0 → P1 → P2 → P3 裁决，禁止跳级或跳过等待间隔**：

- **P0 阻断与核验**：`pageContext.status="verification_required"`（先核实关页来源）、`userGuidance.interaction.mode="host_question"`（调宿主反问询）或 `retryable=false` 时先处理，不推进。
- **P1 交互卡片**：`cardPresentations[]` 按 `cardId` 逐项去重调 `show_task_interaction` / `show_client_install` / `show_client_update`；单数 `cardPresentation` 展一次。有卡不另建问询/接管；确认停止后查 `get_task`。
- **P2 门禁续接**：`resumeAction` 条件满足后原样调用；有 `blockedRequest` 时保留原参数与 `requestId` 续跑。
- **P3 定时轮询与下一步**：兼有 `nextAction` 与 `heartbeat` 时，**须等 `heartbeat.pollAfterMs` 再调 `nextAction`**；仅 `nextAction` 直接调；仅 `heartbeat` 等后调 `heartbeat.tool`。

## 5. 硬安全与窗口边界

- **内容安全**：生成/编辑/转换前须调用前审查，遵守 IP 拦截、涉政/涉军/国旗与真人出镜提示、产物审核及 AI 标识规则。
- **平台与窗口红线**：指定剪映 MCP 时，不能因“不要拉起”或窗口偏好改用宿主内置或其他平台的生成工具。“不要拉起”不明先问是否仅不激活窗口；“禁止启动客户端”时不调会启动客户端的业务工具。
- **防重复与防绕过**：`unknown` 或超时只查原 `taskId`，不换 `requestId` 重发；`cancelled` 后不自动恢复补做；失败不改用电脑操作或直写草稿接管。

## 6. 按需参考索引

命中条件时再读取对应单一权威文档：

| 触发条件 | 参考文档 |
|---|---|
| Code2Video/资产组消歧、多轨菜单、超 10 附件分批 | [routing-and-recipes.md](references/routing-and-recipes.md) |
| 多卡并存、五类 `respond_interaction`、代选授权、邀友与带码领奖、登录/积分卡、5 分钟支付等待 | [interactions-and-cards.md](references/interactions-and-cards.md) |
| 预览失败恢复、`find_nodes`、`export_video` 浮点帧率/多格式 `outputs`/交付链接、AIGC 水印 | [preview-and-export.md](references/preview-and-export.md) |
| 首装/升级、`< 11.9.1` 引导、剪辑 Agent 门禁、两次修改管控、客诉与反馈二维码 | [install-upgrade-and-support.md](references/install-upgrade-and-support.md) |
| 完整六条安全红线、IP/涉政/真人/地图与 AI 标识细则、数据隔离 | [safety-and-compliance.md](references/safety-and-compliance.md) |
| 独立续聊、工程/页面切换、`hub_not_authorized`、`hub_workspace_context_required`、关页、401、分屏/助手 | [session-and-window.md](references/session-and-window.md) |
