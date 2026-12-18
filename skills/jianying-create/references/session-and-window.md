# 会话绑定、异常恢复与窗口助手控制

本参考用于处理 `hostConversationId` 会话绑定、独立续聊、Hub 权限与上下文恢复、工程/页面切换、主动关页取消、401 鉴权区分及多轨分屏/助手面板控制。

## 会话绑定与独立续聊

- **`hostConversationId` 稳定复用**：每个宿主对话生成并复用同一稳定 `hostConversationId`（不每轮重建，不用项目 ID、`taskId` 或剪映当前会话代替）。仅传给声明该参数的工具；`get_task`、`cancel_task`、`respond_interaction` 沿用原 `kind/taskId`，不传 `hostConversationId`。
- **组合入口 vs 独立续聊**：新任务使用 `create_and_submit_task` / `open_and_submit_task`（内部读取绑定会话与上下文）。独立续聊或回执要求的恢复，提交前调用 `get_agent_sessions({kind,projectId或workspaceId,hostConversationId,resumeBoundSession:true})` 恢复原绑定并读取 `boundAgentSessionId`、`activeAgentSessionId`、`context.contextVersion` 与最近公开消息；只查看会话列表时不传 `resumeBoundSession`。用户在剪映手动切到其他会话后回原对话续聊，先恢复原绑定再提交。
- **主动改绑（`switch_agent_session`）**：仅用户明确要求改用另一会话或项目时，调用 `switch_agent_session({kind,projectId或workspaceId,hostConversationId,agentSessionId,expectedAgentSessionId,requestId,confirmed:true})` 并等待真实确认；遇到 `agent_project_binding_mismatch` 先按 `boundProject` 回到原草稿。原绑定未知、已删除、恢复失败或当前会话执行中/待确认时停止提交，不擅自取消任务或换新 `hostConversationId` 绕过。
- **关闭剪映后继续**：用户关闭剪映后说“继续刚刚这个任务”，先查原 `kind/taskId` 真实状态，再用原 `hostConversationId/projectId` 调 `get_agent_sessions(resumeBoundSession=true)` 恢复工程与上下文；不重交原任务，仅按新要求处理未完成部分。

## Hub 权限、上下文恢复与关页取消

### Hub 未开通

操作 Hub 返回 `code=hub_not_authorized` 时，保留原要求与附件，说明“你的账号暂未开通剪映 Hub。我可以改用多轨时间线继续制作。”，必须使用宿主问询工具提供“使用多轨制作”“暂不制作”，等待用户选择（宿主无问询工具时文字列出选项并等待；不弹 Hub 问卷卡或调 `respond_interaction`）。

- 选择“使用多轨制作”：查找或 `create_project({kind:"editor"})` → `open_project` 就绪 → 以原要求和全部附件 `submit_task`（不把 Hub ID 当多轨 ID，不改原 Hub 草稿）。
- 选择“暂不制作”后停止，不创建工程或发起任务，保留原要求。
- 权限查询失败、超时、未登录或不兼容均不得推断为 Hub 未开通。

### Hub 访问上下文恢复（`hub_workspace_context_required`）

按 `userGuidance.recovery.steps` 恢复：以原 `list_projects` 的 `project_id` 调用 `open_project({kind:"hub",projectId,hostConversationId})`，成功后用回执 `workspaceId` 重试原预览或导出（不把 `project_id` 直接填作 `workspaceId`）。此错误仅表示尚未取得访问上下文，不代表 MCP 未连接、工具缺失或需升级；已有有效上下文不重复打开。打开 Hub 链接时优先复用当前对话右侧内置浏览器标签页，确认无浏览器工具或拒绝访问时说明结果并提供链接，不自动切系统浏览器；链接失效时重调 `open_project` 获取新入口。

### 关闭 Hub 页面

仅当宿主已确认用户主动关闭本对话 Hub 标签页或窗口，且已明确告知“停止原任务、保留已有修改、已消耗积分不退”并取得用户确认时，先查原 `kind=hub/taskId`，非终态才调用 `cancel_task({kind:"hub",taskId,confirmed:true})` 并查至停止终态，不自动重开或重提。未完成告知与确认时先询问；网络断连、加载失败、临时隐藏及用户明确要求后台继续均不属于主动关闭，不得据此取消。

## 切换确认与高频错误码恢复

| 错误码 / 状态 | 处理动作 |
|---|---|
| `project_switch_required` | 说明按保存流程关闭当前草稿再开目标草稿，宿主问询“切换草稿/暂不切换”；同意后调 `resumeAction`（`confirmed=true, switchFromProjectId`），就绪后继续 `blockedRequest`。 |
| `tool_page_switch_required` | 告知“当前营销成片内容不会保存，是否切换？”，宿主问询“切换/不切换”；同意后按 `resumeAction`（`switchFromPageToken`）切换，不改走 Hub。 |
| `hub_project_switch_required` | 宿主确认后原样调用 `resumeAction`（`confirmed`/`switchFromWorkspaceId`/`switchToken` 禁手拼）；仅授权该次切换。 |
| `agent_busy` / `editor_task_busy` / `hub_session_busy` | 未提交；查原 `get_task` 仍活跃时问询“等待（推荐）”“停止当前任务”。选停止先说明保留修改且积分不退，确认后 `cancel_task(confirmed=true)` 查至终态；无 `taskId` 则展助手让用户停。 |
| 401 + `agent_service_unauthorized` | 以 `accountStatus` 为准：`logged_in` 客户端已登录、服务鉴权失败；`logged_out` 未登录；`unknown` 待确认。不凭 401 自动弹登录卡或重发，保留已完成内容。 |
| `unknown` / 超时 / Native 重启 | 先查原 `taskId` 或回读草稿，不换 `requestId` 重发；`request_id_conflict` 核对原任务。 |

## 多轨窗口布局与助手面板

- **自动分屏**：由宿主和平台能力决定。支持时，剪映首页或新编辑器首次就绪后自动并排，部分宿主仅支持 Windows 冷启动首页。已运行的剪映不重新布局。助手在左、剪映在右；无法定位助手窗口则跳过。要求保持布局传 `preserveWindowLayout:true`（Hub 不传）。`windowLayout.skipped` 不补调。
- **显式布局（`set_editor_window_layout`）**：仅用户要求调整时调用（`side_by_side`、`right_three_quarters`、`right_two_thirds`、`restore`）。读 `windowLayout.host`：`applied` 为通过；`dispatched` 仅命令已发，核实窗口后再称成功。`fits_available=false` 说明最小尺寸超屏。`restore` 只恢复剪映。
- **助手面板（`set_assistant`）**：默认收起且不覆盖手动展开；需要时按 `kind` 传 `projectId`（editor）或 `workspaceId + agentSessionId`（hub）调 `visible:true/false`，不切会话、不代确认。
