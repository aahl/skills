# 交互卡片、确认接口与登录支付等待

本参考用于处理 MCP App 交互卡片、五类 `respond_interaction` 对话确认、登录与新人礼积分卡、支付等待及客户端安装/更新卡。

## 卡片展示与防重复问询

- **文字 vs 卡片分工**：普通受理、进度和完成只用文字说明；仅当回执含 `cardPresentations[]` 或 `cardPresentation` 时，按其中参数调用对应展示工具（`show_task_interaction` / `show_client_install` / `show_client_update`），每张卡按 `cardId` 仅展示一次，不提交或推进任务。
- **多卡并存（如问卷 + 停止确认卡）**：当回执同时存在 `cardPresentations[]`（例如原问卷卡与停止提示卡 `host_ui_notice`）时，必须逐项按 `cardId` 去重展示，不可因已展示单卡而吞掉停止确认卡；用户确认停止后仍须查询原 `get_task` 核实真实停止终态。
- **不另建宿主确认**：已有登录、充值、会员、素材授权、口播稿等 MCP App 卡片时，同一事项仅由原卡片承接；展示前后及轮询均不调用宿主问询工具、`request_user_input` 或操作电脑接管，不另建“去操作/已完成”底部确认，不要求用户回复“已完成”。卡片加载失败时如实说明并保留原任务。
- **独立宿主问询例外**：上述限制不适用于工具明确要求的独立宿主问询（`hub_not_authorized`、任务忙碌、工程/页面切换、版本升级）及无卡终态回复提缺口时的反问确认。
- **资产预览非待确认**：`interaction.type=assets` 且 `requiresUserAction=false`（或 `status=preview` / 历史 `active`）仅展示现有素材，不代表等待用户操作；按原 `heartbeat` 继续查 `get_task`，不要求用户寻找确认按钮或回复“继续”。

## `respond_interaction` 五类确认规范

调用前必须先查原 `get_task` 核对当前 `interactionId`、版本与内容，字段严禁跨类型混用：

| `interactionType` | 适用场景 | 关键参数与边界 |
|---|---|---|
| `questions` | Hub（及多轨）反问询问卷 | `{kind,interactionType:"questions",taskId,interactionId,requestId,expectedRevision,actionId,answers?}`。默认展示卡片；用户在当前对话明确作答时核对后回传，答案含糊或缺项先澄清，不把“继续”当作答案。 |
| `script` | 多轨口播稿与音色 | `{kind:"editor",interactionType:"script",taskId,interactionId,requestId,voice?}`。返回 `cardPresentation` 必须先 `show_task_interaction` 展示真实文稿与音色下拉框，不在聊天重抄全文或文字菜单替代；用户明确确认或授权代选时回传候选音色，改稿请去剪映。 |
| `commerce` | 积分消耗确认 | `{kind,interactionType:"commerce",taskId,interactionId,requestId,confirmed:true,confirmationRevision}`。仅 `commerce.action="confirm"` 且 `canConfirm=true` 可用；费用变化或新费用须重新确认。“继续”或偏好代选不代表积分授权；不代办会员开通、充值付款或系统授权。 |
| `generation` | Hub 询问模式生成/角色资产确认 | `{kind:"hub",interactionType:"generation",taskId,interactionId,requestId,expectedRevision,actionId:"approve"\|"cancel",generationAttemptIds?}`。仅卡片展示后用户在本轮明确确认/取消时调用；创作首句、问卷答案、“继续”和历史消息不构成确认。 |
| `permission` | Hub 仅本次操作权限确认 | `{kind:"hub",interactionType:"permission",taskId,interactionId,requestId,expectedRevision,actionId:"approve"\|"reject",operationRevision}`。同样禁止用浏览器或电脑操作代点“生成/确认”，禁止切自动模式绕过。 |

- **Hub 问卷代选授权**：仅当用户在当前对话明确说“这次你替我选择 / 后续问卷自动帮我选”时，才可按真实题目、选项和用户目标代答 `questions`；不跨任务沿用，撤回即恢复弹卡，严禁用于代替生成、付费、删除、覆盖、登录或系统授权。

## 邀友得积分与登录支付等待

- **邀友分享与进度（`claim_invite_reward`）**：`action=share` 邀请好友/分享链接，`action=records` 查询我的邀请进度与累计积分，均按 `cardPresentation` 展卡一次；不可展示只说明原因。
- **带码领奖（`claim_invite_reward`）**：`action=claim`（默认）提交用户邀请码（旧登录奖传空串）；已登录同屏展到账卡，未登录在原卡查回执，不重发。`370405` 仅报已到账金额。

1. **登录卡片（`get_jianying_login_state`）**：登录卡片展示后，仅按回执 `heartbeat` 静默调用 `get_jianying_login_state({cardId})`。返回 `processing` 时继续等待查询；不调用其他工具，不用 GUI/浏览器/截图/日志/CLI 查态，不追加聊天提示或要求用户回复“继续”。
2. **新人礼积分卡片**：返回 `reward_pending` 且带 `cardPresentation` 时，调用 `show_task_interaction` 展示一张无按钮积分卡。积分卡无需用户确认：展示回执返回 `rewardStatus=displayed` 与 `nextAction` 后，立即按 `nextAction` 调用原工具一次（保留完整参数、`requestId`、会话与附件），仅回执仍带 `heartbeat` 时续查；展示与等待全程保持静默。无积分卡且原请求未执行时按 `originalRequest` 续接一次，已有 `recoveryResult` 则直接按结果继续。
3. **会员开通、充值与支付等待**：卡片展示后不结束本轮，按原 `heartbeat` 持续查询原 `kind/taskId`，**单轮最多 5 分钟**，不重复发卡或重提任务。条件满足由剪映续办，未收到成功不等于支付失败。超过 5 分钟保留任务、要求和素材，提示用户处理后在原对话回复“继续”再查询；仍未满足先告知原因，用户确认后再开一轮。
4. **边界**：问卷和文稿仍等待用户作答或明确授权，不以轮询代替确认；没有 `heartbeat` 时不编造轮询接口。登录、付款与系统授权始终由用户在原生界面完成。

## 客户端首装与更新卡片

当业务工具返回客户端安装或更新卡片指令时，原样按回执 `cardId` 调用 `show_client_install({cardId})` 或 `show_client_update({cardId})` 展示对应卡片，不自行拼接 `cardId` 或提前猜测调用；安装与升级文案细则见 [安装、升级与客诉支持](install-upgrade-and-support.md)。
