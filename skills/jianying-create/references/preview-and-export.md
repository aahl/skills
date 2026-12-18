# 预览、正式导出与产物交付

本参考用于处理成片预览卡片、Hub 多成片消歧、正式导出参数、多格式产物组件、视频交付链接及 AIGC 水印设置。

## 工程与成片预览（`preview_video`）

三类输入（工程 `projectId`、Hub `taskId`/`workspaceId`、独立文件 `videoPath`）严格互斥，均不触发导出：

- **多轨主动预览**。本轮 `get_task` 已 `completed` 且可播时间线已入轨素材或修改画面、字幕、音频时，原样调用 `get_task.previewAction`（含 `previewSnapshotId`），缺失时才用 `preview_video({projectId})`。
- **Hub 单独预览**。用户要求查看已有成片时，向 `preview_video` 传原 `taskId` 或 `workspaceId`，多成片在同卡内切换。
- 同轮不重复发卡。用户拒绝、仅打开或查询、只读方案、剧本或问卷确认、空时间线或只有未入轨素材时不自动发卡。
- **单独预览与快照核对**：单独要求预览可复用目标工程 `get_jianying_state({kind:"editor"}).preview.previewSnapshotId` 调用 `preview_video({previewSnapshotId})`，不可混用其他工程快照或自行编造元数据。未打开工程默认绑定主时间线；多轨准备卡片仅展示封面，不为准备卡片提前打开/切换工程或开始播放，点击播放后才连接 Qt 主播放器，切换工程/时间线或重启后在原卡片点击重连，不另发新卡。
- **预览失败边界**：返回 `preview_metadata_unavailable` 等错误时，说明“剪辑已完成，预览暂未准备成功”及真实错误，保留原 `projectId` 恢复后重试；严禁读取 `ai_material` 或素材目录的 MP4 改传 `videoPath` 冒充工程预览，不自动导出或重新生成替代。`videoPath` 仅在用户明确要求预览独立素材或已导出文件时使用。
- **Hub 画布查看与播放验收**：验收播放需核对真实画面，出现 `Data Not Found`、素材占位图或黑屏须如实报告；准备卡片成功不等于实际播放成功。Hub 网页中已有时间线须从画布对应成片节点进入，底部工具栏“成片预览”是新建入口，查看时不点击新建。

## 正式导出（`export_video`）

只有用户明确要求导出或调整导出设置时调用 `export_video`，不通过 `submit_task` 转发导出，不扫描缓存或复制素材冒充正式导出：

- **参数隔离**：多轨传 `{projectId,requestId,confirmed:true,...}`；Hub 传 `{taskId}` 或 `{workspaceId,videoId?,exportJobId?,...}`（不传 `projectId`/`requestId`/`confirmed`）。已有 Hub 草稿尚未获取 `workspaceId` 时，先按 `list_projects` 的 `project_id` 调用 `open_project({kind:"hub",projectId,hostConversationId})` 拿到 `workspaceId`，不要求用户提供 `taskId`；已有则直接复用。
- **Hub 多成片消歧（`find_nodes`）**：当 Hub 草稿存在多个成片候选时，调用 `find_nodes({kind:"hub",workspaceId,hostConversationId,mode:"node_type",node_type:"editing_agent"})`，根据 `source_node_id`、`instruction` 和 `result_application_status` 核对目标，将返回的 `video_id` 原样传给 `export_video.videoId`（不用 `node_id` 或猜测拼接），仍有歧义先问用户。
- **浮点帧率与选项**：标题、目录、分辨率、格式和帧率直接传给 `export_video`；`23.98`、`23.976`、`29.97`、`59.94` 等浮点帧率原样透传不取整（`23.98` 由剪映匹配约 `23.976fps` 档位，客户端不支持时报错不改整数）。
- **复合请求与阻塞恢复**：“制作完成后导出”先交接制作并核实结果，再独立调用 `export_video`。返回 `running` 时保持原参数按 `heartbeat` 持续查询 `export_video`；遇到登录或权益阻塞交由用户处理后仅重试导出，不自动购买、不重新剪辑；已受理或结果未知先查原回执或核对原文件，不重复启动。卡片上的手动导出按钮打开原生面板，仍需用户在剪映内确认。

## 产物交付规则

1. **多格式产物导出（多轨 `outputs`）**：用户明确要求音频、GIF、字幕或多类产物时，仅传所需类型（如 `outputs:["audio"]` / `["subtitle"]`，不额外夹带未请求类型；Hub 暂不支持 `outputs`）。终态逐项核对 `artifacts`，仅 `status=ready` 为真实交付，并原样调用每项 `previewAction`（`preview_export_artifact({artifactId})`）展示组件，每项一次。部分失败如实说明缺项，不扫描目录补齐；组件加载失败不否定已验证导出，不重复导出。本分支优先于下方仅视频交付规则。
2. **仅视频导出交付（未指定 `outputs`）**：完成后交付 `videoPath` 对应文件并使用回执 `fileName`，同时原样输出 `openJianying.markdown` 作为“打开剪映”文字链接（保留完整本地 HTTP `openJianying.url` 及片段签名，不改写为 `videocut://`）。若 `openJianyingUnavailable=true`，说明入口暂不可用但仍交付文件。不用纯文字冒充链接、不展示按钮组件、不自动点击链接、不自动追加预览，导出即结束；仅用户明确另要预览导出文件时，才调用 `preview_video({videoPath})`。无真实可读 `videoPath` 或本轮 `ready` 产物时不得宣称交付成功。

## AIGC 水印设置

仅当用户主动询问 AIGC 水印或要求调整时，指引前往剪映右上角「设置 → 全局设置 → 剪辑 → AIGC水印」自行操作；不主动推荐关闭、不代改开关，且不得用于去除或规避 [安全约束](safety-and-compliance.md) 要求的必要 AI 标识。
