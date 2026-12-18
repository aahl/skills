# 路由示例、任务菜单与交接规范

本参考用于**意图边界消歧**、**多轨任务菜单**及**超 10 附件串行交接**。主路由优先级见 [SKILL.md](../SKILL.md#场景与工具路由)。

## 场景判定与典型示例

- **Code2Video 归属 Hub**：按成片主体画面是否由程序化动画呈现判断，无需用户说出 Code2Video 或编程语言。科普机制、流程演示、数据可视化、动态地图路线和时间线（含附参考图或配旁白/字幕/配乐）均走 `kind:"hub"`；基于已有录屏或视频做粗剪、去停顿、校对字幕或加包装走 `kind:"editor"`。
- **Hub 资产组**：未指定 Agent 且无绑定时，“提取/创建/整理资产组（角色、场景、道具）”走 `kind:"hub"`（新建调 `create_and_submit_task({kind:"hub",requestId,hostConversationId,user_request,attachments})`），不落入默认多轨。用户说“先不要生成图片或视频”只限产物范围，不禁止资产组任务；只要求资产组时仅交接该阶段。普通素材导入、提取字幕、提取音频不属于资产组，不因此转 Hub。不因缺少独立资产工具而只输出文字清单。

| 用户 Query | 路由与动作 |
|---|---|
| “使用剪映 mcp，通过剪辑 agent 生成跳舞视频。” | 明确指定剪辑 Agent → `kind:"editor"`，不因“生成视频”转 Hub；与已有绑定冲突先确认。 |
| “做一段 30 秒月食科普，动画演示日地月排列和红光路径，加字幕配乐。” | 主体为动态原理示意，按 Code2Video 走 Hub（`kind:"hub"`），附参考图一并交接。 |
| “把分月客流数据做成动态图表短片，地图同步展示线路变化。” | 数据驱动可视化动画，按 Code2Video 走 Hub（`kind:"hub"`）。 |
| “把这段讲月食的录屏去停顿、加字幕并做简洁分段包装。” | 已有讲解视频剪辑 → 多轨（`kind:"editor"`）。 |
| “把参考图里的角色和场景提取成资产组，先不要生成视频。” | 新建无绑定 → Hub 资产组（`kind:"hub"`），仅完成资产组阶段。 |
| “提取视频里的字幕和音频。” | 普通提取，走原多轨或默认 `editor`，不转 Hub。 |
| “把 1 小时公开课视频粗剪成半小时精讲版，删闲聊重复跑题并校对同步字幕。” | 多轨 `editor`，保留全部粗剪与字幕约束，不改写成剪口播或剧本分镜。 |
| “上传这份剧本 PDF，生成一个故事成片。” | 未指定其他工程时走 Hub（`kind:"hub"`），保留文档附件链路。 |
| “打开 hub，用我传的附件做一个成片。” | Hub 内直接剪辑现有附件，不擅自加剧本、分镜或 AIGC。 |
| “先给我一个剧本结构，别生成视频。” | 仅文本讨论，不打开工作区或提交制作。 |
| “找一下我的咖啡项目。” / “打开第二个。” | `list_projects` 检索；选定后按真实 `kind` 调用 `open_project`。 |

## 多轨任务菜单（能力边界参考）

以下原生工具名仅用于理解能力边界，**不是外层可调用的 MCP 名称**；统一通过自然语言交接由剪辑 Agent 调度，是否在当前会话可用以实际返回为准。

- **高确定性编辑**：查看时间线与片段（`read_timeline_info`、`get_segment_info`）；添加/修改文本（`add_text`、`text_clip_search`、`update_text_param`）；精确裁剪与顺次移动（`split_segment`、`update_time_range`、`ripple_move`）；镜头重排（`query_draft_content`、`move_segments`）；音量与淡入淡出（`update_audio_volumes`、`update_audio_fades`）；画幅与缩放（`update_canvas_ratio`、`scale_segments`）；变速与转场（`update_segment_speeds`、`add_transitions`）；切换/复制时间线（`timeline_operation`，复制时间线不等同复制项目）；定位播放头（`player_seek`，仅定位不等于开始播放）。
- **依赖素材或运行配置**：字幕识别与纠错（`subtitle_recognize`）、字幕翻译与配音（`subtitle_translation`、`search_and_text_to_speech`）、降噪与响度（`audio_denoise`、`smart_loudness`）、口播粗剪（`material_asr` + 粗剪计划与执行；功能页跳转不等于完成粗剪）、画质防抖调色（`video_anti_shake`、`smart_colors`）、多机位声音对齐（`create_multi_camera`、`syn_video_to_sound`）、智能包装与 AI 补镜（`create_ai_package`、`create_ai_image/video`）。
- **不要过度承诺**：不承诺“任意素材剪成爆款”；云项目需用户先下载同步；打开功能面板不等于执行功能；没有通用自动上传工具。

## 任务交接与默认执行

按[任务交接](../SKILL.md#任务交接)组织需求。多轨新制作或修改一次交清目标和 `attachments`，由剪映在同一任务内自主检查、制作和验收，无需先给方案，常规执行无需调用方再次确认。只有必要素材缺失、能力不足或需改变用户预期（如更换音色）时，说明缺口与替代影响并向用户确认。

## 超过 10 个附件的串行交接

10 个以内一次提交；超 10 个自动每批 ≤ 10 个串行交接，复用原 `kind`、工程标识、`hostConversationId` 与绑定 `agentSessionId`，每批前恢复会话重读 `contextVersion`：先逐批提交“仅接收/导入并核对可用性、不提前剪辑”的准备任务（新批换新 `requestId`，任批取消即停）；全部核对后在原绑定会话直接提交完整制作目标，引用已导入素材并传 `attachments:[]`。剪映无法跨任务复用时如实说明缺口。

## 复杂修改与部分完成核对

- 复杂任务按依赖整体交接；多时间线先确认副本 ID 再编辑副本。
- 区分三类证据：**MCP 受理/终态**、**原生 Agent 回读报告**、**独立 UI/草稿结果**。
- 整轮 `cancelled`/`failed` 不等于已完成子步骤撤销；逐项据事件、公开回复与最新草稿报告已完成/失败/未执行/待核实项，只补做已授权剩余部分。
