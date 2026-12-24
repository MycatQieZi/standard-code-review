# 审计输出与增量快照数据结构

> 本文是 `manifest/latest/issues/changes/review_plan/recheck/delta_findings/delta_report/pipeline/summary_report` 的数据结构说明。
> 自动化消费者必须读取 JSON，不得从 Markdown 或 HTML 的自然语言结论反推机器状态。

## 一、通用约定

### 1.1 权威关系

| 数据 | 权威用途 | 主要生产者 | 主要消费者 |
|---|---|---|---|
| `manifest.json` | 本轮身份、兼容、commit 绑定和覆盖 | `audit_snapshot.py` / 流水线 | 增量调度、发布、审计人员 |
| `latest.json` | 最新已发布快照指针 | `audit_snapshot.py` | 下一轮审计 |
| `issues.json` | 稳定问题身份和生命周期 | `audit_snapshot.py` | 复核、整改、汇总 |
| `changes.json` | 基线到目标的 Git 变更 | `git_changes.py` | 增量规划、报告 |
| `review_plan.json` | 重扫、继承、未审查及回退范围 | `incremental_planner.py` / 增量流水线 | 局部引擎、报告 |
| `recheck.json` | 历史问题证据复核 | `incremental_planner.py` | 台账、增量报告 |
| `delta_findings.json` | 本轮局部规则初筛 | `audit_engine.py` | 基线合并、增量报告 |
| `delta_report.json` | 本轮变化及增量结论 | `incremental_pipeline.py` | 审计、整改、CI |
| `pipeline.json` | 各步骤执行状态 | 全量/增量流水线 | 报告、排错、发布 |
| `summary_report.json` | 当前整改待办 | `summary_report.py` | 整改负责人、项目管理人员 |

Markdown 和 HTML 仅为呈现副本，不覆盖上述 JSON。根目录下的报告是最新 run 的兼容副本，权威证据位于 `runs/<run_id>/`。

### 1.2 字段与版本规则

- JSON 顶层 `schema` 存在时，消费者应先校验其值。
- 当前运行时不保证拒绝所有错误 schema：baseline 定位主要使用 `latest.run_dir`。外部消费者必须自行校验 latest/manifest/issues 的版本与指针一致性。
- 新增可选字段属于向后兼容扩展；消费者应忽略不认识的字段。
- 删除字段、改变字段含义或改变状态语义属于不兼容变化，必须评估是否强制重新全量。
- 规则库、检测器、审计级别、上下文或范围变化，以 `manifest.compatibility` 判定，不得仅凭 JSON 仍能解析就继承。
- 时间使用带时区的 ISO 8601 字符串；源码证据路径优先使用项目相对路径。
- 示例均为最小合法结构，不包含真实凭据或完整项目证据。

## 二、manifest.json

[合法示例](examples/manifest.example.json)

顶层 `schema = code-audit/manifest/v1`。

| 字段 | 类型 | 说明 |
|---|---|---|
| `run_id` | string | 不可变轮次 ID，通常为目标 commit 前 12 位加 UTC 时间 |
| `audit_mode` | `full` / `incremental` | 持久化执行模式；CLI 的 `auto` 不会原样写入 |
| `generated_at` | string | 生成时间 |
| `project` / `root` | string | 项目名和被审目录 |
| `target_commit` | string | 本轮目标 commit；非 Git 可为空 |
| `commit_bound` | boolean | 是否满足可信 commit 绑定；不是“报告存在 commit”那么简单 |
| `baseline_run_id` / `baseline_commit` | string | 增量轮次继承的直接基线 |
| `root_full_audit_id` | string | 当前增量链对应的全量锚点 |
| `compatibility` | object | 规则、检测器、级别、上下文和范围兼容信息 |
| `coverage` | object | 当前源码、实扫、继承、未审查和未重跑检测器 |
| `artifacts` | string[] | 本 run 的产物文件名 |
| `scan_mode` | `commit_snapshot` / `worktree` | 全量扫描来源；增量快照可不重复该字段 |
| `delta_conclusion` | string | 增量结论摘要，存在时仅为本轮增量口径 |
| `commit_binding_errors` | string[] | 无法可信绑定的原因，存在时必须保留 |
| `legacy_import` | boolean | 是否由旧版 JSON 产物导入 |

`compatibility` 关键字段：

- `rules_version`、`rules_sha256`
- `taxonomy_sha256`
- `detectors_sha256`
- `level`、`context`、`scope`

`coverage` 关键字段：

- `source_files`：当前有效快照源码清单。
- `scan_files`：本轮实际扫描文件。
- `inherited_files`：本轮未重扫、继承基线的文件。
- `not_reviewed`：未审查对象及原因。
- `not_rechecked_detectors`：本轮未重新执行的非局部检测器。
- 全量 coverage 还可能出现内层 `commit_bound`；legacy 导入的 coverage 可以为空对象。

### commit_bound 判定边界

`commit_bound=true` 不代表审计“通过”，只代表扫描来源和发布校验满足可信绑定要求。以下情况不得绑定：

- 非 Git、工作区存在未提交修改或未跟踪/ignored 文件。
- 无法完整建立 commit 快照。
- 增量实际读取内容 hash 与目标 blob 不一致。
- 发布前 HEAD、tracked 或未跟踪文件校验失败。
- symlink/submodule、export-ignore 缺文件等导致无法形成可靠全量快照。

## 三、latest.json

[合法示例](examples/latest.example.json)

顶层 `schema = code-audit/latest/v1`。

| 字段 | 类型 | 说明 |
|---|---|---|
| `run_id` | string | 最新已发布轮次 ID |
| `run_dir` | string | 相对审计根目录的 run 路径 |
| `manifest` | string | 相对审计根目录的 manifest 路径 |
| `updated_at` | string | 指针更新时间 |

只有本轮必需步骤和发布校验完成后才能更新。失败 run 不得通过该指针成为后续基线。
内部定位以 latest 文件所在目录解析 `run_dir`；消费者还应自行核对 schema、run_id 和 manifest 路径。

## 四、issues.json

[合法示例](examples/issues.example.json)

顶层 `schema = code-audit/issues/v2`。

| 字段 | 类型 | 说明 |
|---|---|---|
| `target_commit` / `baseline_commit` | string | 当前目标与直接基线 |
| `source_judgment_sha256` | string | judgment 单项 hash，保留用于兼容 |
| `source_artifact_sha256` | object | judgment/redteam/vulns/license_check/endpoint_disposition 分来源 hash |
| `counts` | object | 按生命周期状态统计的稀疏 map，未出现的状态缺省为 0 |
| `warnings` | string[] | 复核准入或合并警告 |
| `issues` | object[] | 问题记录 |

每个问题至少包含：

| 字段 | 说明 |
|---|---|
| `issue_id` | 跨轮次稳定问题 ID |
| `fingerprint` | 确定性身份指纹；行号不参与稳定身份 |
| `identity` | `kind/source_key/path/symbol/evidence` 等匹配信息 |
| `kind` / `title` | 问题类型和标题 |
| `severity` | `critical/high/medium/low/unrated/pending` |
| `redline` | 是否红线/不可豁免 |
| `status` | 生命周期状态，见下表 |
| `verification` | `verified` / `pending` / `inherited` 等复核状态 |
| `freshness` | 红队证据新鲜度：`current/stale/inherited/needs_review/conflicted/unbound` |
| `verification_method` / `dynamic_verification` | 红队结论验证方法；当前工具只做静态复核，动态验证为 `not_executed` |
| `reviewed_commit` / `reviewer` | 静态结论实际对应的版本和复核人 |
| `chain_hash` / `evidence_chain` | 完整攻击链指纹及全部证据锚点，不再只依赖首个证据行 |
| `evidence` | 文件、当前行号、符号、脱敏片段和原始证据行 hash |
| `source_refs` | 原始产物及来源 ID，不依赖标题猜测匹配 |
| `first_seen_commit` / `last_seen_commit` | 首次和最近确认 commit |
| `fixed_commit` | 关闭对应 commit，未关闭为空 |
| `history` | 每次状态观察或迁移记录 |

状态枚举：

| 状态 | 含义 |
|---|---|
| `new` | 本轮首次收录 |
| `open` | 问题仍打开 |
| `fixed_pending` | 原证据消失，等待复测和人工关闭 |
| `fixed` | 有复测证据和复核人的关闭 |
| `reopened` | 已关闭问题被新证据证实复发 |
| `waived` | 有书面豁免编号、证据和复核人的豁免 |
| `obsolete` | 审计对象移除并经人工确认 |

`history[]` 至少保留 commit、状态、时间和说明。关闭、豁免还需可追溯到 reviewer 和证据；豁免另需 `waiver_ref`。

## 五、changes.json

[合法示例](examples/changes.example.json)

顶层 `schema = code-audit/changes/v1`。

关键字段：

- `repository_root`：Git 仓库根目录。
- `base_commit`、`target_commit`：本次连续比较范围。
- `commits[]`：commit、作者、日期和标题。
- `files[]`：文件变更记录。
- `summary`：提交数、文件数及新增/修改/删除/rename/二进制统计。
- `tracked_worktree_clean`：tracked 工作区是否干净。
- `untracked_files`：未跟踪及 ignored 文件。
- `signals_analysis_complete`：风险信号分析是否完整。
- `not_reviewed`：未纳入增量扫描的对象。
- `paths_relative_to`：当前文件路径的相对基准。
- `outside_files`：越过被审目录边界的变更。

`files[]` 主要字段：

- `status/status_detail`：Git 状态，如 `A/C/D/M/R`。
- `path/old_path`：当前路径和 rename/copy 原路径。
- `added_lines/deleted_lines/binary`：行数与二进制标记。
- `hunks`：仅 hunk 范围，不保存原始代码补丁。
- `signals`：当前实现为 `dependency/route_or_auth/crypto_or_token/global_config` 四种风险信号。

copy 不删除原文件证据；只有 rename 的旧路径进入移除集合。
`status` 是 Git name-status 首字符直传，消费者不应按封闭枚举处理；`status_detail` 可包含 `R100` 等相似度。

## 六、review_plan.json

[合法示例](examples/review_plan.example.json)

顶层 `schema = code-audit/review-plan/v1`。

| 字段 | 说明 |
|---|---|
| `mode` | 示例和增量轮次为 `incremental` |
| `base_commit` / `target_commit` | 比较范围 |
| `requires_full` | 需要回退全量的原因；非空时不得发布增量结果 |
| `scan_files` | 实际进入本轮局部扫描的文件 |
| `requested_scan_files` | 请求扫描清单，存在跳过文件时保留 |
| `removed_files` | 删除或 rename 旧路径 |
| `renames` | 原路径到新路径映射 |
| `changed_files` | 本轮变更路径集合 |
| `history_files` / `recheck_files` | 历史问题文件及其中发生变更的文件 |
| `inherited_files` | 继承基线的文件 |
| `skipped_files` | 请求扫描但被跳过及原因 |
| `not_reviewed` | 未审查对象及原因 |
| `not_rechecked_detectors` | 本轮未重新执行的非局部检测器 |
| `limitations` | 阶段能力边界 |
| `summary` | 各范围数量 |

请求扫描集合不等于实际扫描集合。实际执行结果还需与 `delta_findings.meta.files/file_hashes` 对账。
`not_rechecked_detectors` 使用 `attack_surface/auth_coverage/exposure/mechanism/identity/sink/bugscan/bizlogic/leakscan/redteam/deps/history/gateway/license` 等内部 ID，不是产物文件名。

## 七、recheck.json

[合法示例](examples/recheck.example.json)

顶层 `schema = code-audit/recheck/v1`，主体为 `items[]`。

每项包含：

- `issue_id`、`target_commit`
- `status`：使用 issues 的状态集合
- `verification`：当前证据复核状态
- `note`：证据定位、继承或待关闭原因
- `evidence`：更新后的文件和行号
- `rule_id`：适用时提供，供人工 override 失效判断

一般规则问题的原证据消失只能形成 `fixed_pending`；红队证据行变化只代表 `stale/needs_review`，不得据此自动判修复。本轮真实新证据优先于历史待关闭状态。

## 八、delta_findings.json 与有效 findings

[合法示例](examples/delta_findings.example.json)

该文件沿用规则引擎 findings 结构，顶层为 `meta` 和 `findings[]`。

`meta` 必需字段：

- `files_scanned`：实际扫描数量。
- `files`：实际扫描文件。
- `file_hashes`：每个实际读取文件的原始字节 SHA-256。
- `scope`：局部结果为 `partial`；全量为 `full`；合并后的有效快照可为 `merged_incremental` 或 `inherited`。
- `rules_version`、`level`、`generated_at` 和 `summary`。

`files` 与 `file_hashes` 的路径集合必须一致。增量发布前，hash 与目标 commit blob 比对。

`findings[]` 的关键字段：

- `finding_id`：原始命中标识。
- `fingerprint`：规则、路径、符号和规范化证据形成的稳定指纹。
- `rule_id`、`clause`、`level`、`severity_base`、`waivable`。
- `status`：`detected/not_found/not_executed/manual_required`。
- `evidence`、`location`、`detected_at`。
- `provenance`：合并后标识 `inherited/rescanned/partial_scope` 等来源。

局部 `not_found` 只适用于本轮范围，不得删除其他文件的全局命中。

## 九、delta_report.json

[合法示例](examples/delta_report.example.json)

顶层 `schema = code-audit/delta/v1`。

| 字段 | 说明 |
|---|---|
| `base_commit` / `target_commit` | 基线和目标 |
| `baseline_run_id` | 直接基线轮次 |
| `conclusion` | 增量结论；不是重新全量认证结论 |
| `scope` | 实扫、继承、未审查和未重跑检测器 |
| `counts` | 本轮展示问题的状态统计 |
| `items` | 本轮活动或状态变化问题 |

`scope` 至少包含 `scan_files`、`inherited_files`、`not_reviewed` 和 `not_rechecked_detectors`。

存在新增初筛候选、待关闭问题或未审查范围时，结论应保持待人工确认；自动候选不能直接形成不符合或不通过。
`counts` 是稀疏 map。`conclusion` 当前为以下四种完整字符串之一：

- `不通过（本次增量发现红线或高危新增/复发问题）`
- `待人工确认（新增、复发或待关闭问题需要复核）`
- `有条件通过（本次增量含已登记书面豁免，仅限增量覆盖范围）`
- `未发现新增或复发问题（仅限本轮增量覆盖范围）`

## 十、pipeline.json

[合法示例](examples/pipeline.example.json)

顶层包含 `meta` 和 `steps[]`。

`meta` 记录项目、root、out、level、模式、基线/目标、开始/结束时间和边界。

`steps[]` 至少包含：

- `step`、`title`、`desc`
- `status`
- `reason`
- `artifacts`
- 可选 `duration_s`、`message`

full 与 incremental 的可选字段和 artifacts 路径形式不同：full 常有 `duration_s/message` 且 artifacts 常为绝对路径；incremental 可使用相对 basename。消费者应按模式解析，不要要求完全同一对象形状。

常见步骤状态：

- `done`：本轮已执行完成。
- `failed`：执行失败。
- `skipped` / `not_executed`：跳过或未执行。
- `inherited`：使用基线证据，本轮未重跑。
- `partial`：部分完成，必须同时说明原因。

任何状态都不是独立的“审计通过”结论。

## 十一、summary_report.json

[合法示例](examples/summary_report.example.json)

顶层 `schema = code-audit/summary/v1`。

关键字段：

- `project`、`conclusion`、`generated_at`
- `sources`、`missing_sources`
- `severity_counts`、`redline_count`
- `items`

`conclusion` 直接取 judgment；缺 judgment 时为 JSON `null`，不是 Markdown 中的兜底文案。`severity_counts` 固定包含 `critical/high/medium/low/unrated/pending` 六个键。

`items[]` 关键字段：

- `kind`、`severity`、`type`
- `id`：原始来源编号。
- `match_key`：与台账一致的来源匹配键；由 issues 追加的部分候选/待关闭项可没有该字段。
- `issue_id`：稳定问题 ID，可能为空表示尚未关联。
- `issue_status`：生命周期状态，未关联时可为 `current`。
- `title`、`basis`、`action`、`redline`、`note`。

组件漏洞使用 `component|漏洞ID`，许可证使用 `组件|版本|类型` 等来源匹配键，不通过长标题猜测关联。
`missing_sources` 覆盖本汇总声明的来源及 issues 生命周期台账；为空也不能证明其他未声明证据或外部运行时证据齐全。

汇总过滤 fixed/obsolete 时，必须满足该问题来源对应的 hash 与当前来源文件完全一致：规范条款核对 judgment，攻击链/Bug 核对 redteam，组件漏洞核对 vulns，许可证核对 license_check，匿名接口核对 endpoint_disposition。
任一来源独立更新而未重建 issues 时，当前活跃问题仍保留并标记为 current，不能因旧关闭台账而隐藏红线或高危问题。

## 十二、人工输入示例

- [overrides.example.json](examples/overrides.example.json)：规范判定、复核范围和匿名接口处置。
- [issue_reviews.example.json](examples/issue_reviews.example.json)：关闭和豁免输入。
- [attack_paths.example.json](examples/attack_paths.example.json)：攻击链输入，包含列表形式的代码证据。

这些文件是人工输入，不是自动判定结果。`fixed/obsolete` 只能关闭 `fixed_pending`，并须附 `evidence/reviewer`；`waived` 另须 `waiver_ref`，红线不可豁免。

## 十三、消费者检查清单

- [ ] 校验顶层 schema 和本轮 `audit_mode`。
- [ ] 判断 `commit_bound`，不要把 commit 字符串当作可信绑定。
- [ ] 区分本轮扫描、基线继承和未审查。
- [ ] 检查 `missing_sources`、`warnings`、`requires_full` 和失败步骤。
- [ ] 使用稳定 `issue_id` 和来源匹配键，不依赖标题或当前行号。
- [ ] 不将工具候选、局部未命中或待关闭状态转换成通过结论。
- [ ] 遇到未知字段保持兼容，遇到未知状态或语义变化停止自动判定并转人工。
