# 代码审计故障排查与恢复指南

> 目标：根据产物和错误信息定位问题，不通过手工修改报告掩盖失败。
> 权威顺序：先查 `latest.json` 指向的 run，再查 `manifest.json`、`pipeline.json` 和相关原始 JSON。

## 一、为什么 auto 没有进入增量模式

常见原因：

1. 尚无有效的历史快照。
2. 最近快照 `commit_bound=false`。
3. 规则库、检测器、审计级别、上下文或范围发生变化。
4. 基线 commit 不是目标 commit 的祖先，存在分支切换或变基。
5. 依赖、路由/鉴权、加密/签名/令牌或全局配置发生变化。
6. 存在未跟踪或 ignored 文件。
7. 变更越过当前被审目录边界，或无法可靠界定影响范围。

处理：

- 首次运行或确实发生上述变化时，执行 `--mode full` 是正常行为。
- 如果希望强制只允许增量，使用 `--mode incremental`；无法安全执行时应修复前置条件，而不是绕过失败。
- 检查 `manifest.compatibility` 与当前规则、级别和范围是否一致。

## 二、为什么 manifest.commit_bound=false

该标记只表示“能否可信绑定 commit”，不表示审计是否通过。

排查：

```bash
git -C <项目根> status --short --ignored
git -C <项目根> rev-parse HEAD
```

检查：

- 是否存在 tracked 未提交修改。
- 是否存在未跟踪或 ignored 文件，例如 `.env`、本地配置和额外源码。
- 全量是否使用 `scan_mode=commit_snapshot`。
- `commit_binding_errors` 中是否记录 HEAD 变化、hash 不一致或快照缺失。

恢复：清理或提交需要纳入审计的文件，将不应纳入的本地文件移出审计范围，再执行全量。非 commit-bound 报告可以说明工作区情况，但不能作为后续增量基线。

## 三、latest.json 没有更新

增量发布前会再次校验：

- 实际读取文件内容的 SHA-256 是否与目标 commit blob 一致。
- HEAD 是否仍为本次 target。
- tracked 工作区是否干净。
- 是否出现未跟踪或 ignored 文件。

即使文件在扫描后恢复，引擎记录的脏内容 hash 也无法与目标 blob 匹配。

处理：

1. 不要手工把 latest 指向失败 run。
2. 恢复正确代码和干净工作区。
3. 确认目标 commit 未变后重新执行。
4. 如果 HEAD 已前进，重新运行 auto，让本轮变更覆盖到新 HEAD。

## 四、为什么全量没有使用 commit_snapshot

可能原因：

- 工作区不干净或存在 ignored/untracked 文件。
- 审计范围包含 symlink/submodule。
- 跟踪文件被 `export-ignore` 排除，导致快照不完整。
- 路径含无法安全处理的换行等特殊字符。
- 非 Git 项目。

可检查：

```bash
git -C <项目根> ls-tree -r HEAD
git -C <项目根> check-attr export-ignore -- <文件路径>
```

这些情况下可以继续形成工作区审计报告，但 `commit_bound=false`。不要通过删除警告或手工改 manifest 来形成“可信基线”。

## 五、为什么某些检测器显示 inherited

阶段 2 的增量轮次只重跑局部规则引擎，非局部检测器保留基线证据并标记 `inherited`。

这不表示本轮重新执行。应同时阅读：

- `review_plan.not_rechecked_detectors`
- `pipeline.steps[].status/reason`
- `delta_report.scope.not_rechecked_detectors`

如果本次变化涉及依赖、鉴权、路由、加密或全局配置，auto 应回退全量；如果仍需要最新全维度覆盖，显式执行 `--mode full`。

## 六、为什么局部未命中后旧问题仍存在

局部 `not_found` 只覆盖本次实际扫描文件，不能清除其他文件的全局证据。

继续检查：

- `delta_findings.meta.files` 是否真的包含目标文件。
- 文件是否因二进制、超限、缺失或不可读而被跳过。
- `review_plan.skipped_files` 和 `not_reviewed` 是否记录了跳过原因。
- 旧证据是否来自其他未变更文件。

只有实际扫描范围覆盖原证据、后续复测完成且人工确认后，才能关闭问题。

## 七、fixed_pending 如何关闭

`fixed_pending` 表示原证据消失，但尚不能证明已完成修复。红队证据行变化仅表示需要重新复核，不能单凭这一变化进入 fixed 或认定漏洞仍存在。

1. 在 `issues.json` 找到 `issue_id`。
2. 完成相关范围复扫和人工复测。
3. 参考 [issue_reviews.example.json](examples/issue_reviews.example.json)，写入实际 ID、证据和复核人。
4. 重新运行流水线并传入：

```bash
python3 <skill_dir>/scripts/audit_pipeline.py <项目根> \
  --mode auto --issue-reviews <复核文件.json>
```

只有 `fixed_pending` 可以转为 `fixed/obsolete`。对仍然 `new/open` 的问题直接关闭会被拒绝。

## 八、豁免为什么没有生效

检查：

- 是否提供 `evidence` 和 `reviewer`。
- 是否提供 `waiver_ref`。
- 问题是否为红线/不可豁免项。
- 豁免时的审计上下文是否仍有效。

红线不能通过问题台账绕过 judge 的不可豁免限制。豁免不等于修复，整改清单仍可保留其残余风险处理要求。

## 九、已关闭问题为什么显示 reopened

当前版本只允许以下情况触发复发：

- 本轮局部扫描出现与原证据一致的新证据。
- 人工通过复核输入明确重开。

继承旧 judgment/redteam/vulns 不会使 closed/waived 自动重开。如果出现复发，应查看：

- `delta_findings.json` 中的新证据。
- `issues.json` 的 history 和 `fresh_evidence` 来源。
- 是否使用同一稳定问题 ID，而不是仅标题相似。

## 十、旧版报告为什么不能导入

旧版目录至少需要：

- `findings.json`
- `judgment.json`
- 报告实际对应的 commit

只有 Markdown/HTML 不能形成机器基线。规则版本不同也必须重新全量。

导入示例：

```bash
python3 <skill_dir>/scripts/audit_snapshot.py import-legacy <旧产物目录> \
  --root <项目根> --out <审计目录> --base-commit <实际commit>
```

导入后会保留“旧检测器实现版本无法回溯校验”的警告。若不能确认报告对应的 commit，请重新全量。

## 十一、overrides.json 或 attack_paths.json 没有生效

全量默认输入位置为 `<out>/overrides.json` 和 `<out>/attack_paths.json`。其中自动发现的 attack_paths 只作为历史草稿并标为 `stale`，不会生成本轮“已证实”；必须显式传入并完成当前版本复核：

```bash
python3 <skill_dir>/scripts/audit_pipeline.py <项目根> --mode full \
  --overrides <判定覆盖.json> --attack-paths <攻击链.json>
```

文件会复制到本次 run 供后续追溯。增量使用基线中的有效 overrides，也可以通过 `--overrides` 提供本轮更新。

阶段 2 不在增量中重写攻击链输入；传入 `--attack-paths` 时需要全量复核。
如果红队结果显示 `stale/inherited/needs_review/conflicted`，先检查 `meta.target_commit`、复核人/时间、每个证据的 `snippet` 和 `claims`，不要通过删除状态字段恢复“已证实”。

## 十二、依赖漏洞或传递依赖没有结论

- OSV 离线或查询失败：保留 `failed/not_executed/待确认`，不得写成“无漏洞”。
- 无精确版本或 PURL：按 `skipped` 处理，先补齐实际版本证据。
- 无 Maven 或未提供依赖树：`deps_tree` 可显式 `not_executed`，按文档补 `--tree-file`。
- 依赖清单发生变化：auto 回退全量，不能只复用旧 SCA 结果。

OSV 时效刷新和更细粒度依赖增量属于后续阶段，本期不宣称已经覆盖。

## 十三、报告之间出现不一致

按以下顺序核查：

1. `latest.json` 是否指向预期 run。
2. `manifest.json` 的模式、commit 和兼容信息。
3. `judgment.json` 的规范判定。
4. `issues.json` 的生命周期。
5. `pipeline.json` 和 `review_plan.json` 的执行与覆盖范围。
6. 最后再检查 Markdown/HTML 呈现。

不要直接编辑已发布报告来消除差异。修正权威输入或生成逻辑后重新生成报告。

如果简易汇总中的问题标为 current，而 issues 中已有历史 fixed/obsolete 状态，可能是 judgment、redteam、vulns、license 或 endpoint 来源更新后尚未重建台账。汇总会按来源 hash 优先保留当前活跃项；请通过全量或增量流水线重建 issues，不要手工同步状态来隐藏问题。

## 十四、运行文档一致性检查

```bash
python3 <skill_dir>/tests/docs_check.py
```

该检查覆盖本地链接、脚本引用、CLI 示例参数、JSON 示例、必要文档主题、敏感本机路径和典型误导表述。

发布前还应运行：

```bash
python3 <skill_dir>/tests/selftest.py --quiet
python3 <skill_dir>/tests/test_incremental.py
```
