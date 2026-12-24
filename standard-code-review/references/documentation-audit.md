# 文档与产物一致性审计记录

| 项目 | 内容 |
|---|---|
| 审计基线 | Commit `17fcda8` |
| 审计日期 | 2026-12-24 |
| 范围 | `SKILL.md`、`references/*.md`、`scripts/*.py --help`、增量 JSON 产物和核心示例 |
| 方法 | 源码核对、CLI 帮助执行、产物结构审计、示例合法性检查、现有全量/增量场景复核 |

## 一、审计结论摘要

- 30 个 argparse CLI 的 `--help` 均退出 0；库和规则生成器采用 AST 检查，不盲目执行可能产生副作用的脚本。
- 当前代码已经具备全量、增量、不可变快照、稳定问题 ID 和发布前一致性校验。
- 主要文档差距集中在：增量 schema 分散、合法示例不足、故障排查缺失、产物权威关系不集中、文档自动检查缺失。
- 本轮通过新增 schema、示例、故障排查、审计记录和 `tests/docs_check.py` 补齐上述管理能力，并同步更新核心文档。

## 二、产物权威来源清单

| 产物 | 生产者 | 消费者 | 权威说明 |
|---|---|---|---|
| `manifest.json` | 快照管理/流水线 | 增量调度、发布、审计人员 | 判断模式、兼容、覆盖及 commit 绑定 |
| `latest.json` | 快照管理 | 下一轮审计 | 只指向完整发布成功的 run |
| `issues.json` | 问题台账 | 复核、整改、汇总 | 稳定问题 ID 和生命周期的唯一来源 |
| `changes.json` | `git_changes.py` | 增量规划、报告 | commit 和 diff 元数据，不保存原始补丁 |
| `review_plan.json` | 增量规划/流水线 | 局部引擎、报告 | 实扫、继承、跳过和未审查范围 |
| `recheck.json` | 历史复核 | 台账、增量报告 | 历史证据定位和待关闭依据 |
| `delta_findings.json` | `audit_engine.py` | 基线合并、增量报告 | 局部初筛事实及实际读取内容 hash |
| `judgment.json` | `judge.py` | 报告、问题台账 | 规范符合性判定唯一来源 |
| `pipeline.json` | 全量/增量流水线 | 报告、排错 | 区分执行、失败、未执行和基线继承 |
| `delta_report.json` | 增量流水线 | 审计、整改、CI | 基线加本轮变更的增量结论 |
| `summary_report.json` | `summary_report.py` | 整改负责人 | 当前待办及稳定问题 ID |

完整字段和合法示例见 [output-schema.md](output-schema.md)。

## 三、CLI 审计结果

### 3.1 已验证入口

对 30 个 argparse CLI 执行了 `--help` 检查，对库和规则生成器采用 AST 静态检查，包括：

- 全量编排：`audit_pipeline.py`
- 局部规则：`audit_engine.py`
- 快照与旧版导入：`audit_snapshot.py`
- Git 变更：`git_changes.py`
- 判定与报告：`judge.py`、`report.py`、`summary_report.py`
- 技术栈、依赖、攻击面、数据流、覆盖和其他检测器

文档中的选项通过 `tests/docs_check.py` 直接对照 argparse 声明，不依赖人工记忆。

### 3.2 重点行为核对

| 入口 | 必须保持的文档口径 |
|---|---|
| `audit_pipeline.py --mode` | 默认 auto；首次全量、后续兼容时增量；full 强制全量；incremental 失败时不得静默回退 |
| `audit_pipeline.py --target` | 当前实现要求等于工作区 HEAD |
| `audit_pipeline.py --issue-reviews` | 关闭仅限 fixed_pending；豁免另需 waiver_ref，红线不可豁免 |
| `audit_engine.py --files-from` | 接收精确 JSON 文件清单；空数组表示扫描 0 个文件，不得回退全量遍历 |
| `audit_snapshot.py import-legacy` | 旧版至少具备 findings/judgment JSON，并显式绑定实际 base commit |
| 默认人工输入 | 全量可读取 `<out>/overrides.json` 和 `<out>/attack_paths.json`；自动发现的攻击链仅作 `stale` 草稿，本轮已证实须显式输入并绑定当前版本 |

## 四、文档差距与处理记录

| 编号 | 文档差距 | 风险 | 本轮处理 |
|---|---|---|---|
| D-01 | 增量 JSON 字段、枚举和版本规则分散 | 自动化消费者误用或解析报告文本 | 新增 [output-schema.md](output-schema.md) |
| D-02 | 缺少最小合法快照和人工输入示例 | 使用者按不完整示例构造输入 | 新增 `references/examples/*.example.json` |
| D-03 | 缺少 commit 绑定、全量回退、关闭和旧版导入故障排查 | 通过手工改报告或 latest 掩盖问题 | 新增 [troubleshooting.md](troubleshooting.md) |
| D-04 | 产物生产者、消费者和权威级别不集中 | 把兼容副本或工具候选当最终结论 | 建立本清单及 schema 权威关系 |
| D-05 | 文档参数和示例依赖人工核对 | CLI 变化后文档漂移 | 新增 `tests/docs_check.py` |
| D-06 | 部分指南仍偏全量单次执行 | 忽略 runs/latest、继承和增量边界 | 更新 `SKILL.md` 与 `audit-guide.md` |
| D-07 | 步骤状态和数量存在硬编码 | 新状态或测试增加后文档过期 | 改为语义说明，保留测试实际输出为准 |
| D-08 | 留存、交付和文档变更责任不集中 | 误删增量链或过度分发证据 | 在执行指南补交付、留存和变更门禁 |
| D-09 | overrides 的“符合”示例缺少 evidence | 默认严格模式会降为待人工确认 | 补充文件:行证据 |
| D-10 | 执行指南使用旧技能路径且未创建 OUT | 首次扫描可能直接失败 | 改为 DSH 路径并显式 mkdir |
| D-11 | OSV batch/workers 与实现不一致 | 文档错误描述调用行为 | 统一 batch=500、workers=12，并补缓存 TTL |
| D-12 | 已关闭问题可能进入整改汇总；旧关闭台账又可能误删新活跃判定/漏洞/攻击链 | 重复派发或隐藏红线问题 | issues 分来源记录 judgment/redteam/vulns/license/endpoint hash，仅对应来源精确同步时过滤；未同步保留当前项 |
| D-13 | 空增量 findings meta 字段不完整 | 固定结构消费者在文档变更轮次失败 | 继承完整基线 meta 并归零扫描统计 |
| D-14 | 增量 started_at 取不到真实开始时间 | 时长统计失真 | 在轮次开始记录并写入 pipeline |
| D-15 | manifest.artifacts 漏掉 manifest 自身 | 完整性清单不准确 | 写盘前将 manifest.json 纳入清单 |
| D-16 | summary 缺失来源声明不完整 | 空 missing_sources 被误读为全部来源齐全 | 补 license/endpoint/issues 的来源状态 |
| D-17 | 模块 Usage 含不存在的参数 | 复制文档命令直接退出 2 | 清理 lookup/scan_stack 的无效参数并同步默认值 |

## 五、必须长期保持的结论边界

1. `detected` 是候选，不等于已确认漏洞。
2. 局部 `not_found` 不等于全项目符合。
3. `inherited` 不等于本轮重新执行。
4. `fixed_pending` 不等于已修复。
5. `commit_bound` 不等于审计通过，只表示可信绑定状态。
6. 增量报告不等同于重新完成全量审计。
7. 根目录兼容报告不是历史归档的权威来源。
8. 只有实际扫描证据和人工复核才能改变问题生命周期。

## 六、后续复查触发条件

出现以下变化必须重新执行文档审计：

- CLI 参数、默认值或失败行为变化。
- JSON schema、状态枚举或生产者变化。
- 基线兼容、commit 绑定或全量回退策略变化。
- 问题状态、豁免或关闭规则变化。
- 新增交付对象、留存策略或安装发布方式变化。

复查命令：

```bash
python3 <skill_dir>/tests/docs_check.py
python3 <skill_dir>/tests/selftest.py --quiet
python3 <skill_dir>/tests/test_incremental.py
```

## 七、本期明确保留的限制

- 阶段 2 非局部检测器仍以基线继承为主，不宣称本轮全维度复验。
- OSV 时效刷新和更多检测器专用增量策略留待后续阶段。
- 本期不自动清理历史 run；清理必须先检查全量锚点和增量链依赖。
- 文档自动检查用于发现明显漂移，不能替代独立人员按文档实际重走流程。
