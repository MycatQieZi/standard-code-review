---
name: standard-code-review
description: 标准代码审查工具集。用于对一个代码项目做背景初调、技术栈盘点、依赖与中间件版本识别、依赖公开漏洞查询，以及基于《代码编写与安全审计规范》的自动化代码安全审计（规则初筛→人工判定→符合性结论→报告），并可输出按风险级别与问题类型汇总的简易版整改清单。当用户要求"扫描项目技术栈""盘点项目用了哪些框架和版本""查看依赖/组件/中间件版本""检查依赖有没有已知漏洞""查这些组件的 CVE""代码审核前先摸清项目背景""检查项目里有没有已知漏洞的组件""做标准代码审查""做代码安全审计""按规范审计代码""检查代码是否符合安全规范""出一份代码审计报告""站在攻击者角度看看项目有哪些漏洞和代码级 bug""做红队视角评审/攻击路径推演""有没有可被利用的攻击链""出一份只列要修的问题的简易报告""问题汇总/整改清单"，以及"增量代码审计""复核上次审计问题""基于commit diff复审"时使用本技能。也适用于等保/密评/金融合规场景中对软件供应链与第三方组件的清单化核查及代码编写合规审计。
agent_created: true
---

# Standard Code Review（标准代码审查）

## Overview

提供对代码项目的自动化审核能力。当前已实现十一项能力：
1. **全技术栈扫描**（背景初调）→ 结构化组件/版本清单
2. **依赖漏洞查询**（漏洞排查）→ 对有明确版本的组件查 OSV 公开漏洞
3. **规则初筛**（AUTO 检测）→ 基于规范 41 条要求的代码命中事实
4. **符合性判定**（单一汇合点）→ 三态判定 + 红线否决 + 趋势度量
5. **审计报告**（规范 5.4 十一要素）→ 可溯源的报告文件（MD + HTML）
6. **攻击者视角审视**（红队推演）→ 攻击面初勘 + 攻击链/代码级 Bug，逐条证据回查
7. **全流程串联**（一键流水线）→ 背景初调 → 依赖漏洞 → 规则初筛 → 判定 → 报告 → 攻击面/鉴权覆盖/匿名接口处置对账/暴露面/机制体检/身份参数溯源/sink 扩展/代码级缺陷/业务逻辑清单/敏感信息泄露/脱敏副本识别/外部连接清单/密钥凭据清单 → 红队 → 传递依赖/历史密钥/网关证据/许可证 → 覆盖账本 → 最终报告 → 简易版问题汇总
8. **覆盖增强检测与缺口声明** → L1 暴露面与开关扫描、L2 身份参数溯源与 sink 扩展、L3 机制体检（含加密实现）、P2 传递依赖/历史密钥/网关证据、缺陷类覆盖账本（taxonomy），显式声明「哪些没测、不能据此认定不存在」

9. **人工复核标准化** → 人工判定准入校验（「符合」须附证据位置、豁免须附编号）、复核范围声明、匿名接口处置对账、脱敏副本识别、外部连接清单、密钥凭据清单
10. **简易版问题汇总** → 只列需修复/处理的问题，按风险级别从高到低 × 问题类型归类（md + html + json），作为整改待办清单
11. **持续迭代增量复核（阶段 1/2）** → 不可变快照 + 稳定问题 ID + Git 变更集 + 局部规则重扫 + 历史问题复核；高风险或不兼容变化自动回退全量

前两项是背景与 SCA；3–5 构成规范符合性审计流水线；第 6 项是追加的攻击者视角审视，**
只回答「怎么被打、代码级 bug 在哪」，不改变合规判定**（已证实项须回写 overrides 重新 judge）。
第 8 项补规则盲区（设计缺失/机制失效/配置残留），输出为「依据候选」而非判定，进入最终报告的「检测能力覆盖与缺口声明」章。
规则唯一来源为《代码编写与安全审计规范.docx》，不引入规范外的合规要求。

## 能力一：全技术栈扫描（项目背景初调）

### 何时使用

- 拿到一个陌生项目，需要先摸清用了哪些语言、框架、组件、中间件及其版本
- 代码审查 / 代码审计开始前的背景调查阶段
- 需要输出依赖清单用于漏洞排查、等保测评、供应链合规
- 用户说"扫描一下这个项目的技术栈""看看用了哪些组件和版本"

### 执行方式

直接运行打包的零依赖扫描脚本（Python 3.8+，仅标准库）：

```bash
python3 <skill_dir>/scripts/scan_stack.py <项目根目录> \
  --json <输出目录>/stack.json \
  --md   <输出目录>/stack.md
```

参数：
- `<项目根目录>`：必填，要扫描的项目路径
- `--json PATH`：写出结构化清单（供后续漏洞查询消费）
- `--md PATH`：写出人类可读的 Markdown 报告
- 两者都不带时，直接把 Markdown 报告打印到 stdout
- `--quiet`：抑制 stdout 摘要
- `--max-bytes N`：跳过超过 N 字节的文件（默认 5MB）

输出目录建议放在项目内 `.audit/` 或用户指定的位置，不要把结果写进被扫描项目的源码目录造成污染。

### 输出结果

扫描器对每条发现输出统一字段：

| 字段 | 含义 |
|---|---|
| `ecosystem` | 生态（npm/pypi/maven/gomod/cargo/docker/runtime/...） |
| `name` | 组件名 |
| `version` | 归一化后的版本 |
| `version_raw` | 原始版本写法（含约束符） |
| `category` | language/runtime/framework/library/middleware/database/tool |
| `pinned` | 是否精确版本（true=lockfile/精确，false=范围约束） |
| `source` / `line` | 来源文件（相对路径）与行号 |
| `purl` | Package URL，漏洞库查询主键 |
| `module` | 所属子项目/模块（monorepo 场景，顶层为 `(root)`） |

JSON 顶层含 `summary`（发现项数、生态数、模块数、去重组件数、版本冲突数、精确/范围版本数、扫描文件数）、`by_module`（各模块发现数）、`version_conflicts[]`（同组件多版本冲突）与 `findings[]`。

### 扫描覆盖范围

- **语言运行时**：Node、Python、Java、Go、Rust、PHP、Ruby、.NET、Dart、Swift
- **包管理生态**：npm/yarn/pnpm/bun、pip/poetry/pipenv/uv、Maven/Gradle、go mod、Cargo、Composer、RubyGems、NuGet、pub、CocoaPods、SwiftPM
- **容器与编排**：Dockerfile FROM、docker-compose、K8s manifest image、Helm Chart.yaml
- **中间件/数据库**：从镜像名识别 redis/mysql/postgres/mongodb/elasticsearch/kafka/rabbitmq/nginx/tomcat 等
- **版本文件**：.nvmrc / .python-version / .java-version / .tool-versions / global.json / engines / requires-python 等

### 扫描后的动作

1. 先向用户汇报 summary（多少个组件、哪些生态、多少项未锁定版本）。
2. 重点标出 `pinned=false` 与 `version` 为空的项——这些版本不确定，是漏洞判定的盲点，需提醒用户确认实际版本。Maven/Gradle 的 `${...}` 占位符已被两阶段解析：能解出的写真实值并标注 `resolved from property`，解不出的（如 `${env.XXX}`）标记 `UNRESOLVED property` 且 `pinned=false`，绝不把占位符当精确版本。
3. 运行时若为 EOL 版本（如 Node 16、Python 3.8、Java 8），单独列为高风险提示。
4. 多模块项目优先汇报 `version_conflicts[]`——同组件多版本是补丁遗漏的高风险信号，建议推动版本统一。中间件镜像的 `note` 标了 digest/latest 的，提醒人工确认实际版本。
5. 如需进一步查漏洞，按 `references/ecosystems.md` 的流程用 PURL/OSV 查询，不要凭记忆断言某个版本是否有漏洞。

## 能力二：依赖漏洞查询（OSV 公开漏洞）

### 何时使用

- 已有扫描 JSON，要求查"这些依赖有没有公开漏洞 / CVE"
- 用户说"查一下漏洞""看看有没有已知漏洞组件""分析供应链风险"

### 执行方式

```bash
python3 <skill_dir>/scripts/lookup_vulns.py <scan_stack.json> \
  --json <输出目录>/vulns.json \
  --md   <输出目录>/vulns.md
```

- 输入是 `scan_stack.py --json` 的产物；只查 `pinned=true` 且有 PURL 的组件，未固定的跳过并列入 `skipped`。
- 数据源为 **OSV**（https://osv.dev，公开、免密钥）。流程：`querybatch` 批量拿漏洞 ID → 按 ID 并发取详情（summary/严重度/CVE/修复版本/参考链接），有本地缓存与失败降级。
- 严重度取 OSV 的 `database_specific.severity`（CRITICAL/HIGH/MODERATE/LOW），缺失时从 CVSS 向量推断。
- `--batch-size`（默认500）、`--timeout`（默认30秒）；详情查询默认 12 workers 并发，公共 OSV 实例仍需控制调用频率。
- 报告 JSON 顶层含 `summary`（查询数、有漏洞组件数、漏洞总数、各严重度计数、失败数、跳过数）、`components[]`（每个组件的漏洞明细，按最高严重度排序）、`skipped[]`。

### 汇报要点

- 优先报 CRITICAL/HIGH 的组件，给出 CVE、影响的模块/文件、是否有明确修复版本。
- docker/runtime 类组件无 PURL 被跳过，明确告知用户需用 Trivy 扫镜像 / NVD CPE 查运行时版本，不要声称"已查无漏洞"。
- OSV 记录"修复版本"来自 `affected.ranges.events.fixed`，可直接作为升级目标建议。

## 能力三：规则初筛（AUTO 检测）

### 何时使用
- 要按规范做代码安全审计、检查代码是否符合安全编写要求
- 用户说"做代码审计""按规范审一下代码""出代码审计报告"

### 执行方式
```bash
python3 <skill_dir>/scripts/audit_engine.py <项目根目录> \
  --level L2 \
  --scan-json <输出目录>/stack.json \
  --vulns-json <输出目录>/vulns.json \
  --json <输出目录>/findings.json \
  --md   <输出目录>/findings.md
```
- `--level` L1/L2/L3：按规范附录二选适用级别（默认 L1）；**累积语义**，L2 激活 L1+L2，L3 激活全部。
- 其他参数：`--rules` 指定规则库；`--include/--exclude` 使用逗号分隔 glob；`--files-from` 接收 JSON 数组或含 `scan_files` 的对象；`--max-bytes` 默认 5MiB；`--quiet` 抑制摘要。
- `--files-from` 空数组表示扫描 0 个文件，不会退化为全量遍历。实际范围以 `findings.meta.files` 为准，`file_hashes` 记录实际读取字节。
- 只产「规则ID+位置+事实」四种状态：detected / not_found / not_executed / manual_required。
- **只读**：不改源码、不自动修复；命中证据已脱敏（凭据/证件/卡号）。
- 缺 `--scan-json` 时 2.10.1 供应链规则记 not_executed，**不写通过**。
- 配置类规则只看源码文本，网关/运行时配置须人工核验（见 audit-guide.md）。

## 能力四：符合性判定（单一汇合点）

人工复核 findings 后写判定覆盖 JSON（格式见 `references/audit-guide.md`），再：
```bash
python3 <skill_dir>/scripts/judge.py <findings.json> \
  --overrides <输出目录>/overrides.json \
  --context '{"level3":false}' \
  --json <输出目录>/judgment.json --md <输出目录>/judgment.md
```
- 三态判定：符合 / 不符合 / 不适用（不适用必须写理由）。
- **人工判定准入（默认严格）**：「符合」必须附 `evidence` 证据位置，「不适用」必须有实质理由，`waived: true` 必须附 `waiver_ref`；不满足的判定降为「待人工确认」并在 judgment.md 列出告警（`--lenient` 只告警不降级，正式审计不用）。
- 复核过程写在 overrides.json 的 `_review`（已复核文件/未覆盖范围）与 `_endpoints`（匿名接口逐条处置）两个下划线键里，由最终报告呈现「人工复核范围」与「匿名接口处置表」。
- 红线（不可豁免，仅按规范 6.2 取 16 条）不符合 → 结论"不通过"；可豁免项声明 waived 仍为"有条件通过"；不可豁免项声明 waived 判豁免无效；有待确认/未执行 → "未能形成结论"，绝不写通过。
- 缺陷按规范 5.2 分级：敏感个人信息/重要数据/三级系统上调一级（上限 high）。
- **评分（a 方案）**：规范符合性结论是唯一权威；合规度/风险指数是"实现层趋势度量，非规范评分"，不决定结论与门禁，不得对外称合规认证。

## 能力五：审计报告（规范 5.4 十一要素）

```bash
python3 <skill_dir>/scripts/report.py --judgment <judgment.json> \
  --findings <findings.json> --scan <stack.json> --vulns <vulns.json> \
  --project "项目名" --auditor "姓名" --scope "审计范围" \
  --out <输出目录>/report.md --html <输出目录>/report.html
```
- 输出含规范 5.4 全部 11 要素 + 5.3 七类证据清单；`--html` 追加正式交付版 HTML（打印友好）。
- 依据文件按「依据文件—类别—性质—涉及条款数」归并，不逐条刷屏。
- 工具初筛与人工结论分栏；符合性结论与趋势分数分开呈现。
- 不产生新结论，只把判定结果成文。

## 能力六：攻击者视角审视（红队推演）

### 何时使用
- 用户要「站在攻击者角度」「红队视角」「看看能怎么打」「有哪些可被利用的攻击链 / 代码级 bug」
- 合规审计报告出完后，补一份攻击视角的推演（对应能力三/四的条款，但不改判定）

### 执行方式
```bash
# 1) 攻击面初勘（只读）：入口点 / 鉴权放行配置 / 危险汇聚点
python3 <skill_dir>/scripts/attack_surface.py <项目根> \
  --json <输出目录>/surface.json --md <输出目录>/surface.md

# 1.5) 鉴权覆盖分析（补规则盲区）：鉴权机制×接口覆盖 → 匿名入口 / 透传接口
python3 <skill_dir>/scripts/auth_coverage.py <项目根> \
  --json <输出目录>/auth_coverage.json --md <输出目录>/auth_coverage.md

# 2) 人工/Agent 读 surface.json + auth_coverage.json + findings.json + 代码，写 attack_paths.json

# 3) 版本/证据回查 + 成文：格式无效进「未采信」，历史/过期/冲突进「待复核」
python3 <skill_dir>/scripts/redteam.py --root <项目根> \
  --paths <输出目录>/attack_paths.json --judgment <输出目录>/judgment.json \
  --target-commit <实际被审commit> \
  --auth-coverage <输出目录>/auth_coverage.json --identity <输出目录>/identity.json \
  --out <输出目录>/redteam.md --json <输出目录>/redteam.json --html <输出目录>/redteam.html
```
- 每条攻击链/代码级 Bug 必须锚定 `file:line`；“已证实”还须绑定当前 commit/源码树指纹、复核人、复核时间和每段 `snippet` 指纹。
- `rule_refs` 只能引用规则库已有条款；引用不存在的条款整条不采信。
- 置信度分「已证实 / 待验证」；已证实仅指当前版本静态代码证据链完整，动态验证固定为 `not_executed`。
- 自动发现的旧 attack_paths 只作 `stale` 草稿；增量继承标 `inherited`；证据变化标 `needs_review`，结构化前提矛盾标 `conflicted`，均不得计为本轮已证实。
- 只读：不生成可执行载荷、不对目标发起请求。
- **规则盲区补位**：正则/AST 规则覆盖不了「接口根本没挂鉴权」「任意参数透传下游」这类设计级缺陷，由 `auth_coverage.py`
  从「鉴权机制 → 是否覆盖到接口」反推匿名入口，并标记透传/代理型接口（匿名+透传=高危设计面）。
- 输出：结论速读 → 本轮静态已证实 → 待验证 → 代码级 Bug → 历史/过期/冲突待复核 → 未采信项 → 修复优先序 → 回写关系。
- 边界：**不改合规结论**；已证实攻击链要影响判定，须回写 overrides.json 重新 judge。
- 规则盲区补位另有三个检测器（不必全量流水线也可单独跑，见能力八）：
  `exposure_scan.py`（配置/开关/调试残留）、`mechanism_checks.py`（验签/认证/会话机制）、`coverage_matrix.py`（覆盖账本）。

### 完整审计流水线
先 scan_stack → lookup_vulns → audit_engine → **人工写 overrides.json** → judge → report；
如需攻击者视角，再追加 attack_surface → 人工写 attack_paths.json → redteam。
详细命令、覆盖格式、边界规则见 `references/audit-guide.md`，红队格式见 `references/redteam-guide.md`。

## 能力七：全流程串联（一键流水线）

### 何时使用
- 用户要「把全流程跑一遍」「从背景调研到审计到攻击模拟出最终报告」「一键出报告」
- 一份交付物要看完全流程：背景 → 合规审计 → 攻击者视角 → 最终合并报告

### 执行方式
```bash
python3 <skill_dir>/scripts/audit_pipeline.py <项目根> --out <输出目录> \
  --project "项目名" --auditor "审计人员" --scope "范围说明" \
  --level L2 --context '{"sensitive_personal":true}' \
  [--overrides <输出目录>/overrides.json] [--attack-paths <输出目录>/attack_paths.json] \
  [--skip-vulns] [--mode auto|full|incremental] [--target HEAD] \
  [--baseline <历史快照>] [--base-commit <旧报告commit>] [--issue-reviews <复核.json>]
```
自动依次执行并落盘：scan_stack → lookup_vulns → audit_engine → judge → report → attack_surface → auth_coverage →
exposure_scan → mechanism_checks → identity_flow → sink_scan → bug_scan → biz_logic_checklist → response_leak_scan →
sanitization_check → outbound_scan → secret_inventory → endpoint_disposition → redteam → deps_resolve → history_secrets →
gateway_evidence → license_check → coverage_matrix → **final_report.md/.html** → **summary_report.md/.html/.json（简易版问题汇总）**；
每步状态写入 `pipeline.json`（done / failed / not_executed / inherited，许可证等步骤还可能出现 partial）。

关键约定：
- **人工输入可选但显式降级**：无 `overrides.json` → 判定全为「待人工确认」→ 结论「未能形成结论」；
  无 `attack_paths.json` → 红队步骤记 `not_executed`，最终报告写明「不得据此认定无攻击风险」。绝不写"通过"。
- 依赖漏洞查询失败/离线不致命（记 failed，2.10.1 落为未执行/待确认），可用 `--skip-vulns` 跳过。
- `final_report` 结构：执行摘要（结论+步骤状态+检测覆盖概览）→ 项目背景（技术栈/组件/依赖漏洞/传递依赖·历史密钥·网关证据）
  → 合规审计（依据/判定矩阵/不符合/不适用/待确认）→ 攻击者视角（攻击面/鉴权覆盖/身份参数溯源/sink 候选/攻击链/代码级 Bug/未采信）
  → **检测能力覆盖与缺口声明**（缺陷类覆盖矩阵/检测器执行情况/缺口清单）
  → **人工复核支撑清单**（匿名接口处置表 / 外部连接清单 / 密钥凭据清单）→ 整改优先序（P0 红线与高危链，P1 其他不符合，P2 待验证与 Bug，P3 待确认）→ 边界与签署 → 产物清单。
- 执行摘要会给出**人工复核范围**（已复核 N / 主源码 M 个文件，取自 overrides `_review`；未声明时明示不得声称全面审查）与**脱敏副本警示**（sanitization.status=sanitized_suspected 时，配置类结论须对真实仓库复核）。
- 降级：`deps_resolve` 无 mvn/无 `--tree-file` → `not_executed`；`license_check` 在依赖树为空 → `not_executed`、部分查询失败 → `partial`，均不写"未发现风险"。
- 降级：`deps_resolve` 无 mvn/无 `--tree-file` → `not_executed`；`history_secrets` 非 git 仓库 → `not_executed`；
  `gateway_evidence` 未找到配置 → 报告写明「匿名入口对外可达性不可判」；覆盖账本中此类记 `partial/not_run`，不得计为已覆盖。
- 只读；不修改被审项目；产物默认写到 `<项目根>/.audit/`。

## 持续迭代：全量基线与增量复核（阶段 1/2）

### 默认行为

- `--mode auto` 为默认：无快照时全量；存在兼容快照时，基于最近快照的 target commit 到当前 HEAD 做增量。
- `--mode full` 强制全量并建立新基线；`--mode incremental` 只允许增量，无法安全执行时直接失败。
- 增量默认使用基线中的有效 overrides；要应用本轮新判定须显式传 `--overrides`。更新攻击链须显式传 `--attack-paths` 并接受全量复核，阶段 2 不在增量中重写红队输入。
- `--baseline` 指向旧版 JSON 产物时，须同时用 `--base-commit` 确认其实际版本；也可先用 `audit_snapshot.py import-legacy` 导入。
- 干净 Git 项目的全量审计会把目标 commit 展开为独立快照，所有源码检测器读取同一副本，避免运行中工作区变化污染结果；无法完整建立快照时退化为工作区审计且 `commit_bound=false`。
- 当前扫描工作区，因此 `--target` 必须等于 HEAD。增量要求已跟踪文件无未提交修改；遇到未跟踪（含 ignored）文件回退全量，且全量快照不会误标为 commit 已绑定。
- 依赖/构建清单、路由/鉴权、加密/签名/令牌、全局配置变化，以及规则/检测器/审计上下文变化，自动回退全量。
- 每轮写入 `.audit/runs/<目标commit>-<时间>/`，`latest.json` 指向最新快照；根目录保留 final_report 等兼容入口。

### 阶段 2 的范围与边界

1. 局部规则引擎只重扫变更文件，历史问题做证据定位；未触及文件继承基线。
2. 局部 `not_found` 只代表本轮文件未命中，不能覆盖其他基线证据。
3. 非局部检测器产物在增量轮次标记 `inherited`，不表示本轮重新执行；详见 `review_plan.json`。
4. 新增规则命中记为「新增初筛候选」，须人工确认，不直接判不通过。
5. 一般问题原证据消失只进入 `fixed_pending`；红队证据行变化仅进入待复核，不自动判修复。提供复测证据和复核人后才能转为 `fixed`；复发沿用原 `issue_id`。
6. 只有本轮真实新证据或人工明确重开才能把已关闭问题标为 `reopened`，继承旧产物不算复发。
7. 仓库子目录会把 diff 路径转换为被审目录相对路径，越界变更回退全量；实际被跳过的大文件/二进制文件进入未审查项，不能失效旧证据。
8. 引擎记录实际读取字节的 SHA-256，发布前与目标 commit blob 比对；运行中脏写后恢复也不能绑定错误快照，增量还会复核 HEAD 与工作区状态。

含 symlink/submodule、跟踪文件被 `export-ignore` 排除或路径无法安全处理时，不建立 commit-bound 全量快照。

新增产物：`manifest.json`（版本/兼容性/范围）、`issues.json`（稳定 ID 与生命周期）、
`changes.json/md`（commit 与文件 diff 元数据，不保存原始补丁）、`review_plan.json/md`（重扫/继承/未审查范围）、
`recheck.json`（历史证据复核）、`delta_report.md/html/json`（增量报告）。

### 人工关闭问题

```json
{
  "reviews": [{
    "issue_id": "I-xxxxxxxxxxxxxxxx",
    "status": "fixed",
    "evidence": "delta_findings.json：相关范围复扫未命中，修复方法已复核",
    "reviewer": "复核人",
    "note": "可选说明"
  }]
}
```

运行时追加 `--issue-reviews <文件>`。`fixed` / `obsolete` 只能关闭 `fixed_pending` 问题，且须附 `evidence` 与 `reviewer`。
`waived` 另须附 `waiver_ref`（书面豁免编号），红线/不可豁免问题拒绝豁免。

### 旧版报告导入

旧版目录至少包含 `findings.json` 与 `judgment.json`，且必须显式确认报告对应的 commit；只有 MD/HTML 不能作为机器基线：

```bash
python3 <skill_dir>/scripts/audit_snapshot.py import-legacy <旧产物目录> \
  --root <项目根> --out <项目根>/.audit --base-commit <实际commit> \
  --level <原审计级别> --context '<原上下文JSON>' --scope '<原审计范围>'
```

`--level` 默认 L1、`--context` 默认 `{}`、`--scope` 默认为空；正式导入应显式填写旧报告原值，并与后续审计保持一致。

回归验证：`python3 <skill_dir>/tests/selftest.py`、`python3 <skill_dir>/tests/test_incremental.py` 与 `python3 <skill_dir>/tests/docs_check.py`。

## 能力八：覆盖增强检测与缺口声明

### 何时使用
- 配置里有没有测试挡板/调试端点/CORS 裸奔 → `exposure_scan.py`
- 验签/登录/加密机制有没有、会不会被绕过或降级 → `mechanism_checks.py`
- 请求里的 custNo/certNo/mobile 会不会被当身份直接使用（越权候选）→ `identity_flow.py`
- SQL/命令/模板/XXE/反序列化/文件路径/SSRF/日志拼接 有没有 source→sink 候选 → `sink_scan.py`
- 传递依赖 / 历史提交里的密钥 / 网关侧有没有鉴权证据 → `deps_resolve.py` / `history_secrets.py` / `gateway_evidence.py`
- 向交付对象声明「本次检测覆盖了哪些缺陷类、哪些没测」→ `coverage_matrix.py`
- 被审目录是不是脱敏副本（口令/密钥全是占位符）→ `sanitization_check.py`
- 应用连了哪些外部系统、是否加密通道 → `outbound_scan.py`
- 项目里有哪些密钥/口令/私钥及其形态 → `secret_inventory.py`
- 匿名接口是否逐条有处置结论 → `endpoint_disposition.py`
- 改了检测器后做防回退验证 → `tests/selftest.py`（历史漏报回归靶场，66 项断言）

### 执行方式
```bash
# L1 暴露面与开关（配置测试开关/调试端点/弱口令 + 代码开关分支/直通常量/CORS/明文 http）
python3 <skill_dir>/scripts/exposure_scan.py <项目根> --json <out>/exposure.json --md <out>/exposure.md

# L3 机制体检（验签密钥来源/算法降级/fail-open/重放/常量时间；频控/锁定；随机源/TTL；ECB/静态 IV/口令快哈希）
python3 <skill_dir>/scripts/mechanism_checks.py <项目根> --json <out>/mechanism.json --md <out>/mechanism.md

# L2 身份参数溯源（越权候选：请求身份字段是否被 token/会话绑定或比对）
python3 <skill_dir>/scripts/identity_flow.py <项目根> --json <out>/identity.json --md <out>/identity.md

# L2 sink 扩展（source→sink 候选：SQL/命令/模板表达式/反序列化/XXE/文件路径/SSRF/日志拼接）
python3 <skill_dir>/scripts/sink_scan.py <项目根> --json <out>/sinks.json --md <out>/sinks.md

# P2 供应链与源码外证据
python3 <skill_dir>/scripts/deps_resolve.py <项目根> --stack <out>/stack.json [--tree-file tree.txt] \
  --json <out>/deps_tree.json --md <out>/deps_tree.md
python3 <skill_dir>/scripts/history_secrets.py <项目根> [--max-commits 300] --json <out>/history_secrets.json --md <out>/history_secrets.md
python3 <skill_dir>/scripts/gateway_evidence.py <项目根> --json <out>/gateway.json --md <out>/gateway.md

# 复核标准化四件套（脱敏副本 / 外部连接 / 密钥清单 / 匿名接口处置对账）
python3 <skill_dir>/scripts/sanitization_check.py <项目根> --json <out>/sanitization.json --md <out>/sanitization.md
python3 <skill_dir>/scripts/outbound_scan.py <项目根> --json <out>/outbound.json --md <out>/outbound.md
python3 <skill_dir>/scripts/secret_inventory.py <项目根> --json <out>/secrets.json --md <out>/secrets.md
python3 <skill_dir>/scripts/endpoint_disposition.py <out>/auth_coverage.json --overrides <out>/overrides.json \
  --json <out>/endpoint_disposition.json --md <out>/endpoint_disposition.md

# 覆盖账本：taxonomy（D01–D15）× 各产物 → coverage.json/md（已覆盖/部分覆盖/缺口/未执行）
python3 <skill_dir>/scripts/coverage_matrix.py <out> --json <out>/coverage.json --md <out>/coverage.md

# 回归自检（夹具 tests/fixtures/legacy_demo）
python3 <skill_dir>/tests/selftest.py
```
- 以上均为**只读初筛/体检**，`risk`/命中/候选只是依据，不产生判定、不改合规结论；须人工复核后写 overrides。
- `exposure_scan` 的开关当前值取自配置文件，是否可被外部访问需部署/网关证据；注释行不计。
- `mechanism_checks` 输出 risk / ok / unknown：`ok` 只表示未发现对应写法，不等于机制整体无缺陷；`unknown` 表示未定位到机制，需人工确认。
- `identity_flow` 的 `unbound` 是越权候选（本人操作带 custNo 属正常业务）；`bound` 只表示存在比对，需确认失败时拒绝。
- `sink_scan` 的「参数直达」只表示同方法参数出现在 sink 行，不等于可利用；XXE 同文件已有安全特性时不计。
- `deps_resolve` 无 mvn/无 `--tree-file` → `not_executed` 并列 stack 未解析版本；`history_secrets` 非 git 仓库 → `not_executed`；
  `gateway_evidence` 无配置 → 明确「匿名入口对外可达性不可判」。三者未执行时覆盖账本记 `partial/not_run`，不冒充已覆盖。
- `coverage_matrix` 只读 `out` 目录产物；缺产物记 `not_run`（不得计为已覆盖），无检测器且无条款记 `gap` 并在报告「缺口声明」中列出。

## 能力九：简易版问题汇总（整改待办清单）

### 何时使用
- 用户要「简易版报告」「问题汇总」「整改清单」「只列要修的问题，按严重程度和类型分」
- 正式报告太长，需要一份直接交给整改负责人的清单

### 执行方式
```bash
python3 <skill_dir>/scripts/summary_report.py <输出目录> --project "项目名" \
  --json <输出目录>/summary_report.json --md <输出目录>/summary_report.md --html <输出目录>/summary_report.html
```
全流程流水线会在最终报告之后自动生成；人工判定更新后可单独重跑。

- **只收录需要修复和处理的问题**：规范不符合项（含红线标记）、本轮已证实/待验证攻击链、采信的代码级 Bug、历史/过期/冲突待复核项（按待确认）、组件公开漏洞、高/中风险许可证与恶意包、未处置的匿名接口。
- 不收录符合项与检测器原始候选（bug_scan/sink/identity 的候选需人工分诊后写入 attack_paths.json 或 overrides 才会进入）。
- 排序：严重 > 高 > 中 > 低 > 未定级 > 待确认；同级内按**问题类型**（规范条款所属问题域：输入验证与输出编码 / 认证与会话管理 / 密码学应用 / 数据保护与个人信息 / 授权与访问控制 / 第三方组件与供应链 …）分组，红线优先。
- 文首给出「问题类型 × 风险级别」分布表；缺失的来源产物在文末明示，不静默省略。
- 边界：只汇总不判定，不改变任何来源文件的结论。

## 漏洞查询与生态细节

生态与漏洞库的映射、版本约束语义、OSV 查询流程、已知限制见 `references/ecosystems.md`。
在把组件版本映射到漏洞信息前，先读该文档，尤其注意"精确版本 vs 范围版本"的判定差异。

## Resources

### scripts/
- `scan_stack.py`：零依赖技术栈扫描器，产出组件/版本清单（背景初调）。
- `lookup_vulns.py`：零依赖 OSV 漏洞查询器，输入扫描 JSON，产出漏洞报告。
- `build_rules.py`：规则库生成器，从规范条文固化 rules.json（改规则后重跑）。
- `audit_engine.py`：只读规则初筛引擎，产出 findings（证据与结论分离）。
- `judge.py`：单一汇合点判定器，三态+红线否决+趋势度量。
- `report.py`：审计报告生成器，规范 5.4 十一要素（`--html` 出正式交付版）。
- `attack_surface.py`：攻击面初勘（只读），入口点/鉴权配置/危险汇聚点。
- `redteam.py`：红队推演成文，证据与条款回查、未采信拦截。
- `auth_coverage.py`：鉴权覆盖分析（只读），匿名入口与透传/代理接口，补规则盲区。
- `exposure_scan.py`：暴露面与开关扫描（只读），测试开关/调试端点/弱口令/CORS/直通常量/明文 http。
- `mechanism_checks.py`：机制体检（只读，12 项），验签/认证/会话/加密实现 risk/ok/unknown 三态。
- `identity_flow.py`：身份参数溯源（L2，只读），请求身份字段绑定/比对 → 越权候选。
- `sink_scan.py`：sink 扩展（L2，只读），8 类危险汇聚点的 source→sink 候选。
- `deps_resolve.py`：传递依赖解析（读 `--tree-file` 或跑 `mvn -o dependency:tree`；缺失记 not_executed）。
- `history_secrets.py`：历史提交密钥扫描（`git log -p`，脱敏；非 git 记 not_executed）。
- `history_secrets.py` 默认 `--max-commits=300`，从子目录调用时切换到仓库顶层并读取 `--all` 提交；结果只能声明实际扫描 N 个提交，不能默认声称全部历史已覆盖。
- `gateway_evidence.py`：网关/WAF 配置证据（nginx/gateway/APISIX/Kong/WAF）。
- `coverage_matrix.py`：覆盖账本，缺陷类×检测器×命中 → 覆盖与缺口声明。
- `sanitization_check.py`：脱敏副本识别（敏感配置项是否为占位符；不输出值）。
- `outbound_scan.py`：外部连接清单 / 信任边界盘点（jdbc/redis/ftp/mq/http 目标与出站客户端）。
- `secret_inventory.py`：密钥与凭据清单（键名/位置/形态/长度/弱值；不输出值）。
- `endpoint_disposition.py`：匿名接口处置对账（auth_coverage × overrides._endpoints）。
- `audit_pipeline.py`：全流程串联，顺序执行各脚本并生成最终合并报告与 pipeline.json。
- `audit_snapshot.py`：不可变快照、稳定问题指纹、问题台账与旧版基线导入。
- `git_changes.py`：提交连续性校验、commit/diff 元数据与高风险变更信号。
- `incremental_planner.py`：局部重扫、历史复核、继承范围规划及历史证据校验。
- `incremental_pipeline.py`：auto/full/incremental 调度、基线合并与增量报告。
- `summary_report.py`：简易版问题汇总（风险级别高→低 × 问题类型，md/html/json）。

### rules/
- `rules.json`：41 条编写要求规则库（规范唯一来源），L1 21/L2 20，AUTO 14/SEMI 19/MANUAL 8。
- `taxonomy.json`：15 个缺陷类（D01–D15）定义（V1.1），对齐 OWASP Top 10 2025 / ASVS 5.0 / 规范条款 / 8 个检测器映射（覆盖账本依据）。

### tests/
- `selftest.py`：回归靶场自检（历史漏报场景固化在 `tests/fixtures/legacy_demo`，覆盖多个检测器 + judge 准入校验 + 简易汇总）。
- `test_incremental.py`：多轮全量/增量回归，覆盖 rename、空扫描清单、稳定 ID、待关闭/人工关闭/复发及高风险全量回退。
- `docs_check.py`：文档链接、脚本引用、CLI 参数、JSON 示例和结论口径检查。
- `tests/fixtures/legacy_demo/`：故意植入缺陷的最小夹具项目。

### references/
- `ecosystems.md`：生态清单、PURL/OSV 映射、版本语义、漏洞查询流程与限制。
- `audit-guide.md`：审计执行指南（四层流水线、六条边界、人工判定格式与准入校验、复核过程声明、简易汇总、a 方案评分、限制）。
- `rules-schema.md`：规则库字段结构与修改方法。
- `redteam-guide.md`：攻击者视角两步法、attack_paths.json 格式、证据回查与边界。
- `output-schema.md`：manifest/latest/issues/changes/review_plan/recheck/delta 等 JSON 结构、枚举和兼容规则。
- `troubleshooting.md`：全量回退、commit 绑定、问题关闭/复发、旧报告导入等故障排查。
- `documentation-audit.md`：文档与产物一致性审计记录、权威来源和文档差距清单。
- `examples/`：最小合法快照、人工判定、问题复核和攻击链 JSON 示例。
