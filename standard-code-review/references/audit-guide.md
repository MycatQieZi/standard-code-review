# 代码审计执行指南

本 skill 代码审计能力的执行口径。规则唯一来源为《代码编写与安全审计规范.docx》（V1.0），
本文件只说明"怎么用工具跑审计"，不新增任何合规要求。

## 一、四层流水线与职责

```
scan_stack.py (已有) ─┐
lookup_vulns.py(已有) ─┼─> audit_engine.py ─> judge.py ─> report.py
人工判定 overrides ────┘      (初筛)          (定论)      (成文)
```

| 层 | 脚本 | 职责 | 严禁 |
|---|---|---|---|
| 背景 | scan_stack.py | 技术栈/版本/SBOM 清单 | — |
| SCA | lookup_vulns.py | OSV 公开漏洞查询 | 无 PURL 时不得声称"已查无漏洞" |
| 检测 | audit_engine.py | 产出「规则ID+位置+事实」，只读 | 不改代码、不下结论、不自动修复 |
| 判定 | judge.py | 三态判定 + 红线否决 + 趋势度量 | 不重新扫代码 |
| 报告 | report.py | 规范 5.4 十一要素成文 | 不产生新结论 |
| 攻击视角 | attack_surface.py / auth_coverage.py / redteam.py | 入口/鉴权覆盖/攻击链，证据回查 | 不改合规判定 |
| 覆盖增强 | exposure_scan.py / mechanism_checks.py | L1 暴露面与开关；L3 机制体检（risk/ok/unknown，含加密实现） | 命中只是依据候选，不下结论 |
| 数据流 | identity_flow.py / sink_scan.py | L2 身份参数溯源（越权候选）与 sink 扩展（source→sink 候选） | 候选不等于可利用 |
| 源码外证据 | deps_resolve.py / history_secrets.py / gateway_evidence.py | 传递依赖、历史密钥、网关/WAF 证据（无法执行显式 not_executed） | 未执行不得声称已覆盖 |
| 覆盖账本 | coverage_matrix.py | taxonomy × 产物 → 覆盖/缺口声明 | 未执行不得计为已覆盖 |
| 复核标准化 | sanitization_check.py / outbound_scan.py / secret_inventory.py / endpoint_disposition.py | 脱敏副本识别、外部连接清单、密钥凭据清单、匿名接口处置对账（人工判定的取材与对账） | 清单不构成判定；未处置不得视为可接受 |
| 汇总交付 | summary_report.py | 简易版问题汇总：只列需修复/处理的问题，风险级别高→低 × 问题类型 | 不产生新结论、不收录符合项与原始候选 |

六条全局边界规则（必须遵守）：
1. **单一写入者**：findings 只由引擎写，判定矩阵只由 judge 写，报告只由 report 写。
2. **状态只在编排层推进**：本 skill 无自动门禁推进（manual 流程由人裁定）。
3. **输入不重复采集**：scan_stack 产物复用，引擎不再扫依赖清单。
4. **证据与结论分离**：引擎只给位置+事实；是否构成缺陷由人工判定（overrides）。
5. **只读默认**：任何脚本不改源码、不提交、不推送。
6. **未执行要落盘**：无网络/无权限/无输入 → 写 not_executed + 原因，绝不写"通过"。

## 二、标准执行顺序

```bash
SKILL="${DSH_HOME:-$HOME/.dsh}/skills/standard-code-review"  # 按实际安装位置调整
OUT=<项目>/.audit          # 建议放项目内 .audit/，勿污染源码
mkdir -p "$OUT"            # 扫描器不会替首次运行创建全部父目录

# 1) 背景初调（已有能力）
python3 $SKILL/scripts/scan_stack.py <项目根> --json $OUT/stack.json --md $OUT/stack.md

# 2) 依赖漏洞（已有能力，上一步产物为输入）
python3 $SKILL/scripts/lookup_vulns.py $OUT/stack.json --json $OUT/vulns.json --md $OUT/vulns.md

# 3) AUTO 初筛（本轮新增）
python3 $SKILL/scripts/audit_engine.py <项目根> \
  --level L2 --scan-json $OUT/stack.json --vulns-json $OUT/vulns.json \
  --json $OUT/findings.json --md $OUT/findings.md

# 4) 人工复核后写判定覆盖（见第三节格式）
#    → $OUT/overrides.json

# 5) 判定（a 方案：定性结论为准）
python3 $SKILL/scripts/judge.py $OUT/findings.json \
  --overrides $OUT/overrides.json --context '{"level3":false}' \
  --json $OUT/judgment.json --md $OUT/judgment.md

# 6) 报告
python3 $SKILL/scripts/report.py --judgment $OUT/judgment.json \
  --findings $OUT/findings.json --scan $OUT/stack.json --vulns $OUT/vulns.json \
  --project "项目名" --auditor "姓名" --scope "审计范围" --out $OUT/report.md \
  --html $OUT/report.html          # 可选：同时出正式交付版 HTML

# 6.5) 规则盲区补位（可单独跑，或直接用 audit_pipeline.py 全流程串联）
python3 $SKILL/scripts/auth_coverage.py <项目根> --json $OUT/auth_coverage.json --md $OUT/auth_coverage.md
python3 $SKILL/scripts/exposure_scan.py <项目根> --json $OUT/exposure.json --md $OUT/exposure.md
python3 $SKILL/scripts/mechanism_checks.py <项目根> --json $OUT/mechanism.json --md $OUT/mechanism.md

# 6.6) P1 数据流：身份参数溯源 / sink 扩展
python3 $SKILL/scripts/identity_flow.py <项目根> --json $OUT/identity.json --md $OUT/identity.md
python3 $SKILL/scripts/sink_scan.py <项目根> --json $OUT/sinks.json --md $OUT/sinks.md

# 6.7) P2 源码外证据：传递依赖 / 历史密钥 / 网关 WAF
python3 $SKILL/scripts/deps_resolve.py <项目根> --stack $OUT/stack.json [--tree-file tree.txt] \
  --json $OUT/deps_tree.json --md $OUT/deps_tree.md
python3 $SKILL/scripts/history_secrets.py <项目根> [--max-commits 300] --json $OUT/history_secrets.json --md $OUT/history_secrets.md
python3 $SKILL/scripts/gateway_evidence.py <项目根> --json $OUT/gateway.json --md $OUT/gateway.md

# 6.8) 复核标准化四件套（人工判定的取材与对账）
python3 $SKILL/scripts/sanitization_check.py <项目根> --json $OUT/sanitization.json --md $OUT/sanitization.md
python3 $SKILL/scripts/outbound_scan.py   <项目根> --json $OUT/outbound.json   --md $OUT/outbound.md
python3 $SKILL/scripts/secret_inventory.py <项目根> --json $OUT/secrets.json  --md $OUT/secrets.md
python3 $SKILL/scripts/endpoint_disposition.py $OUT/auth_coverage.json --overrides $OUT/overrides.json \
  --json $OUT/endpoint_disposition.json --md $OUT/endpoint_disposition.md

# 6.9) 覆盖账本（需先有上述产物；缺产物记 not_run，不伪装覆盖）
python3 $SKILL/scripts/coverage_matrix.py $OUT --json $OUT/coverage.json --md $OUT/coverage.md

# 6.10) 简易版问题汇总（整改待办清单；可随时重跑）
python3 $SKILL/scripts/summary_report.py $OUT --project "项目名" \
  --json $OUT/summary_report.json --md $OUT/summary_report.md --html $OUT/summary_report.html
```

`--level`（**累积语义**）：L1 所有应用；L2 处理敏感数据/资金/身份/核心流程（激活 L1+L2）；L3 关基/高价值/强对抗（激活全部）。
系统等级与数据敏感度叠加时取更严（用 `--context` 里的 level3 等标记触发 5.2 上调）。

### 2.1 退出码与 JSON 状态

进程退出码不能替代审计状态判断：

- `history_secrets` / `deps_resolve` 的 `not_executed` 仍可能返回 0。
- `license_check` 的 `partial` / `not_executed` 也可能返回 0。
- 主流水线的非致命步骤失败时仍可能返回 0，必须检查 `pipeline.steps[].status/reason`。
- `lookup_vulns` 在无可查询组件时返回 1，且可能不写报告；不得将缺失 vulns.json 解释为“无漏洞”。

自动化必须同时检查退出码、各 JSON 的 `status/reason`、`missing_sources` 和 `pipeline.json`，不能仅凭进程成功就宣称审计通过。

## 三、人工判定覆盖格式（overrides.json）

```json
{
  "R-SEC-2.6.2": {
    "verdict": "不符合",
    "severity": "high",
    "reason": "config.py:12 确认硬编码 AWS 私钥",
    "waived": false
  },
  "R-SEC-2.7.4": {
    "verdict": "不适用",
    "reason": "本项目不处理敏感个人信息，无自动化决策"
  },
  "R-SEC-2.1.4": {
    "verdict": "符合",
    "reason": "全部查询改用 MyBatis 参数化，初筛命中的拼接在注释中",
    "evidence": "UserServiceImpl.java:1068"
  }
}
```

- `verdict` 只能是 `符合` / `不符合` / `不适用`；不适用**必须写 reason**（规范 5.1）。
- `severity` 仅在 `不符合` 时填（high/medium/low）；判定器会按 context 自动上调一级。
- **不可豁免（红线）只按规范 6.2 取**：强制性法律法规与等级保护要求不得豁免；涉及个人信息、重要数据、密钥与密码应用的控制项不得豁免。
  当前 16 条：2.4.1、2.6.1–2.6.5、2.7.1–2.7.5、2.8.1、2.8.4、2.9.1、2.10.2、2.11.4；其余 25 条可申请豁免。
- 不可豁免项一旦判不符合 → 结论必为"不通过"；即使 override 写了 `"waived": true` 也判**豁免无效**（落入 invalid_waivers）。
- 可豁免项写 `"waived": true` → 结论仍为"有条件通过"，须附残余风险接受说明与责任人签字（规范 5.1、6.2）。
- 未提供 override 的规则保持"待人工确认/未执行"，**绝不会被算作符合**。

### 3.1 人工判定准入校验（judge.py 默认严格模式）

工具未命中不能直接当符合；人工说"符合"同样要说清**看过哪里**。judge.py 对每条 override 做准入校验，不通过的降为「待人工确认」并写入 `override_warnings`：

| 判定 | 必填 | 不满足时 |
|---|---|---|
| 符合 | `evidence`：证据位置（字符串或列表，如 `"UserServiceImpl.java:1068"`、`"网关策略记录#3"`） | 降为待人工确认 |
| 不符合 | `severity`（high/medium/low）、`reason` | severity 缺省回落到规则基础级并告警 |
| 不适用 | `reason` ≥ 6 字的实质理由 | 降为待人工确认 |
| `waived: true` | `waiver_ref`：书面豁免编号 | 豁免不生效（仍按不符合计） |

`--lenient` 可切回只告警不降级（兼容旧版 overrides），正式审计不得使用。

### 3.2 复核过程声明（下划线键，不参与判定）

```json
{
  "_review": {
    "reviewed_files": ["UserServiceImpl.java", "SignatureUtil.java", "application-prod.properties"],
    "not_reviewed": ["etrade-biz 资产/交易核心业务实现类", "bug_scan 候选未逐条分诊"],
    "notes": "复核集中于入口/鉴权/加密/日志链路；业务逻辑未做深度审查"
  },
  "_endpoints": {
    "/restful/midware/**": {"disposition": "need_whitelist", "evidence": "RestfulController.java:46-57", "owner": "负责人"},
    "/user/dl": {"disposition": "open_by_design", "evidence": "登录接口，业务评审记录#12"}
  }
}
```

- `_review`：最终报告「执行摘要」据此给出**人工复核范围（已复核 N / 主源码 M 个文件）**；缺 `_review` 时报告明示「人工复核范围未声明，不得声称已全面审查」。
- `_endpoints`：匿名接口逐条处置，由 `endpoint_disposition.py` 与 `auth_coverage.json` 对账。`disposition` 枚举：
  `open_by_design`（匿名开放-业务必需）、`gateway_blocked`（网关/上游已拦截）、`need_auth`（须补鉴权）、`need_whitelist`（须加参数/功能号白名单）、`pending`（待确认）。
  其中两个"关闭类"处置**必须附 evidence**，否则按待确认处理；未写入的匿名接口记为**未处置**，并进入简易汇总。

## 四、评分体系（a 方案，2026-12-16 锁定）

规范第五章只有三态判定 + 四级缺陷，**没有百分制评分**。因此分两层：

### 4.1 规范符合性结论（唯一权威）
- 由三态判定 + 红线否决得出：
  - 任一红线不符合 → **不通过**
  - 有非红线不符合 → **有条件通过**（须限期整改复测）
  - 有待确认/未执行项 → **未能形成结论**（不得写通过）
  - 全部符合或有理不适用 → **通过**
- 缺陷分级：高/中/低；敏感个人信息/重要数据/三级系统上调一级（上限为高，不自造级别）。

### 4.2 实现层趋势度量（非规范评分）
- 合规度 = 100 × 符合数 / 适用数（不适用项从分母剔除）
- 风险指数 = Σ(不符合项权重)，权重 高=10/中=4/低=1（可调，无规范依据）
- **只进趋势看板，不决定结论、不决定门禁，不得对外称"合规评分/认证"**。

两层在 report.md 中分栏呈现，避免把自造分数误当合规认证。

## 五、规则库

- `rules/rules.json`：41 条编写要求，L1 21 / L2 20；AUTO 14 / SEMI 19 / MANUAL 8。
- 每条含：rule_id（=规范条款号）、requirement 原文、source_ref（规范标注依据）、
  level、automation、detect 策略、evidence_required、judgment、severity_base、escalation、waivable。
- 由 `scripts/build_rules.py` 生成；改规则后重跑该脚本。**禁止引入规范外的合规要求**。
- 规则结构详见 `rules-schema.md`。

## 六、覆盖增强检测器（补规则盲区）

规则是「已知危险写法」匹配；以下三类盲区由独立检测器补位，产出只作为人工判定依据，不产生三态结论。

| 检测器 | 层 | 缺陷类 | 回答的问题 | 典型命中 |
|---|---|---|---|---|
| `auth_coverage.py` | L1 | D01/D03/D15 | 接口有没有挂鉴权？是否匿名透传下游？ | zyfund 129 接口/46 匿名/1 匿名且透传（`/restful/midware/**`） |
| `exposure_scan.py` | L1 | D11 | 配置/代码里有没有测试挡板、调试端点、弱口令、CORS 裸奔？ | `h5Test=0/1` 开关、`"88888888"` 直通常量、`@CrossOrigin`、`http://` 明文 |
| `mechanism_checks.py` | L3 | D04/D05/D06/D08 | 验签/登录/令牌/加密机制「有没有、会不会失效」？ | 密钥取参数（`getH5Secret return tradeMode`）、HmacSHA1 可降级、catch fail-open、缺防重放、验证码无频控、登录无锁定、随机源弱、令牌无 TTL、`Cipher.getInstance("AES")`（默认 ECB）、静态 IV、口令 MD5 |
| `identity_flow.py` | L2 | D02 | 请求里的 custNo/certNo/mobile 是否被当身份直接用？有没有 token/会话绑定或比对？ | DTO/@RequestParam/@RequestHeader/@PathVariable/request.getParameter 来源的身份字段；`unbound`（未见绑定）/`context_available`/`bound` |
| `sink_scan.py` | L2 | D09/D10 | SQL/命令/模板表达式/反序列化/XXE/文件路径/SSRF/日志拼接 的 source→sink 候选 | 8 类 sink；同方法参数出现在 sink 行 →「参数直达」，否则「需人工」；XXE 同文件有安全特性则不计 |
| `deps_resolve.py` | P2 | D14 | 传递依赖解析了没有？ | 读 `--tree-file` 或跑 `mvn -o dependency:tree`；无 mvn/tree → `not_executed` + 列 stack 未解析版本 |
| `history_secrets.py` | P2 | D14 | 历史提交里有没有已删除的凭据？ | `git log -p` 新增行按私钥块/AK/LTAI/jdbc口令/凭据赋值匹配，片段脱敏；非 git → `not_executed` |
| `sanitization_check.py` | 前置 | — | 被审目录是不是脱敏副本（敏感配置项为占位符）？ | `${TUO_XXX}` 占位符口令/密钥；status=sanitized_suspected 时最终报告声明「配置类结论须对真实仓库复核」 |
| `outbound_scan.py` | L2 | D15 | 应用连了哪些外部系统？走的是不是加密通道？ | jdbc/redis/ftp/mq/http 目标按「占位符 / 内网 / 公网」分类；明文 http、连接串内嵌凭据单独计数；RestTemplate/HttpClient 等出站客户端使用点 |
| `secret_inventory.py` | L1 | — | 项目里有哪些密钥/口令/私钥，什么形态？ | 只输出键名/位置/形态/长度/是否弱值（**不含值**）；代码内字面量、弱值、私钥块单独计数，供 2.6.2/2.7.1 判定取材 |
| `endpoint_disposition.py` | L1 | D01 | 匿名接口是否逐条有处置结论？ | 匿名接口 × `_endpoints` 对账；未处置计数进最终报告与简易汇总 |
| `summary_report.py` | 交付 | — | 需要修复和处理的问题有哪些，先修哪个？ | 不符合项/攻击链/Bug/组件漏洞/未处置匿名接口按「风险级别高→低 × 问题类型」汇总，只列待办 |
| `gateway_evidence.py` | P2 | D15 | 网关/WAF 侧有没有鉴权/限流证据？ | nginx location/auth_request/limit_req/proxy_pass、Spring Cloud Gateway/Zuul、APISIX/Kong、ModSecurity；无配置 → 声明「匿名入口对外可达性不可判」 |

- 机制体检三态：`risk`（发现失效/缺失写法，须复核是否上游承接）、`ok`（未发现对应写法，不代表机制无缺陷）、`unknown`（未定位到机制，人工确认）。共 12 项（验签 5 / 认证 2 / 会话 2 / 加密 3：CRY-ECB、CRY-IV、CRY-KDF）。注：`RSA/ECB/PKCS1Padding` 属 JCA 命名的 RSA 填充方式，不计为对称 ECB。
- 覆盖账本 `coverage_matrix.py`：读 `rules/taxonomy.json`（15 个缺陷类 D01–D15，对齐 Top10 2025/ASVS 5.0/规范条款/8 个检测器）
  与本次产物，输出 `covered / partial / gap / not_run`；`partial`（仅规则/人工，或检测器部分未执行）与 `gap`（无条款无检测器）进入最终报告
  「检测能力覆盖与缺口声明」章，明确**未命中 ≠ 不存在**。
- 回归靶场：`tests/selftest.py` 对 `tests/fixtures/legacy_demo` 固化历史漏报与降级场景（多个检测器 + judge 准入校验 + 简易汇总 + 临时 git 仓库历史密钥），改检测器后必须全绿；`CODE_AUDIT_DEBUG=1` 可打印异常堆栈。
- 已知检测口径修正（2026-12-17）：`response_leak_scan` 对「占位符打印敏感变量」「整体序列化入参对象进日志」补检（已脱敏 mask/脱敏/omit 的语句不计）；`exposure_scan` 把 `"000000".equals(fundCode)` 这类业务特殊值归入「固定常量比较」而不再误报为直通/后门常量（对方为口令/令牌/验证码/签名/requestNo 等认证要素时才判直通）；`license_check` 在依赖树为空时显式 `not_executed`、查询部分失败时 `partial`，不再输出「未发现高风险许可证」的误导性结论。
- 边界：三者均为只读静态启发式；`exposure_scan` 的开关值取自静态配置，是否可外部访问以部署/网关证据为准；注释行不计。

## 七、已知限制

- AUTO 正则只做初筛，误报/漏报都需人工复核；纯工具报告不构成合格审计报告（规范 3.2）。
- 配置类检测只看源码文本，网关/WAF/运行时的配置须人工核验。
- config 的 `require_all_headers` 为文本级检查，跨文件框架默认配置可能漏报。
- GB/T 39412 的 97 指标规范只给分类与数量，本工具只做规则→类别映射，不逐条比对原文。
- ASVS 345 条本轮按章节级覆盖度处理，不逐条落地。
- Qoder hook / rebel 危机等级不复用；事件触发需用技能命令或定时自动化实现。
- 机制体检与暴露面扫描为文本/结构级启发式：跨文件配置装配、上游中台承接的频控/锁定、动态密钥加载可能误判为 risk/unknown，须人工复核。
- 覆盖账本只按 taxonomy 的检测器映射统计，不代表人工审查深度；`partial/gap` 类的结论不能仅凭工具未命中得出。
- identity_flow / sink_scan 为方法级轻量数据流（无 AST/编译、不跨方法传播），`unbound`/「参数直达」只是候选；上下文绑定、反射/注解装配会漏判或误判。
- deps_resolve 依赖本机 mvn 或 `--tree-file`；history_secrets 需完整 git 历史（浅克隆扫描不完整）；gateway_evidence 只读项目内配置，实际网关策略以部署环境为准。
- history_secrets 默认最多扫描 300 个提交，从子目录运行时切换到仓库顶层并使用 `git log --all`；报告中的 commits_scanned 才是本轮实际覆盖，浅克隆、提交上限或超时均不得被表述为全部历史已核查。
- **人工复核深度只能声明、不能推断**：`_review.reviewed_files` 由人工如实填写，工具不核验是否真的读过；覆盖账本的「已覆盖」指检测手段存在且执行过，不代表人工审查过每个文件。
- sanitization_check 只识别配置值的形态（占位符/环境引用/字面量），无法判断字面量是否真实密钥；outbound_scan 的主机分类基于字面量，配置中心注入的地址不可见；secret_inventory 的敏感键名为启发式匹配，命名不规范的密钥可能漏列。
- summary_report 的级别口径：规范不符合项取最终缺陷级，攻击链取影响级，组件漏洞取 OSV 严重度，代码级 Bug 取 attack_paths.json 的 `severity`（未填记「未定级」）；它不合并同一缺陷在不同来源中的重复条目，整改时按代码位置合并。

## 八、持续迭代增量审计（阶段 1/2）

### 8.1 快照与模式

- 默认 `--mode auto`：首次全量，后续基于最近兼容快照增量；`--mode full` 强制全量；`--mode incremental` 不可安全执行时失败。
- 快照保存在 `.audit/runs/<run_id>/`，不得复用历史 run 目录写入新结果。`latest.json` 是最新指针，根目录报告只是兼容副本。
- 基线必须绑定干净 commit，并具有 manifest、findings、judgment 和 issues。规则、检测器、级别、上下文或范围不兼容时回退全量。
- 非 Git 或脏工作区可以全量，但快照不作为后续增量基线。未跟踪检测包含 ignored 文件，避免 `.env` 等进入扫描却被误标为 commit 已绑定。
- 干净 Git 项目的全量流水线统一扫描 `git archive` 展开的 target 副本，而不是可变工作区；ls-tree 校验跟踪文件完整性，symlink/submodule、export-ignore 缺文件等情况只能产生非 commit-bound 报告。

### 8.2 增量写入边界

1. `git_changes.py` 只写 commit、文件名、hunk 与风险信号，不保存原始补丁，避免凭据进入报告。
2. `audit_engine.py --files-from` 接收精确文件清单；空数组是扫描 0 个文件，绝不能回退全量遍历。
3. 增量合并先替换同文件的基线 findings，再由 judge 重写 judgment；不得把局部 findings 直接当成全项目结果。
4. 原有人工「符合/不适用」证据位于变更文件，或该规则出现新命中时，原 override 失效并回到待人工确认。
5. 其他检测器在阶段 2 以基线快照继承，pipeline 标 `inherited`；高风险变更直接全量，不静默跳过。
6. 实际扫描集以 findings.meta.files 为准；请求扫描但被跳过的文件保留旧证据并进入 not_reviewed。仓库子目录先转换路径，越界变更回退全量。
7. findings.meta.file_hashes 记录引擎实际读取字节；发布前与 target blob 校验，避免运行中修改后恢复造成持续漏报。增量发布前再次校验 HEAD、tracked 与未跟踪文件，失败不得更新 latest。

### 8.3 问题生命周期

- `new`：本轮首次收录；`open`：仍打开；`fixed_pending`：证据消失或全量未再收录，等待复测；`fixed`：有证据和复核人的关闭；`reopened`：已关闭问题复发；`obsolete`：对象移除并经人工确认；`waived`：有效豁免。
- 问题指纹不使用行号，rename 通过 Git 映射继承 ID；模糊匹配不得自动关闭。
- 自动初筛候选只触发待确认，不直接产生不符合或不通过结论。
- 增量中的继承产物不能把 fixed/obsolete/waived 重新打开；只有本轮真实新证据或人工 `open` 才能重开。copy 保留原文件，只有 rename 才移除旧路径。
- 关闭仅限 `fixed_pending`，必须附 evidence/reviewer；豁免另须 waiver_ref，红线/不可豁免问题禁止豁免。

### 8.4 旧报告与复核输入

旧报告导入：

```bash
python3 $SKILL/scripts/audit_snapshot.py import-legacy <旧目录> \
  --root <项目根> --out <审计目录> --base-commit <commit> \
  --level <原审计级别> --context '<原上下文JSON>' --scope '<原审计范围>'
```

旧目录必须有 JSON 证据；规则版本不同须重新全量。`--level` 默认 L1、`--context` 默认 `{}`、`--scope` 默认为空，必须显式填写原报告实际值并与后续审计保持一致，不能把旧 L2/有上下文报告误标为 L1/空上下文。
缺少 `judgment.meta.rules_version` 时当前仍可导入并留下不可回溯警告，但正式可信基线宜重新全量。关闭/豁免使用 `--issue-reviews`，必须提供 `evidence` 与 `reviewer`；豁免另需 `waiver_ref`。

新增限制：阶段 2 只对局部规则引擎做精确文件级增量，其他检测维度尚不能宣称完成本轮复验；OSV 时效刷新、更多检测器专用增量策略留待阶段 3。

## 九、产物交付、留存与文档变更管理

### 9.1 权威产物与交付

- 从 `latest.json` 指向的 run 读取权威证据；根目录文件只是最新快照的兼容副本。
- 全量轮次没有 `changes/review_plan/recheck/delta_*` 是正常状态，不是产物缺失。
- 审计负责人使用 final/report/judgment/coverage；整改负责人使用 summary/delta/issues；CI 使用 manifest/pipeline/issues/judgment/delta_report 等 JSON。
- 对外交付前检查凭据、个人路径、内部地址、豁免和残余风险内容的可见范围，不按角色需要过度分发原始证据。

### 9.2 留存与清理

- commit-bound 全量基线按正式审计政策保存，不自动删除。
- 增量 run 保留回溯至最近全量基线所需的完整链，不孤立删除中间节点。
- 非 commit-bound 报告明确标为工作区审计，不能作为后续增量基线。
- 失败或未发布 run 与 latest 隔离，只用于排错；根目录兼容副本可重建，不作为归档依据。
- 本期不自动清理历史 run。执行清理前必须确认没有后续增量依赖、保留必要全量证据并经过审批。

### 9.3 文档变更门禁

以下变化必须同步更新文档、示例和测试：CLI 参数或默认值、JSON 字段或枚举、基线兼容、commit 绑定、全量回退、问题状态、豁免/关闭规则和报告结论口径。

发布前执行：

```bash
python3 $SKILL/tests/docs_check.py
python3 $SKILL/tests/selftest.py --quiet
python3 $SKILL/tests/test_incremental.py
```

增量数据结构见 [output-schema.md](output-schema.md)，常见失败见 [troubleshooting.md](troubleshooting.md)，本次文档差距与处理记录见 [documentation-audit.md](documentation-audit.md)。
