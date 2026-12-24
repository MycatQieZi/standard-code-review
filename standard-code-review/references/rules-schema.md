# 规则库结构说明（rules/rules.json）

## meta
| 字段 | 含义 |
|---|---|
| name / version | 规则库名与版本 |
| spec_source | 唯一规则源（规范 DOCX 版本） |
| level_policy | L1/L2/L3 适用对象（规范附录二） |
| counts | total / by_level / by_automation |

## rule 字段
| 字段 | 含义 | 来源 |
|---|---|---|
| id | 规则ID = 规范条款号，如 R-SEC-2.6.2 | 规范 |
| clause | 条款号 | 规范 |
| title | 要求摘要 | 规范原文 |
| requirement | 要求原文 | 规范原文逐字 |
| source_clause | 条款号 | 规范 |
| source_ref[] | 规范标注的"依据" | 规范原文 |
| spec | 来源规范版本 | 元数据 |
| level | L1/L2/L3 | 规范括号标注 |
| domain | 二级章节主题 | 规范 |
| gb | GB/T 39412 四类指标归属 | 规范 3.4 |
| top10[] / asvs[] | OWASP 映射 | 规范标注 |
| automation | AUTO / SEMI / MANUAL | 实现设计 |
| sev (severity_base) | 不符合时的基础缺陷级 | 规范 5.2 |
| escalation | 上调规则说明 | 规范 5.2 末段 |
| waivable | 是否可豁免 | 规范 6.2 |
| detect | 检测策略（见下） | 实现设计 |
| evidence_required[] | 判定须留存的证据 | 规范 5.3 |
| judgment | pass/fail/na 判定条件 | 规范 5.1 |

## detect.strategy
| 策略 | 用途 | 结构 |
|---|---|---|
| regex | 代码模式命中 | patterns[]：re / label / langs[] / globs[] / exclude[] / flags[] |
| config | 配置文本检查 | checks[]：key=has_header/forbid_pattern/require_all_headers，value，label |
| dependency | 复用 SBOM+漏洞 | 读 --scan-json / --vulns-json；无输入写 not_executed |
| manual | 人工判定 | note 说明核对点；引擎写 manual_required |

## 判定状态（finding.status）
| 状态 | 含义 |
|---|---|
| detected | 命中检测模式（初筛，须人工确认） |
| not_found | 扫描范围内未命中（不等于符合） |
| not_executed | 缺输入/能力而未能执行（附 reason，不得记符合） |
| manual_required | 需人工采集证据后判定 |

## 修改规则
1. 编辑 `scripts/build_rules.py` 的 RULES 列表（含逐条 source_ref）。
2. 重跑 `python3 scripts/build_rules.py`（内置自检：41 条、ID 唯一、依据非空、AUTO 策略合法）。
3. 更新 meta.version。
4. 严禁新增规范未标注的合规要求；技术实现模式可以调整，但 requirement/source_ref 必须可回溯到规范原文。
