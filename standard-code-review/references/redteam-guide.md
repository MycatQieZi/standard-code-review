# 攻击者视角审视指南（红队推演）

> 定位：在「规则初筛 → 符合性判定 → 审计报告」之后追加的一步**攻击者视角**审视，
> 回答「这个项目如果被打，会被怎么打、代码级 bug 在哪」，不回答「合规结论是什么」。
> 合规结论仍由 judge.py 的判定矩阵给出；本环节不产生新判定。

## 一、两步法

```
attack_surface.py            attack_paths.json                  redteam.py
（只读初勘：门 + 危险器材） → （人工/Agent 撰写攻击链与代码级 bug） → （逐条回查证据 → 红队报告）
        ↑
auth_coverage.py（鉴权机制 × 接口覆盖 → 匿名入口 / 透传接口，补规则盲区）
```

### 1) 攻击面初勘（机器，只读）

```bash
python3 $SKILL/scripts/attack_surface.py <项目根> \
  --json $OUT/surface.json --md $OUT/surface.md
```

产出三类原料：

- **入口点**：Java Spring 的 `@RequestMapping/@Get/Post/Put/Delete/PatchMapping`，
  Python 的 `@app/@router.get`，Node 的 `app.get/ router.post`。注解后 600 字符内抓 handler 方法名。
- **鉴权/放行配置**：`excludePathPatterns / permitAll / addInterceptors / addFilter / @PermitAll` 等。
- **危险汇聚点**：命令执行、SQL 拼接、反序列化、文件上传下载、SSRF/外部调用、XXE、
  表达式/动态执行、弱算法、硬编码凭据、日志打敏感字段、弱随机数。

要点：`attack_surface.py` 会跳过 `node_modules/target/build/dist/vendor/.git/.rebel/.audit` 等目录；
命中只是「可疑面」，**不构成漏洞**，必须进入第二步推演。

### 1.5) 鉴权覆盖分析（机器，只读）

```bash
python3 $SKILL/scripts/auth_coverage.py <项目根> \
  --json $OUT/auth_coverage.json --md $OUT/auth_coverage.md
```

从「鉴权机制 → 是否覆盖到接口」反推：识别鉴权注解切面（如 @ControllerToken）、鉴权拦截器/过滤器、Spring Security；
抽全部 HTTP 接口（class 前缀 + 方法映射），判断每个接口是「已标注鉴权 / 拦截器覆盖 / 全局安全配置 / 无鉴权（匿名）」，
并标记**透传/代理型接口**（原始参数原样转发下游：restfulDirect、getResponseFromZt、RestTemplate…）。
匿名且透传的接口通常是高危设计面（案例：`/restful/midware/{functionNo}` 未挂 @ControllerToken、末段当功能号转发中台）。
它**不产生判定结论**，供人工判定 2.5.1 / 2.3.2 与撰写攻击链；匿名接口不等于可利用，网关/WAF 是否另有拦截需部署证据。

### 2) 攻击链推演 + 证据回查（人 + 机器）

人工/Agent 读 `surface.json`、`findings.json` 与相关代码后，写 `attack_paths.json`，再：

```bash
python3 $SKILL/scripts/redteam.py --root <项目根> \
  --paths $OUT/attack_paths.json --judgment $OUT/judgment.json \
  --out $OUT/redteam.md --json $OUT/redteam.json --html $OUT/redteam.html
```

## 二、attack_paths.json 格式

```jsonc
{
  "meta": { "project": "项目名", "assessor": "填写人" },
  "paths": [
    {
      "id": "ATK-01",
      "title": "一句话说清楚怎么打",
      "goal": "攻击者想拿到什么",
      "prerequisites": ["前置条件1", "前置条件2"],
      "steps": [
        { "action": "第几步做了什么", "evidence": { "file": "相对项目根的路径", "line": 123 } }
      ],
      "impact": "打成功后会怎样",
      "difficulty": "低",            // 低 / 中 / 高（利用难度）
      "impact_level": "高",          // 高 / 中 / 低（影响）
      "confidence": "已证实",        // 已证实 / 待验证
      "rule_refs": ["2.2.1"],        // 对应规范条款号（可不写，但写了就必须存在于规则库）
      "fix": "怎么修",
      "verify": "只读的验证/核对方式（禁止对生产发起攻击）"
    }
  ],
  "bugs": [
    {
      "id": "BUG-01",
      "type": "异常吞噬",            // 见下方类型枚举
      "title": "一句话描述 bug",
      "file": "相对项目根的路径",
      "line": 36,
      "why": "为什么这是 bug（引用第几行做了什么）",
      "trigger": "什么条件下触发",
      "fix": "怎么修",
      "rule_refs": ["2.6.1"],
      "confidence": "已证实",
      "severity": "high"           // 可选：high/medium/low，供简易汇总分级；不填记「未定级」
    }
  ]
}
```

类型枚举（`type` 建议取值）：认证/权限逻辑、加密/凭据、输入校验、空指针/越界、并发/线程安全、
资源泄漏、异常吞噬、业务逻辑、配置/默认值、其他。

### 置信度口径

- **已证实**：代码证据链完整，逐行回查过调用顺序与触发条件；不代表实际打过流量。
- **待验证**：依赖运行环境、配置或外部条件的判断（如"生产开关当前是关闭的，误开即中"）。

## 三、redteam.py 的硬约束（写不进这些就会被拒）

1. **证据必须可回查**：`file` 必须在 `<项目根>` 内且存在，`line` 必须在文件行数内。
   校验失败的条目**自动移出正式清单**，进「未采信项」并给出原因，不得作为结论使用。
2. **条款号必须在规则库里**：`rule_refs` 里的每个条款必须存在于 `rules/rules.json`，
   否则整条标「未采信」。不写 `rule_refs` 可以（仅攻击面推演），但写了就要对得上。
3. **枚举必须合法**：`difficulty ∈ {低,中,高}`、`impact_level ∈ {高,中,低}`、`confidence ∈ {已证实,待验证}`。
4. **只读**：不生成可执行攻击载荷、不对目标发起请求；验证方式只能是只读核对。
5. **边界**：本报告不改合规结论。已证实的攻击链若要影响判定，必须回写 `overrides.json` 重新 judge
   （报告第七节给出「回写关系表」：条款当前判定是「符合/待人工确认」→ 需按本链证据补判）。

## 四、产出与后续

- `redteam.md / redteam.html`：结论速读 → 已证实攻击链 → 待验证攻击链 → 代码级 Bug →
  未采信项 → 修复优先序 → 与合规判定的回写关系。
- `redteam.json`：机读版（含 `rejected_paths / rejected_bugs`）。
- 排序口径：已证实优先，再按影响大 → 难度低；`--judgment` 存在时在优先序表标注每条款当前判定。

## 五、写攻击链的质量要求

- 一条链 ≤ 6 步，每步都挂代码位置；不写「可能存在」这类空话，宁缺毋滥（待验证项明确写前置条件）。
- 影响写业务后果（数据泄露、资金损失、会话劫持），不写「危害很大」。
- 既有安全特征要在前置条件里写明（例如「生产开关为 0，当前不可触发」），否则会夸大结论。
- 不把「注释/测试代码/脱敏占位符」当缺陷（与标准代码审查人工复核同一口径）。
