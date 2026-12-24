# 代码安全审计最终报告

- 项目：fsp-parent
- 被审目录：/Users/zhengyin/项目/zyfund/fsp-parent
- 报告时间：2026-12-18T11:32:54+08:00 ｜ 开始时间：2026-12-18T11:32:31+08:00
- 适用级别：L2 ｜ 规则库：1.0.0
- 流水线：项目背景初调 → 依赖漏洞查询 → 规则初筛 → 符合性判定 → 审计报告 → 攻击面初勘 → 鉴权覆盖 → 匿名接口处置对账 → 暴露面扫描 → 机制体检 → 身份参数溯源 → sink 扩展 → 代码级缺陷 → 业务逻辑清单 → 敏感信息泄露 → 脱敏副本识别 → 外部连接清单 → 密钥凭据清单 → 攻击者视角推演 → 传递依赖 → 历史密钥 → 网关证据 → 许可证检查 → 覆盖账本 → 最终报告 → 简易版问题汇总

## 执行摘要

- **规范符合性结论：不通过** —— 红线项（不可豁免）不符合：2.4.1, 2.6.1, 2.6.2, 2.6.5, 2.7.1, 2.7.2, 2.7.3, 2.8.4
- 三态分布：符合 10 ｜ 不符合 18 ｜ 不适用 10 ｜ 待人工确认 3 ｜ 未执行 0
- 攻击者视角：采信攻击链 6 条（已证实 3 条），代码级 Bug 6 个；最优先：ATK-01 匿名接口 /restful/midware/**：任意中台功能号 + 原始请求体透传
- 依赖漏洞：5 条（严重度 {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 5, "LOW": 0, "UNKNOWN": 0}）
- 检测覆盖：缺陷类 15 类中已覆盖 14、部分覆盖 1、缺口 0（缺口类须人工/红队补位，见第四章）
- 人工复核范围：已复核 23 / 372 个主源码文件（6.2%）；未覆盖模块：bug_scan 的 303 项候选（链式判空 291/异常吞噬 8/资源未关闭 4）未逐条分诊、identity_flow 21 处 unbound 候选未逐条业务确认（其中登录前自助核验流程判定为正常业务）、asset/trade 业务域资金计算逻辑（biz_logic 清单 16 项）未做深度审查、etrade-integration 的 ZyztClient 出站调用细节未逐行审查
  - 复核说明：复核集中于鉴权/验签/会话/加密/密钥管理/日志链路（安全关键路径），业务领域逻辑仅做清单级核对。判定基于静态代码与仓库内配置；网关/WAF、中台侧频控与锁定属不可见依赖，已在相应条款标注，须由运维/中台侧补充证据。
- **被审目录疑似脱敏副本**：2/42 个敏感配置项为占位符/空值（涉及 2 个文件），被审目录疑似脱敏副本；「未发现硬编码密钥」「口令合规」等配置类结论对真实仓库不成立，须对真实仓库复核（见 sanitization.md）

> 需要直接拿去整改的读者请看 **summary_report.md / summary_report.html**（简易版：只列需修复和处理的问题，风险级别高→低 × 问题类型）；本报告为完整证据版。


**流程执行状态：**

| 步骤 | 内容 | 状态 | 产物 |
|---|---|---|---|
| 环境预检 | 检查 Python/mvn/git/OSV/网关配置等前置条件 | 已执行 | `env_check.json`、`env_check.md` |
| 项目背景初调 | 全技术栈扫描（语言/框架/组件/中间件与版本） | 已执行 | `stack.json`、`stack.md` |
| 依赖漏洞查询 | OSV 公开漏洞查询（SCA） | 已执行 | `vulns.json`、`vulns.md` |
| 规则初筛 | AUTO 检测（规范 41 条编写要求） | 已执行 | `findings.json`、`findings.md` |
| 符合性判定 | 三态判定 + 红线否决 + 趋势度量 | 已执行 | `judgment.json`、`judgment.md` |
| 审计报告 | 规范 5.4 十一要素 + 5.3 证据清单 | 已执行 | `report.md`、`report.html` |
| 脱敏副本识别 | 敏感配置项是否为占位符；疑似脱敏副本时声明配置类结论须对真实仓库复核 | 已执行 | `sanitization.json`、`sanitization.md` |
| 鉴权覆盖分析 | 鉴权机制×接口覆盖：匿名入口与透传/代理接口（补规则盲区） | 已执行 | `auth_coverage.json`、`auth_coverage.md` |
| D12 敏感信息泄露检测 | 响应对象敏感字段 / 异常堆栈回显 / 全局异常处理器 / 日志打印敏感信息 | 已执行 | `response_leak.json`、`response_leak.md` |
| D13 代码级缺陷检测 | 异常吞噬 / 链式空指针 / 资源未关闭 / static SimpleDateFormat / 事务自调用 | 已执行 | `bug_scan.json`、`bug_scan.md` |
| 密钥凭据清单 | 密钥/口令/私钥的键名、位置、形态、长度（不含值），供 2.6.2/2.7.1 人工判定取材 | 已执行 | `secrets.json`、`secrets.md` |
| 身份参数溯源 | 请求身份字段是否被 token/会话重绑或比对（越权候选） | 已执行 | `identity.json`、`identity.md` |
| D07 业务逻辑检查清单 | 资金/交易/状态变更/退款/批量/回调/日切/超时 的结构化人工必检项 | 已执行 | `biz_logic.json`、`biz_logic.md` |
| sink 扩展扫描 | SQL/命令/模板表达式/反序列化/XXE/文件路径/SSRF/日志拼接 的 source→sink 候选 | 已执行 | `sinks.json`、`sinks.md` |
| 外部连接清单 | 数据库/中台/缓存/FTP/MQ 等连接目标与出站客户端：信任边界与传输加密盘点 | 已执行 | `outbound.json`、`outbound.md` |
| 攻击面初勘 | 入口点 / 鉴权放行配置 / 危险汇聚点 | 已执行 | `surface.json`、`surface.md` |
| 机制体检 | 验签/认证/会话/加密机制：有没有、会不会失效（密钥来源/降级/fail-open/频控/锁定/TTL/ECB） | 已执行 | `mechanism.json`、`mechanism.md` |
| 暴露面与开关扫描 | 测试挡板开关 / 调试端点 / CORS / 明文 http / 弱默认口令 | 已执行 | `exposure.json`、`exposure.md` |
| 匿名接口处置对账 | 匿名接口 × 人工处置意见对账；未处置项计数，不得默认视为可接受 | 已执行 | `endpoint_disposition.json` |
| 攻击者视角推演 | 攻击链 + 代码级 Bug，证据逐条回查 | 已执行 | `redteam.md`、`redteam.html`、`redteam.json` |
| 网关/WAF 证据 | 网关与 WAF 配置线索；无证据时声明可达性不可判 | 已执行 | `gateway.json`、`gateway.md` |
| 传递依赖解析 | mvn dependency:tree 证据（缺失时显式 not_executed） | 未执行：本机未找到 mvn，且未提供 --tree-file（可用 mvn dependency:tree -DoutputType=text > tree.txt 后传入） | `deps_tree.json`、`deps_tree.md` |
| 历史提交密钥扫描 | git 历史中已删除/遗留的凭据（脱敏） | 已执行 | `history_secrets.json`、`history_secrets.md` |
| D14 许可证与恶意包检查 | 组件许可证合规性 + 已知恶意包匹配（依赖传递依赖解析） | 未执行：本机未找到 mvn，且未提供 --tree-file（可用 mvn dependency:tree -DoutputType=text > tree.txt 后传入） | `license_check.json`、`license_check.md` |
| 检测覆盖账本 | 缺陷类 × 检测手段 × 命中 → 覆盖与缺口声明 | 已执行 | `coverage.json`、`coverage.md` |

## 一、项目背景（背景初调）

- 扫描文件 472 个 ｜ 模块 9 个 ｜ 生态 2 类 ｜ 组件清单 88 条（精确版本 47，范围/未定版本 41）
- 版本冲突：0 处

| 类别 | 数量 |
|---|---|
| library | 66 |
| framework | 21 |
| runtime | 1 |

- 运行时：java 17
- 框架/中间件选型（前 12 项）：com.baomidou:mybatis-plus-annotation 3.5.12、com.baomidou:mybatis-plus-extension 3.5.12、com.baomidou:mybatis-plus-spring-boot3-starter 3.5.12、org.mybatis.generator:mybatis-generator-maven-plugin 1.3.2、org.mybatis.spring.boot:mybatis-spring-boot-starter 3.0.5、org.springframework.boot:spring-boot-starter-data-redis 3.5.16、org.springframework.boot:spring-boot-starter-aop、org.springframework.boot:spring-boot-starter-cache、org.springframework.boot:spring-boot-starter-jdbc、org.springframework.boot:spring-boot-starter-log4j2、org.springframework.boot:spring-boot-starter-test、org.springframework.boot:spring-boot-starter-thymeleaf（另 3 项见 stack.json）

### 依赖漏洞（OSV/SCA）

- 查询组件 40 个 ｜ 命中漏洞组件 2 个 ｜ 漏洞 5 条 ｜ 查询失败 0 ｜ 未解析版本跳过 42
- 严重度分布：{"CRITICAL": 0, "HIGH": 0, "MEDIUM": 5, "LOW": 0, "UNKNOWN": 0}

| 组件 | 版本 | CVE | 严重度 | 修复版本 | 摘要 |
|---|---|---|---|---|---|
| org.apache.logging.log4j:log4j-core | 2.25.3 | CVE-2026-34480 | MEDIUM | 2.25.4 | Apache Log4j Core: Silent log event loss in XmlLayout due to |
| org.apache.logging.log4j:log4j-core | 2.25.3 | CVE-2026-34478 | MEDIUM | 2.25.4 | Apache Log4j Core: log injection in `Rfc5424Layout` due to s |
| org.apache.logging.log4j:log4j-core | 2.25.3 | CVE-2026-34477 | MEDIUM | 2.25.4 | Apache Log4j Core: `verifyHostName` attribute silently ignor |
| org.apache.logging.log4j:log4j-core | 2.25.3 | CVE-2026-34479 | MEDIUM | 2.25.4 | Apache Log4j 1 to Log4j 2 bridge: silent log event loss in L |
| org.apache.logging.log4j:log4j-api | 2.25.3 | CVE-2026-49844 | MEDIUM | 2.25.5, 2.26.1 | Apache Log4j API: Improper encoding of non-finite floating-p |

### 供应链与源码外证据（补充）

- 传递依赖：**未解析**（本机未找到 mvn，且未提供 --tree-file（可用 mvn dependency:tree -DoutputType=text > tree.txt 后传入））；stack.json 中未解析版本 41 个，2.10.1 的传递依赖部分须人工补证
- 历史提交密钥：扫描提交 300 个，命中 23 处（已脱敏，详见 `history_secrets.md`）
- 网关/WAF 证据：未发现配置证据 —— 匿名入口是否对外可达**不可判**，需部署侧提供网关路由与鉴权配置

## 二、合规审计（规范符合性）

### 2.1 规范符合性结论

**不通过**

> 红线项（不可豁免）不符合：2.4.1, 2.6.1, 2.6.2, 2.6.5, 2.7.1, 2.7.2, 2.7.3, 2.8.4

| 判定 | 数量 |
|---|---|
| 符合 | 10 |
| 不符合 | 18 |
| 不适用 | 10 |
| 待人工确认 | 3 |
| 未执行 | 0 |

合规度 32.3% / 风险指数 156 为**实现层趋势度量，非规范评分**，不决定结论与门禁。

### 2.2 审计准则与依据文件

- 核心准则：《代码编写与安全审计规范.docx》（V1.0）—— 规则与判定的唯一来源。

| 依据文件 | 类别 | 性质 | 涉及条款数 |
|---|---|---|---|
| OWASP ASVS | 国际规范 | 参考 | 15 |
| OWASP Top 10 2025 | 国际规范 | 参考 | 13 |
| GB/T 38674 | 国家标准 | 推荐 | 11 |
| JR/T 0071 | 行业标准 | 强制（金融） | 6 |
| GB/T 34944-2017 | 国家标准 | 推荐 | 4 |
| 个人信息保护法 | 法律 | 强制 | 4 |
| PCI DSS | 国际规范 | 参考（支付） | 3 |
| GB/T 34943-2017 | 国家标准 | 推荐 | 2 |
| GB/T 39412 | 国家标准 | 强制引用 | 2 |
| GB/T 43698-2024 | 国家标准 | 推荐 | 2 |
| 商业银行 API 安全管理规范 | 行业标准 | 推荐 | 2 |
| 密码法 | 法律 | 强制 | 2 |
| 移动互联网应用程序生命周期安全管理指南 | 行业标准 | 推荐 | 2 |
| GB/T 22239 | 国家标准 | 强制引用 | 1 |
| GB/T 34946-2017 | 国家标准 | 推荐 | 1 |
| JR/T 0068-2020 | 行业标准 | 强制（网银） | 1 |
| 商业银行应用程序接口安全管理规范 | 行业标准 | 推荐 | 1 |
| 安全编码通用要求 | 规范/要求 | 推荐 | 1 |
| 密评要求 | 规范/要求 | 推荐 | 1 |
| 网络安全法 | 法律 | 强制 | 1 |

### 2.3 逐条符合性判定矩阵

| 规则 | 条款 | 要求 | 判定 | 级别 | 缺陷级(基础→最终) | 依据 |
|---|---|---|---|---|---|---|
| R-SEC-2.1.1 | 2.1.1 | 信任边界外输入白名单校验、服务端执行 | 符合 | L1 | high → - | GB/T 38674 输出净化要求; OWASP ASVS V1、V2; OWASP Top 10 2025 A05 注入 |
| R-SEC-2.1.2 | 2.1.2 | 校验前只解码/转义一次 | 不适用 | L2 | medium → - | OWASP ASVS V1.1.1 |
| R-SEC-2.1.3 | 2.1.3 | 输出编码按上下文、最后一步执行 | 不适用 | L1 | high → - | OWASP ASVS V1.1.2、V1.2.1 |
| R-SEC-2.1.4 | 2.1.4 | SQL/XML/LDAP/命令参数化，禁止拼接 | 符合 | L1 | high → - | GB/T 38674; OWASP Top 10 2025 A05 |
| R-SEC-2.1.5 | 2.1.5 | 禁止重定向到用户可控不可信站点 | 符合 | L2 | medium → - | GB/T 38674 |
| R-SEC-2.2.1 | 2.2.1 | 关键业务参数服务端完整性校验 | 不符合 | L2 | high → high | GB/T 34944-2017 关键参数篡改; OWASP ASVS V2 |
| R-SEC-2.2.2 | 2.2.2 | 反序列化防护、敏感数据不入序列化对象 | 符合 | L2 | high → - | GB/T 34944-2017 可序列化的类、包含敏感数据; OWASP Top 10 2025 A08 |
| R-SEC-2.2.3 | 2.2.3 | 防竞态/越权/重复提交、幂等与并发控制 | 不符合 | L2 | high → medium | OWASP Top 10 2025 A06 不安全设计; OWASP ASVS V2 |
| R-SEC-2.3.1 | 2.3.1 | 安全响应头与 CORS 策略 | 不符合 | L2 | medium → medium | OWASP ASVS V3、V13; OWASP Top 10 2025 A02 安全配置错误 |
| R-SEC-2.3.2 | 2.3.2 | API 服务端授权、防 IDOR/批量拉取 | 不符合 | L1 | high → high | OWASP ASVS V4; OWASP Top 10 2025 A01 |
| R-SEC-2.3.3 | 2.3.3 | 文件上传白名单/路径穿越防护 | 不符合 | L1 | high → high | GB/T 38674; OWASP ASVS V5 |
| R-SEC-2.4.1 | 2.4.1 | 口令不明文存储、传输加密、禁 GET 传敏感参数 | 不符合 | L1 | high → high | GB/T 38674; 安全编码通用要求 |
| R-SEC-2.4.2 | 2.4.2 | 特权账号 MFA、失败锁定告警 | 不适用 | L2 | high → - | OWASP ASVS V6; PCI DSS Req.8 |
| R-SEC-2.4.3 | 2.4.3 | 会话标识安全随机、轮换、Cookie 三属性 | 符合 | L1 | high → - | GB/T 34944-2017 会话永不过期; OWASP ASVS V7 |
| R-SEC-2.4.4 | 2.4.4 | JWT 签名/有效期/签发者校验、禁 none | 不适用 | L2 | high → - | OWASP ASVS V9 |
| R-SEC-2.5.1 | 2.5.1 | 默认拒绝、最小权限、服务端判定 | 不符合 | L1 | high → high | GB/T 38674 最小权限; OWASP ASVS V8; OWASP Top 10 2025 A01 |
| R-SEC-2.5.2 | 2.5.2 | 垂直/水平越权防护、对象归属校验 | 不符合 | L1 | high → high | OWASP ASVS V8; OWASP Top 10 2025 A01 |
| R-SEC-2.6.1 | 2.6.1 | 敏感数据加密、禁弱算法 | 不符合 | L1 | high → high | GB/T 38674; 密码法第二十七条; OWASP Top 10 2025 A04 |
| R-SEC-2.6.2 | 2.6.2 | 禁止硬编码密钥/口令/私钥 | 不符合 | L1 | high → high | GB/T 38674 禁止硬编码密钥; 商业银行 API 安全管理规范 |
| R-SEC-2.6.3 | 2.6.3 | 密码学安全随机数、禁可预测种子 | 符合 | L2 | medium → - | GB/T 38674 |
| R-SEC-2.6.4 | 2.6.4 | 商密算法 SM2/3/4 与密评条件 | 不适用 | L2 | high → - | 密码法第二十七条; JR/T 0071 §8.1.9.7 b); 密评要求 |
| R-SEC-2.6.5 | 2.6.5 | TLS 1.2+ 与证书校验 | 不符合 | L1 | high → high | OWASP ASVS V12; PCI DSS Req.4 |
| R-SEC-2.7.1 | 2.7.1 | 敏感数据范围与信任边界 | 不符合 | L1 | high → high | GB/T 38674; 个人信息保护法第二十八条 |
| R-SEC-2.7.2 | 2.7.2 | 个人信息分类、加密/去标识化 | 不符合 | L2 | high → high | 个人信息保护法第五十一条、第二十八条 |
| R-SEC-2.7.3 | 2.7.3 | 日志不记录明文口令/完整卡号/身份证号 | 不符合 | L1 | high → high | 个人信息保护法第五十一条; 商业银行 API 安全管理规范日志要求 |
| R-SEC-2.7.4 | 2.7.4 | 高风险场景事前 PIA、代码落实措施 | 待人工确认 | L2 | high → - | 个人信息保护法第五十五条 |
| R-SEC-2.7.5 | 2.7.5 | 开发/测试/生产分离与脱敏 | 符合 | L1 | high → - | JR/T 0071 §7.1.9.4 a)、§8.1.9.4 a) |
| R-SEC-2.8.1 | 2.8.1 | 制定并遵循代码编写安全规范 | 不适用 | L1 | medium → - | JR/T 0071 §8.1.9.4 d); GB/T 22239 |
| R-SEC-2.8.2 | 2.8.2 | 资源使用安全、C/C++ 禁不安全函数 | 不适用 | L2 | high → - | GB/T 39412 资源使用安全缺陷; GB/T 34943-2017 |
| R-SEC-2.8.3 | 2.8.3 | 并发同步、异常不暴露堆栈 | 不符合 | L2 | medium → medium | GB/T 39412 代码实现安全缺陷; OWASP Top 10 2025 A10 |
| R-SEC-2.8.4 | 2.8.4 | 无调试代码/后门/逻辑炸弹/外链 | 不符合 | L1 | high → high | JR/T 0071 §7.1.9.4 c)、§8.1.9.4 g); 移动互联网应用程序生命周期安全管理指南 6.2.4 |
| R-SEC-2.9.1 | 2.9.1 | 安全事件日志可追溯、留存≥6个月 | 待人工确认 | L1 | high → - | 网络安全法第二十三条; OWASP ASVS V16 |
| R-SEC-2.9.2 | 2.9.2 | 日志集中防篡改、异常监测告警 | 待人工确认 | L2 | medium → - | OWASP Top 10 2025 A09; PCI DSS Req.10 |
| R-SEC-2.9.3 | 2.9.3 | 错误信息不泄露堆栈/DB 结构/版本 | 符合 | L1 | medium → - | OWASP Top 10 2025 A10 |
| R-SEC-2.10.1 | 2.10.1 | SBOM、漏洞组件不引入、及时升级 | 不符合 | L1 | high → high | GB/T 43698-2024; GB/T 38674 第三方组件评估; OWASP Top 10 2025 A03 |
| R-SEC-2.10.2 | 2.10.2 | 第三方代码权限管理、不热更新、交付前恶检 | 符合 | L1 | high → - | 移动互联网应用程序生命周期安全管理指南 6.2.4; JR/T 0071 §7.1.9.5 a)、§8.1.9.5 a) |
| R-SEC-2.10.3 | 2.10.3 | 自动化漏洞比对与静态分析、外包源码后门审查 | 不符合 | L2 | medium → medium | GB/T 43698-2024; JR/T 0071 §8.1.9.5 c) |
| R-SEC-2.11.1 | 2.11.1 | C/C++ 缓冲区溢出等排查 | 不适用 | L2 | high → - | GB/T 34943-2017 |
| R-SEC-2.11.2 | 2.11.2 | Java 九大类漏洞排查（GB/T 34944） | 符合 | L2 | medium → - | GB/T 34944-2017 |
| R-SEC-2.11.3 | 2.11.3 | C# 源码漏洞测试（GB/T 34946） | 不适用 | L2 | medium → - | GB/T 34946-2017 |
| R-SEC-2.11.4 | 2.11.4 | 网银/移动金融客户端源码审计与 SDK 防护 | 不适用 | L2 | high → - | JR/T 0068-2020; 商业银行应用程序接口安全管理规范 |

### 2.4 不符合项、分级与理由

| 规则 | 条款 | 问题 | 缺陷级 | 红线(不可豁免) | 判定理由 |
|---|---|---|---|---|---|
| R-SEC-2.2.1 | 2.2.1 | 关键业务参数服务端完整性校验 | high | 否 | H5 验签机制实际失效：签名密钥直接取自调用方可控的 tradeMode 头（SignatureUtil.java:114-116），POST 待签名串仅含调用方已知的 body（SignatureUtil.java:45-51）、GET 仅含调用方自填头（:37-44），HmacSHA1/SHA256 算法可由 sigVersion 头降级（:81），签名串无服务端时间戳/nonce 约束且重放防护 requestNo 为调用方自生成（CommonHeaderHandleInterceptor.java:50-56）。任何掌握公开算法细节的调用方均可自签名进入全部非白名单接口 |
| R-SEC-2.2.3 | 2.2.3 | 防竞态/越权/重复提交、幂等与并发控制 | medium | 否 | 关键业务（密码修改/绑卡/交易）应用侧未见显式幂等键或唯一约束防重，防重放仅依赖请求方自生成 requestNo 的一次性标记（CommonHeaderHandleInterceptor.java:50-56），且该机制可被更换 requestNo 规避（见攻击链 ATK-03）；biz_logic 人工必检清单 16 项（高风险 10 项）未见逐项关闭结论 |
| R-SEC-2.3.1 | 2.3.1 | 安全响应头与 CORS 策略 | medium | 否 | 4 处 @CrossOrigin 未限定 origin（等价任意来源）；server.error.include-stacktrace=never 已配置（application.properties:29），未见 CSP/HSTS/X-Frame-Options 等其他安全响应头配置 |
| R-SEC-2.3.2 | 2.3.2 | API 服务端授权、防 IDOR/批量拉取 | high | 否 | POST /restful/midware/** 未挂 @ControllerToken，路径末段直接作为中台功能号、请求体原样透传（RestfulController.java:46-57），可匿名调用中台任意功能（查询/修改他人数据、Z HJYMM 改密等）；identity_flow 另检出 21 处身份字段未见绑定候选（identity.json） |
| R-SEC-2.3.3 | 2.3.3 | 文件上传白名单/路径穿越防护 | high | 否 | /user/sfzUpload 身份证图片上传无扩展名/大小/MIME 白名单校验（UserServiceImpl.java:1404-1424 仅判空后 uploadFileToFtp），且该接口被验签豁免（H5SignatureFilter.java:60）；mapper/pom 的 12 处路径初筛命中经核为误报 |
| R-SEC-2.4.1 | 2.4.1 | 口令不明文存储、传输加密、禁 GET 传敏感参数 | high | 是 | 登录 dl/wxdl 无失败计数与锁定（mechanism.json AUTH-LOCK，UserServiceImpl.java:246、:1881）；短信验证码发送 yzmfs 方法体内无频控（UserServiceImpl.java:324-336，isSendYzm 频控方法存在但未被调用）；验证码核验 yzmxy 无尝试次数限制（:348-377）；网关侧无限流证据（gateway.json 证据 0 条） |
| R-SEC-2.5.1 | 2.5.1 | 默认拒绝、最小权限、服务端判定 | high | 否 | 接口默认需 token（ValidateTokenAspect）总体成立，但存在两个无鉴权缺口：/restful/midware/**（RestfulController.java:46 无 @ControllerToken）与 /sync/syncFundInfo、/sync/syncDictionary（SyncDataController.java:24、:30 无鉴权注解且被验签豁免 H5SignatureFilter.java:62），匿名接口共 46 个且无网关拦截证据（gateway.json=0） |
| R-SEC-2.5.2 | 2.5.2 | 垂直/水平越权防护、对象归属校验 | high | 否 | token 上下文 custNo/custId 绑定校验存在（ValidateTokenAspect.java:117-149），但多处归属比较已被注释停用（UserServiceImpl.java:1009、:1069 的 bangFlag/custNo 比对，PasswordServiceImpl.java:90），退化为仅依赖中台 bangFlag 返回；identity_flow 21 处身份字段未见绑定候选待逐条确认 |
| R-SEC-2.6.1 | 2.6.1 | 敏感数据加密、禁弱算法 | high | 是 | AESUtil 使用 Cipher.getInstance("AES") 默认 ECB 模式（AESUtil.java:38、:94），密钥由硬编码常量 SHA-256 派生且保留 SHA1PRNG 旧派生兜底（:24、:107-126）；已用于业务响应字段加解密（AbstractBaseService.java:258）。ECB 相同明文同密文，泄漏数据结构且密钥强度依赖公开源码中的常量 |
| R-SEC-2.6.2 | 2.6.2 | 禁止硬编码密钥/口令/私钥 | high | 是 | 代码硬编码对称密钥常量（AESUtil.java:24 encodeRules）；SM2 请求私钥明文入库 etrade/etrade-web/src/main/resources/application.properties:56（sm2.req.private.key，64 位 hex）；私钥被日志完整输出（PwdEncryptUtils.java:144）；git 历史 23 条凭据命中（history_secrets.json，含 RequestNoFilter.java:98 旧签名 secret、各环境 DB/Redis 口令提交） |
| R-SEC-2.6.5 | 2.6.5 | TLS 1.2+ 与证书校验 | high | 是 | 出站通道 8 个明文：中台 http://18.x:35001（application-{prod,gray,uat,sit}.properties:25-26）、FTP/SFTP 明文 ftp 18.8.3.14（application-prod.properties:93-98）、Redis 未启用 TLS（:72-79）、jdbc 未启用 SSL（:14）、UserInterceptor.java:45 http:// 跳转；均为机构内网段，缓解因素为内网隔离，但代码层无 TLS1.2+ 强制 |
| R-SEC-2.7.1 | 2.7.1 | 敏感数据范围与信任边界 | high | 是 | 信任边界存在缺口：/restful/midware/** 任意中台功能透传（RestfulController.java:46-57）、/sync/* 内部同步可匿名触发（SyncDataController.java:24、:30）；46 个匿名接口对外可达性无网关证据（gateway.json 证据 0 条），敏感数据（证件号/手机号/交易账号）在匿名流程中直接进入下游 |
| R-SEC-2.7.2 | 2.7.2 | 个人信息分类、加密/去标识化 | high | 是 | 个人信息保护措施部分存在（DataMaskUtils 脱敏 + H5ResponseBodyAdvice 响应加解密），但日志直接输出可还原身份的 token 明文（TokenServiceImpl.java:159、UserServiceImpl.java:285，response_leak.json LEAK-002/003），且匿名接口中 certNo/mobile 原样传下游 21 处未见绑定（identity.json unbound） |
| R-SEC-2.7.3 | 2.7.3 | 日志不记录明文口令/完整卡号/身份证号 | high | 是 | 日志完整输出 4 处敏感凭据/令牌：SM2 私钥（PwdEncryptUtils.java:144）、SFTP 私钥信息（etrade/etrade-biz/src/main/java/com/ect/fsp/core/utils/SFTPUtils.java:137）、token 全文（TokenServiceImpl.java:159、UserServiceImpl.java:285），见 response_leak.json LEAK-001~004 |
| R-SEC-2.8.3 | 2.8.3 | 并发同步、异常不暴露堆栈 | medium | 否 | Exceptions.java:34 异常信息疑似直接返回；bug_scan.json 检出异常吞噬 8 项、链式判空候选 291 项未见统一处置；server.error.include-stacktrace=never 已配置（application.properties:29）作为缓解 |
| R-SEC-2.8.4 | 2.8.4 | 无调试代码/后门/逻辑炸弹/外链 | high | 是 | 生产包内保留测试后门代码路径：requestNo=88888888 + h5Test=1 可绕过短信核验进入改密流程（PasswordServiceImpl.java:70-118、UserServiceImpl.java:1047、:2016），另有 h5Test 测试数据分支 55 处（exposure.json）。当前生产 h5Test=0（application-prod.properties:38）为开关级缓解，但代码仍随生产发布，误开即构成改密绕过后门 |
| R-SEC-2.10.1 | 2.10.1 | SBOM、漏洞组件不引入、及时升级 | high | 否 | log4j-core 2.25.3 存在 4 个 MEDIUM CVE（CVE-2026-34477/34478/34479/34480，修复 2.25.4）、log4j-api 2.25.3 存在 CVE-2026-49844（修复 2.25.5/2.26.1），见 vulns.json；另有 41 个组件版本未锁定（stack.json summary） |
| R-SEC-2.10.3 | 2.10.3 | 自动化漏洞比对与静态分析、外包源码后门审查 | medium | 否 | 本次审计已执行 OSV 漏洞比对与静态规则扫描，但项目仓库内未见常态化的自动化漏洞比对/静态分析配置（无 CI 扫描配置文件命中，findings R-SEC-2.10.3 引擎 not_found），持续性要求无法由代码证实 |

### 2.5 不适用条款及理由

- 2.1.2 校验前只解码/转义一次：纯 JSON BFF 接口，无 HTML/模板/URL 多层解码场景，不存在校验前多次解码的输入链
- 2.1.3 输出编码按上下文、最后一步执行：系统无 HTML 输出（响应全部为 JSON），不存在按上下文输出编码的场景；无模板渲染
- 2.4.2 特权账号 MFA、失败锁定告警：本系统为面向个人客户的 H5 自助服务，无特权账号/运维管理台体系；登录失败锁定在 2.4.1 判定中已覆盖
- 2.4.4 JWT 签名/有效期/签发者校验、禁 none：系统未使用 JWT，会话凭证为服务端 Redis 不透明 token（TokenServiceImpl.java:82-101），JWT 签名算法/iss/none 校验要求无适用对象
- 2.6.4 商密算法 SM2/3/4 与密评条件：本系统传输加密已采用国密 SM2（请求/响应体加解密，PwdEncryptUtils.java:1-106 + BouncyCastle sm2p256v1），不涉及 SM3 摘要/SM4 对称加密的使用场景；本次审计范围未收到密评项目书对算法套件的强制要求声明
- 2.8.1 制定并遵循代码编写安全规范：流程性要求（制定并遵循规范文档），代码审查产物无法判定制度存在性与执行记录，须由制度文档审查覆盖
- 2.8.2 资源使用安全、C/C++ 禁不安全函数：项目无 C/C++ 源码（技术栈全为 Java 17/Maven，stack.json）；Java 资源使用安全在 2.8.3 与 bug_scan 候选清单（资源未关闭 4 项）中承接
- 2.11.1 C/C++ 缓冲区溢出等排查：项目无 C/C++ 源码（stack.json 技术栈为 Java 17/Node 无 C 系代码）
- 2.11.3 C# 源码漏洞测试（GB/T 34946）：项目无 C# 源码（stack.json 技术栈为 Java 17）
- 2.11.4 网银/移动金融客户端源码审计与 SDK 防护：本项目为服务端基金 H5 BFF（etrade 对接中台），不含网银/移动金融客户端源码与 SDK 防护对象

### 2.6 待人工确认 / 未执行

共 3 项未形成结论（待人工确认 3、未执行 0）。未形成结论的条款**不参与「通过」判定**，须按核对清单补做：

| 规则 | 条款 | 要求 | 当前 | 自动化 |
|---|---|---|---|---|
| R-SEC-2.7.4 | 2.7.4 | 高风险场景事前 PIA、代码落实措施 | 待人工确认 | MANUAL |
| R-SEC-2.9.1 | 2.9.1 | 安全事件日志可追溯、留存≥6个月 | 待人工确认 | SEMI |
| R-SEC-2.9.2 | 2.9.2 | 日志集中防篡改、异常监测告警 | 待人工确认 | MANUAL |

## 三、攻击者视角（红队推演）

### 3.1 攻击面初勘

- 对外入口点 138 个 ｜ 鉴权/放行配置命中 17 处
- 危险汇聚点：命令执行 0；SQL 拼接 3；反序列化 1；文件上传/下载 16；SSRF/外部调用 23；XXE/XML 2；表达式/动态执行 0；弱算法 18；硬编码凭据 1；日志打敏感字段 1；弱随机数 8

### 3.2 鉴权覆盖分析（补规则盲区）

- 接口 129 个 ｜ 未被鉴权机制覆盖 46 个 ｜ 透传/代理型接口 2 个 ｜ **匿名且透传 1 个**
- 识别到的鉴权机制：@ControllerToken

| 方法 | 路径 | 位置 | 转发调用 |
|---|---|---|---|
| ANY | `/restful/midware/**` | `etrade/etrade-web/src/main/java/com/ect/fsp/etrade/controller/RestfulController.java:46` | getResponseFromZt |

> 匿名接口清单（46 个）见 `auth_coverage.md`；其中登录/验证码/同步等按设计可能本就匿名，须逐个人工确认后取舍。

### 3.3 身份参数溯源（越权候选，L2）

- 方法 160 个涉及请求身份字段 ｜ **未绑定候选 21** ｜ 有上下文但字段仍被用 20 ｜ 已与上下文比对 22

| 方法 | 字段 | 来源 | 位置 | 代码 |
|---|---|---|---|---|
| resetByAddCard | certNo | DTO(ResetByAddCardParam) | `etrade/etrade-biz/src/main/java/com/ect/fsp/etrade/biz/password/impl/PasswordServiceImpl.java:48` | `cxkhbhIn.setCertId(param.getCertNo());` |
| reset | certNo | DTO(ResetParam) | `etrade/etrade-biz/src/main/java/com/ect/fsp/etrade/biz/password/impl/PasswordServiceImpl.java:101` | `pdzczjsfkkhIn.setCertNo(param.getCertNo());` |
| reset | certNo | DTO(ResetParam) | `etrade/etrade-biz/src/main/java/com/ect/fsp/etrade/biz/password/impl/PasswordServiceImpl.java:111` | `String custNo = (String) redisService.get(RedisKey.resetPwdCust(param.getCertNo(` |
| reset | certNo | DTO(ResetParam) | `etrade/etrade-biz/src/main/java/com/ect/fsp/etrade/biz/password/impl/PasswordServiceImpl.java:146` | `paramMap.put("certNo", param.getCertNo());` |
| jyzh | tradeAcco | DTO(JyzhIn) | `etrade/etrade-biz/src/main/java/com/ect/fsp/etrade/biz/trade/impl/TradeServiceImpl.java:71` | `jyzhIn.setOtherTradeAcco(getShortTradeacco(jyzhIn.getTradeAcco()));` |
| pdzczjsfkkhV2 | certNo | DTO(PdzczjsfkkhIn) | `etrade/etrade-biz/src/main/java/com/ect/fsp/etrade/biz/user/impl/UserServiceImpl.java:218` | `cxkhbhIn.setCertId(pdzczjsfkkhIn.getCertNo());` |
| yzmfs | mobile | DTO(YzmfsIn) | `etrade/etrade-biz/src/main/java/com/ect/fsp/etrade/biz/user/impl/UserServiceImpl.java:329` | `redisService.set(RedisKey.smsRequest(requestNo), yzmxyIn.getMobile() + yzmxyIn.g` |
| yzmxy | mobile | DTO(YzmxyIn) | `etrade/etrade-biz/src/main/java/com/ect/fsp/etrade/biz/user/impl/UserServiceImpl.java:348` | `String mobile = yzmxyIn.getMobile();` |
| yzmxy | mobile | DTO(YzmxyIn) | `etrade/etrade-biz/src/main/java/com/ect/fsp/etrade/biz/user/impl/UserServiceImpl.java:368` | `zyztResponseResult.getResBody().put("mobile", yzmxyIn.getMobile());` |
| zhjymm | certNo | DTO(ZhjymmIn) | `etrade/etrade-biz/src/main/java/com/ect/fsp/etrade/biz/user/impl/UserServiceImpl.java:1076` | `pdzczjsfkkhIn.setCertNo(zhjymmIn.getCertNo());` |

（仅列前 10 条，完整 21 条见 `identity.md`）

> 未绑定仅表示「未见 token/会话身份绑定或比对」，须人工确认（本人操作带 custNo 属正常业务）。

### 3.4 sink 扩展候选（source→sink，L2）

- 候选 75 条（参数直达 73）：日志拼接 8；SSRF·外部请求 60；文件与路径 7

| 类别 | 位置 | 来源 | 代码 |
|---|---|---|---|
| 日志拼接 | `etrade/etrade-biz/src/main/java/com/ect/fsp/core/utils/ClientUtil.java:25` | 参数 data | `log.info("请求数据:"+data);` |
| SSRF·外部请求 | `etrade/etrade-biz/src/main/java/com/ect/fsp/core/utils/ClientUtil.java:26` | 参数 path | `URL url = new URL(path);` |
| 文件与路径 | `etrade/etrade-biz/src/main/java/com/ect/fsp/core/utils/SFTPUtils.java:225` | 参数 uploadFile | `File file = new File(uploadFile);` |
| 文件与路径 | `etrade/etrade-biz/src/main/java/com/ect/fsp/core/utils/SFTPUtils.java:226` | 参数 directory、参数 fileName | `upload(directory, fileName, new FileInputStream(file));` |
| 文件与路径 | `etrade/etrade-biz/src/main/java/com/ect/fsp/core/utils/SFTPUtils.java:275` | 参数 saveFile | `File file = new File(saveFile);` |
| 文件与路径 | `etrade/etrade-biz/src/main/java/com/ect/fsp/core/utils/SFTPUtils.java:276` | 参数 downloadFile | `sftp.get(downloadFile, new FileOutputStream(file));` |
| SSRF·外部请求 | `etrade/etrade-biz/src/main/java/com/ect/fsp/etrade/biz/asset/impl/AssetServiceImpl.java:241` | 参数 zccxIn | `zyztResponseResult = zyztService.getResponseFromZt(ZyztConstant.INTERFACE_ZCCX, ` |
| SSRF·外部请求 | `etrade/etrade-biz/src/main/java/com/ect/fsp/etrade/biz/bank/impl/BankServiceImpl.java:26` | 参数 bankChangeIn | `ZyztResponseResult zyztResponseResult = zyztService.getResponseFromZt(ZyztConsta` |
| SSRF·外部请求 | `etrade/etrade-biz/src/main/java/com/ect/fsp/etrade/biz/fund/impl/FundServiceImpl.java:552` | 参数 xtgzrcxIn | `ZyztResponseResult zyztResponseResult = zyztService.getResponseFromZt(ZyztConsta` |
| SSRF·外部请求 | `etrade/etrade-biz/src/main/java/com/ect/fsp/etrade/biz/fund/impl/FundServiceImpl.java:580` | 参数 cxgzjjIn | `ZyztResponseResult zyztResponseResult = zyztService.getResponseFromZt(ZyztConsta` |
| SSRF·外部请求 | `etrade/etrade-biz/src/main/java/com/ect/fsp/etrade/biz/fund/impl/FundServiceImpl.java:598` | 参数 cxgzjjIn | `ZyztResponseResult yhcc = zyztService.getResponseFromZt(ZyztConstant.INTERFACE_Z` |
| SSRF·外部请求 | `etrade/etrade-biz/src/main/java/com/ect/fsp/etrade/biz/fund/impl/FundServiceImpl.java:717` | 参数 bjgzjjIn | `ZyztResponseResult zyztResponseResult = zyztService.getResponseFromZt(ZyztConsta` |

> 参数直达仅表示同方法参数出现在 sink 语句，不等于可利用；完整列表见 `sinks.md`。

### 3.5 攻击链（按修复优先序）

- 采信 6 条（已证实 3 / 待验证 3）；未采信 0 条。

| 优先级 | ID | 攻击链 | 影响 | 难度 | 置信度 | 对应条款 | 修复要点 |
|---|---|---|---|---|---|---|---|
| P1 | ATK-01 | 匿名接口 /restful/midware/**：任意中台功能号 + 原始请求体透传 | 高 | 低 | 已证实 | 2.3.2, 2.5.1, 2.7.1 | 补 @ControllerToken（token 绑定）；功能号白名单 + 每功能号参数 schema 校验；或下线该透传接口，改为逐功能显式实现 |
| P2 | ATK-02 | H5 验签机制可自签伪造：密钥=tradeMode 头，算法可降级，签名串由调用方全控 | 高 | 低 | 已证实 | 2.2.1, 2.1.1, 2.6.2 | 密钥改为服务端按渠道分配的高熵密钥（配置/KMS），禁止取自请求参数；签名串加入服务端时间戳+一次性 nonce 并校验有效期；固定 HmacSHA256 并拒绝弱算法；异常分支直接 401 终止 |
| P3 | ATK-03 | 防重放标记可由攻击者自生成请求号绕过 | 高 | 低 | 已证实 | 2.2.1 | nonce/时间戳由签名内容固定（服务端校验新鲜度与一次性），requestNo 与签名强绑定，签名串纳入时间戳并限制 ±5 分钟 |
| P4 | ATK-05 | test 直通后门：requestNo=88888888 + h5Test=1 时绕过短信核验改密 | 高 | 中 | 待验证 | 2.8.4, 2.4.1 | 删除 88888888 直通分支与 h5Test 测试数据分支（55 处），测试挡板走独立测试模块/Profile 且不进生产 artifact；对生产 artifact 做关键词扫描卡点 |
| P5 | ATK-04 | 短信验证码链路可被批量轰炸/撞码（频控缺位） | 中 | 低 | 待验证 | 2.4.1, 2.4.2 | yzmfs 按手机号+IP 做 60s 间隔与单日上限（接入 isSendYzm 或网关 limit_req）；yzmxy/登录按账号+IP 连续失败锁 5 分钟并递增图形验证；须确认中台侧是否已有频控并留证据 |
| P6 | ATK-06 | 匿名内部同步触发口 /sync/*（数据同步 DoS/脏数据） | 中 | 低 | 待验证 | 2.5.1, 2.7.1 | /sync/* 补 token/IP 白名单鉴权，或从对外路由下线（仅保留 quartz 定时触发） |

> 每条链的完整步骤与代码证据见 `redteam.md` 附件（本报告只列摘要）。

### 3.6 代码级 Bug 清单（实现缺陷，不直接产生三态判定）

| ID | 类型 | 位置 | 问题 | 修复建议 | 置信度 |
|---|---|---|---|---|---|
| BUG-01 | 加密/凭据 | `fsp-core/src/main/java/com/ect/fsp/core/utils/secret/AESUtil.java:38` | AES 默认 ECB 模式 + 硬编码密钥常量 + SHA1PRNG 旧派生 | 改 AES/GCM/NoPadding+随机 96bit IV 或 AES/CBC+随机 IV+HMAC；密钥移出源码走 KMS/配置注入并轮换 | 已证实 |
| BUG-02 | 加密/凭据 | `fsp-core/src/main/java/com/ect/fsp/core/utils/PwdEncryptUtils.java:144` | SM2 请求私钥明文入库且被日志完整输出 | 删除日志输出；私钥迁 KMS 或硬件密码机生成保管，仓库改存公钥与配置引用；立即轮换该 SM2 密钥对 | 已证实 |
| BUG-03 | 输入校验 | `etrade/etrade-biz/src/main/java/com/ect/fsp/etrade/biz/comm/impl/TokenServiceImpl.java:159` | token 明文与 SFTP 私钥信息写入应用日志 | 日志只输出脱敏前缀（如前 6 位）；SFTP 凭据字段改为掩码 | 已证实 |
| BUG-04 | 认证/权限逻辑 | `etrade/etrade-biz/src/main/java/com/ect/fsp/etrade/biz/user/impl/UserServiceImpl.java:1069` | 越权防护的 custNo/bangFlag 比对被整行注释停用 | 恢复服务端 custNo 强比对（中台 bangFlag 之外保留本地一致性校验），并注释说明保留原因与责任人 | 已证实 |
| BUG-05 | 配置/默认值 | `etrade/etrade-web/src/main/java/com/ect/fsp/etrade/controller/UserController.java:380` | @CrossOrigin 未限定 origin（等价任意来源） | 显式 allowedOrigins 为业务域名白名单，或统一由网关 CORS 策略管理 | 已证实 |
| BUG-06 | 并发/线程安全 | `etrade/etrade-web/src/main/java/com/ect/fsp/etrade/common/SignatureUtil.java:26` | MAC 实例 ThreadLocal 缓存永不回收 | 请求结束于 finally 中 MAC_CACHE.remove()，或改用每次新建 Mac（JDK 内部已有 provider 缓存，开销可接受） | 已证实 |

## 四、检测能力覆盖与缺口声明

- 缺陷类 15 类：**已覆盖 14 ｜ 部分覆盖 1 ｜ 缺口 0 ｜ 未执行 0**（定义见 taxonomy，对齐 OWASP Top 10 2025 / ASVS 5.0 / 规范条款）

### 4.1 缺陷类覆盖矩阵

| 编号 | 缺陷类 | 层级 | 检测器 | 检测器命中 | 规则命中 | 判定不符合 | 状态 |
|---|---|---|---|---|---|---|---|
| D01 | 鉴权缺失/默认放行 | L1 | auth_coverage | 46 | 0 | 2 | 已覆盖 |
| D02 | 越权/身份参数可篡改（IDOR） | L2 | identity_flow | 21 | 0 | 2 | 已覆盖 |
| D03 | 任意参数透传/代理越权（含 SSRF） | L2 | auth_coverage | 46 | 0 | 2 | 已覆盖 |
| D04 | 签名/验签机制失效 | L3 | mechanism_checks | 8 | 0 | 2 | 已覆盖 |
| D05 | 会话/令牌机制 | L3 | mechanism_checks | 8 | 36 | 1 | 已覆盖 |
| D06 | 认证/口令/防爆破 | L3 | mechanism_checks | 8 | 7 | 1 | 已覆盖 |
| D07 | 业务逻辑/状态机/幂等 | L4 | biz_logic_checklist | 16 | 0 | 1 | 已覆盖 |
| D08 | 加密实现（模式/IV/随机数/密钥） | L0 | mechanism_checks | 8 | 120 | 2 | 已覆盖 |
| D09 | 注入（SQL/命令/模板/表达式/XXE/日志） | L0 | sink_scan | 75 | 3 | 0 | 已覆盖 |
| D10 | 文件上传/下载与路径 | L0 | sink_scan | 75 | 12 | 1 | 已覆盖 |
| D11 | 配置与开关/暴露面 | L1 | exposure_scan | 102 | 2 | 2 | 已覆盖 |
| D12 | 敏感信息泄露（日志/响应/异常） | L0 | response_leak_scan | 4 | 35 | 1 | 已覆盖 |
| D13 | 代码级缺陷（异常/空指针/并发/资源） | L4 | bug_scan | 303 | 0 | 0 | 已覆盖 |
| D14 | 供应链（传递依赖/恶意包/许可证） | L0 | deps_resolve、history_secrets | 23 | 1 | 1 | 部分覆盖（仅规则/人工） |
| D15 | 架构信任边界（内部接口/管理口暴露） | L1 | auth_coverage、gateway_evidence | 46 | 0 | 2 | 已覆盖 |

### 4.2 结构化检测器执行情况

| 检测器 | 说明 | 本次状态 | 命中 | 明细 |
|---|---|---|---|---|
| auth_coverage | 鉴权覆盖（L1）：鉴权机制×接口覆盖 → 匿名入口 / 透传接口 | 已执行 | 46 | 接口 129 个；匿名 46 个，透传 2 个，匿名且透传 1 个 |
| exposure_scan | 暴露面与开关（L1）：测试挡板开关、debug/actuator/swagger、CORS、明文 http、默认口令 | 已执行 | 102 | 测试开关分支 55；明文 http 地址 31；固定常量比较 4；测试开关 4；CORS 通配 4；直通/后门常量 3；管理/调试端点 1 |
| mechanism_checks | 机制体检（L3）：验签/会话/认证/频控/锁定 的「有没有 / 会不会失效」问答式检查 | 已执行 | 8 | 风险 7 ｜ 未见异常 2 ｜ 未确认 2 ｜ 提示 1 |
| identity_flow | 身份参数溯源（L2）：请求身份字段（D02）是否被 token/会话重绑或校验，输出越权候选 | 已执行 | 21 | 方法 160 个；未绑定候选 21，有上下文但字段仍被用 20，已比对 22 |
| sink_scan | sink 扩展（L2）：SQL/命令/模板表达式/反序列化/XXE/文件路径/SSRF/日志拼接 的 source→sink 候选 | 已执行 | 75 | 候选 75 条（参数直达 73）；日志拼接 8；SSRF·外部请求 60；文件与路径 7 |
| deps_resolve | 传递依赖（P2）：读取/运行 mvn dependency:tree，无法执行时显式 not_executed | 无产物 | 0 | 未执行：本机未找到 mvn，且未提供 --tree-file（可用 mvn dependency:tree -DoutputType=text > tree.txt 后传入）；stack 中未解析版本 41 个 |
| history_secrets | 历史提交密钥（P2）：git log -p 扫描已删除但仍在历史中的凭据（脱敏） | 已执行 | 23 | 扫描提交 300，命中 23 |
| gateway_evidence | 网关/WAF 证据（P2）：nginx/gateway/APISIX/WAF 配置线索，无证据时声明匿名入口可达性不可判 | 已执行 | 0 | 未发现网关/WAF 配置证据：匿名入口对外可达性不可判 |
| bug_scan | D13 代码级缺陷（L4）：异常吞噬/链式空指针/资源未关闭/static SimpleDateFormat/事务自调用 的候选清单 | 已执行 | 303 | 扫描文件 372，检出缺陷 303；按类型：资源未关闭 4；链式 getX().equals 291；异常吞噬返回原值 8 |
| biz_logic_checklist | D07 业务逻辑（L4）：资金/交易/状态变更/退款/批量/回调/日切/超时 的人工必检清单 | 已执行 | 16 | 扫描方法 4729，命中业务域 6，检查项 16（高风险 10） |
| response_leak_scan | D12 敏感信息泄露（L0）：响应对象敏感字段/异常堆栈返回/全局异常处理器/日志打印敏感信息/错误响应系统细节 | 已执行 | 4 | 扫描文件 372，检出泄露风险 4；按类型：日志打印敏感变量（占位符/拼接） 4 |

### 4.3 覆盖缺口声明

以下缺陷类**不能仅凭「规则未命中」认定不存在**，须结合人工审查或红队推演：

| 编号 | 缺陷类 | 状态 | 说明 | 补位要求 |
|---|---|---|---|---|
| D14 | 供应链（传递依赖/恶意包/许可证） | 部分覆盖（仅规则/人工） | 检测器部分未执行（deps_resolve（未执行：本机未找到 mvn，且未提供 --tree-file（可用 mvn dependency:tree -DoutputType=text > tree.txt 后传入）；stack 中未解析版本 41 个））：扫描提交 300，命中 23；仍以规则/人工初筛为准（命中 1，不符合 1） | 补齐未执行检测器的前置条件（依赖树/仓库历史）后重跑；未执行部分不得视为已覆盖 |

## 五、人工复核支撑清单

以下三张清单是人工判定 2.5.1 / 2.7.1 / 2.6.2 的取材依据；清单本身不构成判定。

### 5.1 匿名接口处置表

匿名接口 **46** 个（透传型 1）：已关闭 43 ｜ 未关闭 3（未处置 0）。完整逐条表见 `endpoint_disposition.md`。

| 方法 | 路径 | 处置 | 透传 | 位置 |
|---|---|---|---|---|
| ANY | `/restful/midware/**` | 须加参数/功能号白名单 | **是** | `etrade/etrade-web/src/main/java/com/ect/fsp/etrade/controller/RestfulController.java:46` |
| ANY | `/sync/syncDictionary` | 须补鉴权 | — | `etrade/etrade-web/src/main/java/com/ect/fsp/etrade/controller/SyncDataController.java:30` |
| ANY | `/sync/syncFundInfo` | 须补鉴权 | — | `etrade/etrade-web/src/main/java/com/ect/fsp/etrade/controller/SyncDataController.java:24` |

### 5.2 外部连接清单（信任边界）

连接目标 **17** 个：FTP/SFTP 1、HTTP/HTTPS 11、Redis 3、数据库 2；主机类别：公网地址 16、回环/内网地址 1；明文 http 目标 8；连接串内嵌凭据 0。

| 类型 | 主机 | 端口 | 主机类别 | TLS | 出现位置 |
|---|---|---|---|---|---|
| FTP/SFTP | 18.8.3.14 | — | 公网地址 | **否** | `etrade/etrade-web/src/main/resources/application-gray.properties:93` |
| HTTP/HTTPS | 10.x.x.x | 8080 | 回环/内网地址 | **否** | `etrade/etrade-web/src/test/resources/api-regression.properties:7` |
| HTTP/HTTPS | 18.1.33.215 | 35001 | 公网地址 | **否** | `etrade/etrade-web/src/main/resources/application-sit.properties:26` |
| HTTP/HTTPS | 18.1.43.178 | 35001 | 公网地址 | **否** | `etrade/etrade-web/src/main/resources/application-uat.properties:25` |
| HTTP/HTTPS | 18.8.6.62 | 35001 | 公网地址 | **否** | `etrade/etrade-web/src/main/resources/application-gray.properties:25` |
| HTTP/HTTPS | 18.8.6.63 | 35001 | 公网地址 | **否** | `etrade/etrade-web/src/main/resources/application-prod.properties:25` |
| HTTP/HTTPS | app.bocim.com | — | 公网地址 | **否** | `etrade/etrade-biz/src/main/java/com/ect/fsp/etrade/biz/fund/impl/FundServiceImpl.java:2072` |
| HTTP/HTTPS | e-trade.bocim.com | — | 公网地址 | 是 | `etrade/etrade-web/src/main/resources/application-gray.properties:56` |
| HTTP/HTTPS | github.com | — | 公网地址 | 是 | `fsp-core/src/main/java/com/ect/fsp/core/utils/DateUtils.java:2` |
| HTTP/HTTPS | jakarta.ee | — | 公网地址 | 是 | `etrade/etrade-web/web/WEB-INF/web.xml:2` |
| HTTP/HTTPS | rensanning.iteye.com | — | 公网地址 | **否** | `fsp-core/src/main/java/com/ect/fsp/core/config/RestClientConfig.java:31` |
| HTTP/HTTPS | zywechat.tongtongcf.com | — | 公网地址 | **否** | `etrade/etrade-web/src/main/java/com/ect/fsp/etrade/Interceptor/UserInterceptor.java:45` |
| Redis | 18.1.33.197 | — | 公网地址 | **否** | `etrade/etrade-web/src/main/resources/application-uat.properties:75` |
| Redis | 18.8.9.106 | — | 公网地址 | **否** | `etrade/etrade-web/src/main/resources/application-gray.properties:72` |
| Redis | 18.8.9.107 | — | 公网地址 | **否** | `etrade/etrade-web/src/main/resources/application-prod.properties:73` |
| 数据库 | 18.1.117.27 | 8000 | 公网地址 | **否** | `etrade/etrade-web/src/main/resources/application-gray.properties:14` |
| 数据库 | 18.1.34.200 | 8000 | 公网地址 | **否** | `etrade/etrade-web/src/main/resources/application-uat.properties:14` |

### 5.3 密钥与凭据清单（不含值）

共 57 项：代码内字面量 **6** ｜ 弱值 13 ｜ 私钥块 0。逐项表见 `secrets.md`（只含键名/位置/形态/长度）。

| 种类 | 位置 | 名称 | 形态 | 长度 | 弱值 |
|---|---|---|---|---|---|
| 代码常量 | `etrade/etrade-web/src/test/java/com/ect/fsp/etrade/test/crypto/H5AesSha256Test.java:21` | `KEY` | literal | 18 | — |
| 代码常量 | `etrade/etrade-web/src/test/java/com/ect/fsp/etrade/test/config/DruidConfigPasswordTest.java:34` | `password` | literal | 15 | — |
| 代码常量 | `etrade/etrade-web/src/test/java/com/ect/fsp/etrade/test/zyzt/ZyztClientTest.java:39` | `ZYZT_KEY` | literal | 18 | — |
| Map 字面量 | `etrade/etrade-web/src/test/java/com/ect/fsp/etrade/test/mask/DataMaskUtilsTest.java:34` | `password` | literal | 8 | 是 |
| 代码常量 | `etrade/etrade-web/src/main/java/com/ect/fsp/etrade/common/ConstantsBBC.java:13` | `ACCESS_LOG_KEY` | literal | 14 | — |
| 代码常量 | `etrade/etrade-web/src/main/java/com/ect/fsp/etrade/common/ConstantsBBC.java:20` | `CHANNEL_KEY` | literal | 9 | — |

## 六、整改建议与优先序

### P0 上线前必须修复（红线不符合 + 高危已证实攻击链）

- **2.4.1 口令不明文存储、传输加密、禁 GET 传敏感参数**（high）：不可豁免（规范 6.2）
- **2.6.1 敏感数据加密、禁弱算法**（high）：不可豁免（规范 6.2）
- **2.6.2 禁止硬编码密钥/口令/私钥**（high）：不可豁免（规范 6.2）
- **2.6.5 TLS 1.2+ 与证书校验**（high）：不可豁免（规范 6.2）
- **2.7.1 敏感数据范围与信任边界**（high）：不可豁免（规范 6.2）
- **2.7.2 个人信息分类、加密/去标识化**（high）：不可豁免（规范 6.2）
- **2.7.3 日志不记录明文口令/完整卡号/身份证号**（high）：不可豁免（规范 6.2）
- **2.8.4 无调试代码/后门/逻辑炸弹/外链**（high）：不可豁免（规范 6.2）
- **攻击链 ATK-01**（匿名接口 /restful/midware/**：任意中台功能号 + 原始请求体透传）：补 @ControllerToken（token 绑定）；功能号白名单 + 每功能号参数 schema 校验；或下线该透传接口，改为逐功能显式实现
- **攻击链 ATK-02**（H5 验签机制可自签伪造：密钥=tradeMode 头，算法可降级，签名串由调用方全控）：密钥改为服务端按渠道分配的高熵密钥（配置/KMS），禁止取自请求参数；签名串加入服务端时间戳+一次性 nonce 并校验有效期；固定 HmacSHA256 并拒绝弱算法；异常分支直接 401 终止
- **攻击链 ATK-03**（防重放标记可由攻击者自生成请求号绕过）：nonce/时间戳由签名内容固定（服务端校验新鲜度与一次性），requestNo 与签名强绑定，签名串纳入时间戳并限制 ±5 分钟
- **匿名且透传接口** `ANY /restful/midware/**`（`etrade/etrade-web/src/main/java/com/ect/fsp/etrade/controller/RestfulController.java:46`，转发 getResponseFromZt）：补鉴权 + 功能号/参数白名单

### P1 限期整改（其他不符合项）

- **2.2.1 关键业务参数服务端完整性校验**（high）：见 2.4 判定理由与整改要求
- **2.2.3 防竞态/越权/重复提交、幂等与并发控制**（medium）：见 2.4 判定理由与整改要求
- **2.3.1 安全响应头与 CORS 策略**（medium）：见 2.4 判定理由与整改要求
- **2.3.2 API 服务端授权、防 IDOR/批量拉取**（high）：见 2.4 判定理由与整改要求
- **2.3.3 文件上传白名单/路径穿越防护**（high）：见 2.4 判定理由与整改要求
- **2.5.1 默认拒绝、最小权限、服务端判定**（high）：见 2.4 判定理由与整改要求
- **2.5.2 垂直/水平越权防护、对象归属校验**（high）：见 2.4 判定理由与整改要求
- **2.8.3 并发同步、异常不暴露堆栈**（medium）：见 2.4 判定理由与整改要求
- **2.10.1 SBOM、漏洞组件不引入、及时升级**（high）：见 2.4 判定理由与整改要求
- **2.10.3 自动化漏洞比对与静态分析、外包源码后门审查**（medium）：见 2.4 判定理由与整改要求

### P2 待验证项与代码级 Bug

- 攻击链 ATK-05 test 直通后门：requestNo=88888888 + h5Test=1 时绕过短信核验改密（待验证）：h5Test 被配置为 1（当前 sit/uat/gray/prod 均为 0，开关级缓解有效）
- 攻击链 ATK-04 短信验证码链路可被批量轰炸/撞码（频控缺位）（待验证）：可访问 /user/yzmfs、/user/yzmxy（匿名接口）；网关侧未见限流证据
- 攻击链 ATK-06 匿名内部同步触发口 /sync/*（数据同步 DoS/脏数据）（待验证）：服务端口对外可达（无网关证据，可达性不可判）
- 代码级 Bug BUG-01（加密/凭据，fsp-core/src/main/java/com/ect/fsp/core/utils/secret/AESUtil.java:38）：改 AES/GCM/NoPadding+随机 96bit IV 或 AES/CBC+随机 IV+HMAC；密钥移出源码走 KMS/配置注入并轮换
- 代码级 Bug BUG-02（加密/凭据，fsp-core/src/main/java/com/ect/fsp/core/utils/PwdEncryptUtils.java:144）：删除日志输出；私钥迁 KMS 或硬件密码机生成保管，仓库改存公钥与配置引用；立即轮换该 SM2 密钥对
- 代码级 Bug BUG-03（输入校验，etrade/etrade-biz/src/main/java/com/ect/fsp/etrade/biz/comm/impl/TokenServiceImpl.java:159）：日志只输出脱敏前缀（如前 6 位）；SFTP 凭据字段改为掩码
- 代码级 Bug BUG-04（认证/权限逻辑，etrade/etrade-biz/src/main/java/com/ect/fsp/etrade/biz/user/impl/UserServiceImpl.java:1069）：恢复服务端 custNo 强比对（中台 bangFlag 之外保留本地一致性校验），并注释说明保留原因与责任人
- 代码级 Bug BUG-05（配置/默认值，etrade/etrade-web/src/main/java/com/ect/fsp/etrade/controller/UserController.java:380）：显式 allowedOrigins 为业务域名白名单，或统一由网关 CORS 策略管理
- 代码级 Bug BUG-06（并发/线程安全，etrade/etrade-web/src/main/java/com/ect/fsp/etrade/common/SignatureUtil.java:26）：请求结束于 finally 中 MAC_CACHE.remove()，或改用每次新建 Mac（JDK 内部已有 provider 缓存，开销可接受）

### P3 待人工确认项

- 仍有 3 条规则待人工确认/未执行，须补采证据后重跑 judge；在此之前不得对外宣称通过。

## 七、边界、限制与签署

1. **工具初筛不构成结论**：AUTO 命中仅为初筛，须人工复核（规范 3.2）。
2. **攻击者视角不改变判定**：结论以判定矩阵为准；已证实攻击链须回写 overrides 重新 judge。
3. **评分非规范**：合规度/风险指数是实现层趋势度量，不决定结论与门禁，不得对外称合规评分/认证。
4. **只读**：全流程不改被审项目、不生成可执行载荷、不对目标系统发起请求。
5. **证据脱敏**：凭据/证件/卡号在报告中以 [REDACTED] 等占位符呈现。
6. **人工判定准入**：「符合」必须附 evidence 证据位置，「不适用」必须写实质理由，豁免必须附 waiver_ref；未通过准入校验的判定按「待人工确认」处理（judge.py 默认严格模式）。
7. **脱敏副本**：被审目录若为脱敏副本（sanitization.status=sanitized_suspected），硬编码密钥、口令强度、传输加密等配置类结论对真实仓库不成立，须复核。

**审计范围说明**：fsp-parent 全部源码与配置（fsp-core / fsp-support / etrade 三模块）

**证据清单（规范 5.3）**：本报告随附 技术栈清单 stack.json、依赖漏洞 vulns.json、初筛 findings.json、判定 judgment.json、审计报告 report.md、攻击面 surface.json、鉴权覆盖 auth_coverage.json、暴露面扫描 exposure.json、机制体检 mechanism.json、身份参数溯源 identity.json、sink 候选 sinks.json、红队推演 redteam.md、依赖树 deps_tree.json、历史密钥 history_secrets.json、网关证据 gateway.json、覆盖账本 coverage.json、匿名接口处置 endpoint_disposition.md、外部连接 outbound.md、密钥清单 secrets.md、脱敏副本识别 sanitization.md。其余证据（代码版本与提交记录、人工工作底稿、外包交付与恶检记录、安全测试/验收报告、残余风险签字页）由审计组按实际情况补齐。

- 审计人员：AI辅助审计（code-audit 工具链，人工判定复核）
- 报告签发：审计负责人签字待补 ｜ 日期：2026-12-18T11:32:54+08:00

## 附录：产物清单

| 文件 | 说明 |
|---|---|
| stack.json / stack.md | 项目背景初调：技术栈与组件清单 |
| vulns.json / vulns.md | OSV 依赖漏洞查询结果 |
| findings.json / findings.md | 规则初筛命中（工具层） |
| judgment.json / judgment.md | 三态判定矩阵与结论 |
| report.md / report.html | 规范 5.4 十一要素的审计报告正本 |
| surface.json / surface.md | 攻击面初勘清单 |
| auth_coverage.json / auth_coverage.md | 鉴权覆盖分析（匿名入口 / 透传接口，规则盲区补位） |
| exposure.json / exposure.md | 暴露面与开关扫描（测试开关 / 调试端点 / CORS / 弱口令） |
| mechanism.json / mechanism.md | 机制体检（验签 / 认证 / 会话 / 加密 机制 risk/ok/unknown） |
| identity.json / identity.md | 身份参数溯源（越权候选，未绑定/有上下文/已比对） |
| sinks.json / sinks.md | sink 扩展（source→sink 候选） |
| deps_tree.json / deps_tree.md | 传递依赖解析（mvn dependency:tree；缺失记 not_executed） |
| history_secrets.json / history_secrets.md | 历史提交密钥扫描（git 历史，已脱敏） |
| gateway.json / gateway.md | 网关/WAF 配置证据 |
| attack_paths.json | 攻击链与代码级 Bug（人工撰写，红队输入） |
| redteam.md / redteam.html / redteam.json | 攻击者视角推演报告（含完整证据路径） |
| coverage.json / coverage.md | 检测能力覆盖账本（缺陷类命中与缺口声明） |
| sanitization.json / sanitization.md | 脱敏副本识别（敏感配置项形态；不含值） |
| outbound.json / outbound.md | 外部连接清单 / 信任边界盘点 |
| secrets.json / secrets.md | 密钥与凭据清单（不含值） |
| endpoint_disposition.json / endpoint_disposition.md | 匿名接口处置对账表 |
| pipeline.json | 全流程各步骤执行状态 |
| final_report.md / final_report.html | 本最终合并报告 |
| summary_report.md / summary_report.html / summary_report.json | **简易版问题汇总**（风险级别高→低 × 问题类型） |
