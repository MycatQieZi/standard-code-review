# 攻击者视角审视报告（红队推演）

- 项目：fsp-parent
- 被审目录：/Users/zhengyin/项目/zyfund/fsp-parent
- 生成时间：2026-12-18T11:32:48+08:00

> **边界声明**：本环节站在攻击者视角推演「可被怎么打」，不产生新的合规判定。规范符合性结论仍以判定矩阵（audit_engine → judge）为准；
> 每条攻击链/缺陷都必须锚定到已回查的代码位置。已证实的攻击链须回写 overrides.json 重新 judge 后才改判定。
> 全过程只读：不生成可执行载荷、不对目标系统发起请求。

## 一、结论速读

- 采信的攻击链：**6** 条（已证实 3 / 待验证 3）；未采信 0 条。
- 采信的代码级 Bug：**6** 个；未采信 0 个。
- 最优先处置：**ATK-01 匿名接口 /restful/midware/**：任意中台功能号 + 原始请求体透传**（影响 高 / 难度 低 / 已证实）

## 二、可直接利用的攻击链（已证实）

### ATK-01 匿名接口 /restful/midware/**：任意中台功能号 + 原始请求体透传（影响：高 ｜ 利用难度：低 ｜ 置信度：已证实 ｜ 对应条款：2.3.2, 2.5.1, 2.7.1）

- **攻击者目标**：无需登录/签名（签名亦可伪造），以任意 JSON 调用后端中台的任意功能号（查他户、改他户、改密等）
- **前置条件**：可访问该服务端口（网关侧未见拦截证据，gateway.json 证据 0 条）
- **攻击路径**：
  1. 发送 POST /restful/midware/{任意功能号}，body 为任意 JSON；该方法未标注 @ControllerToken（对照同文件 :37 的 /restful/** 有标注）（证据：etrade/etrade-web/src/main/java/com/ect/fsp/etrade/controller/RestfulController.java:46）
  2. 服务端取请求路径最后一段作为中台功能号（证据：etrade/etrade-web/src/main/java/com/ect/fsp/etrade/controller/RestfulController.java:51）
  3. 请求体不解析、不校验，原样透传 zyztService.getResponseFromZt 调中台（证据：etrade/etrade-web/src/main/java/com/ect/fsp/etrade/controller/RestfulController.java:55）
  4. H5 验签对该攻击者不构成屏障：签名密钥取自调用方自填的 tradeMode 头，可按相同算法自签（见 ATK-02）（证据：etrade/etrade-web/src/main/java/com/ect/fsp/etrade/common/SignatureUtil.java:114）
- **影响**：匿名调用中台任意功能：越权查询/修改其他客户数据、发起或篡改业务流程、以他人身份证/手机号做敏感操作，属完整越权+信息泄露链
- **修复建议**：补 @ControllerToken（token 绑定）；功能号白名单 + 每功能号参数 schema 校验；或下线该透传接口，改为逐功能显式实现
- **只读验证方式**：只读核对 RestfulController.java:37-57 两处方法的注解差异；核对 auth_coverage.json 中该接口的 anonymous+forward 标记

### ATK-02 H5 验签机制可自签伪造：密钥=tradeMode 头，算法可降级，签名串由调用方全控（影响：高 ｜ 利用难度：低 ｜ 置信度：已证实 ｜ 对应条款：2.2.1, 2.1.1, 2.6.2）

- **攻击者目标**：绕过 H5SignatureFilter 对全部非白名单接口的签名校验
- **前置条件**：可访问服务端口
- **攻击路径**：
  1. 验签密钥直接取自请求头 tradeMode：getH5Secret(tradeMode) { return tradeMode; }，攻击者自选密钥值（证据：etrade/etrade-web/src/main/java/com/ect/fsp/etrade/common/SignatureUtil.java:114）
  2. 待签名串：POST 仅 method+body（body 攻击者已知），GET 仅 6 个调用方自填头（tradeMode/sysDate/sysTime/sigVersion/sigMode/requestNo）（证据：etrade/etrade-web/src/main/java/com/ect/fsp/etrade/common/SignatureUtil.java:37）
  3. 算法由 sigVersion 头决定，可强制降级为 HmacSHA1（证据：etrade/etrade-web/src/main/java/com/ect/fsp/etrade/common/SignatureUtil.java:81）
  4. 过滤器计算'期望签名'后仅与头比对；签名计算异常时只记日志、以空串继续比较（证据：etrade/etrade-web/src/main/java/com/ect/fsp/etrade/filter/H5SignatureFilter.java:124）
- **影响**：签名层等同不存在：任何知道 Hmac 算法的调用方都能为任意请求生成合法签名，进入 /restful/**、资产/交易等 token 接口（token 仍为第二道，但签名通道与 /restful/midware/** 匿名通道叠加后认证面被击穿）
- **修复建议**：密钥改为服务端按渠道分配的高熵密钥（配置/KMS），禁止取自请求参数；签名串加入服务端时间戳+一次性 nonce 并校验有效期；固定 HmacSHA256 并拒绝弱算法；异常分支直接 401 终止
- **只读验证方式**：只读核对 SignatureUtil.java:114-116 与 H5SignatureFilter.java:112-132 的密钥来源与比较逻辑；在测试环境用任意 tradeMode 值计算签名比对（不针对生产）

### ATK-03 防重放标记可由攻击者自生成请求号绕过（影响：高 ｜ 利用难度：低 ｜ 置信度：已证实 ｜ 对应条款：2.2.1）

- **攻击者目标**：重放一条曾经合法的请求（如交易/查询），而不被去重拦截
- **前置条件**：已按 ATK-02 获得可自签的通道
- **攻击路径**：
  1. 重放防护 = 请求头 requestNo 的 redis setIfAbsent 一次性（24h）（证据：etrade/etrade-biz/src/main/java/com/ect/fsp/etrade/biz/comm/impl/TokenServiceImpl.java:160）
  2. 拦截器要求 requestNo 头存在并对其做一次性检查，但 requestNo 由调用方自填自生成（证据：etrade/etrade-web/src/main/java/com/ect/fsp/etrade/Interceptor/CommonHeaderHandleInterceptor.java:50）
  3. 请求头 requestNo 未参与 POST 签名串（POST 只签 body），更换请求号不会使签名失效（证据：etrade/etrade-web/src/main/java/com/ect/fsp/etrade/common/SignatureUtil.java:45）
- **影响**：截获或构造的合法请求可在 24h 去重窗口外（或每次换 requestNo）反复重放，签名串本身无时间戳/nonce 绑定，重放防护整体失效
- **修复建议**：nonce/时间戳由签名内容固定（服务端校验新鲜度与一次性），requestNo 与签名强绑定，签名串纳入时间戳并限制 ±5 分钟
- **只读验证方式**：只读核对 CommonHeaderHandleInterceptor.java:48-56 与 SignatureUtil.sortParams 的签名串构成

## 三、需特定条件/待进一步验证的攻击链

### ATK-05 test 直通后门：requestNo=88888888 + h5Test=1 时绕过短信核验改密（影响：高 ｜ 利用难度：中 ｜ 置信度：待验证 ｜ 对应条款：2.8.4, 2.4.1）

- **攻击者目标**：在运维误配 h5Test=1（挡板环境值）后，免短信验证码进入改密流程
- **前置条件**：h5Test 被配置为 1（当前 sit/uat/gray/prod 均为 0，开关级缓解有效）
- **攻击路径**：
  1. reset 方法入口判断：requestNo==88888888 且 h5Test==1 时跳过全部短信核验分支，直接走 redis 预置 custNo 路径（证据：etrade/etrade-biz/src/main/java/com/ect/fsp/etrade/biz/password/impl/PasswordServiceImpl.java:72）
  2. zhjymm（交易密码修改）同型后门（证据：etrade/etrade-biz/src/main/java/com/ect/fsp/etrade/biz/user/impl/UserServiceImpl.java:1047）
  3. sjhmmcz（手机号换密）同型后门（证据：etrade/etrade-biz/src/main/java/com/ect/fsp/etrade/biz/user/impl/UserServiceImpl.java:2016）
  4. 生产配置当前 h5Test=0（开关未开，但代码随生产包发布）（证据：etrade/etrade-web/src/main/resources/application-prod.properties:38）
- **影响**：开关误开/环境串配即形成免验证改密后门；即使当前为 0，后门代码留在生产包内属高维护风险
- **修复建议**：删除 88888888 直通分支与 h5Test 测试数据分支（55 处），测试挡板走独立测试模块/Profile 且不进生产 artifact；对生产 artifact 做关键词扫描卡点
- **只读验证方式**：只读核对 PasswordServiceImpl.java:70-118 分支逻辑与各环境 properties 的 h5Test 值；检查发布包是否仍含该代码

### ATK-04 短信验证码链路可被批量轰炸/撞码（频控缺位）（影响：中 ｜ 利用难度：低 ｜ 置信度：待验证 ｜ 对应条款：2.4.1, 2.4.2）

- **攻击者目标**：对任意手机号批量触发短信（轰炸/资费损耗），或在线穷举 4-6 位验证码完成改密/换绑
- **前置条件**：可访问 /user/yzmfs、/user/yzmxy（匿名接口）；网关侧未见限流证据
- **攻击路径**：
  1. 匿名接口 /user/yzmfs 直接调用中台发送短信，方法体无频控判断（证据：etrade/etrade-biz/src/main/java/com/ect/fsp/etrade/biz/user/impl/UserServiceImpl.java:324）
  2. 系统中存在 isSendYzm 频控方法（3 次/60s 阈值）但 yzmfs 链路未调用（证据：etrade/etrade-biz/src/main/java/com/ect/fsp/etrade/biz/comm/impl/TokenServiceImpl.java:153）
  3. 验证码核验 yzmxy 仅比对正确性，无失败次数限制/锁定（证据：etrade/etrade-biz/src/main/java/com/ect/fsp/etrade/biz/user/impl/UserServiceImpl.java:348）
  4. 登录 dl/wxdl 同样无失败计数锁定（mechanism.json AUTH-LOCK risk）（证据：etrade/etrade-biz/src/main/java/com/ect/fsp/etrade/biz/user/impl/UserServiceImpl.java:246）
- **影响**：短信轰炸、验证码撞库、登录爆破；配合 /password/reset、/user/zhjymm 可重置他户交易密码
- **修复建议**：yzmfs 按手机号+IP 做 60s 间隔与单日上限（接入 isSendYzm 或网关 limit_req）；yzmxy/登录按账号+IP 连续失败锁 5 分钟并递增图形验证；须确认中台侧是否已有频控并留证据
- **只读验证方式**：只读核对 UserServiceImpl.java:324-336 频控调用缺失；向中台/运维侧索取频控配置证据（不发起压测）

### ATK-06 匿名内部同步触发口 /sync/*（数据同步 DoS/脏数据）（影响：中 ｜ 利用难度：低 ｜ 置信度：待验证 ｜ 对应条款：2.5.1, 2.7.1）

- **攻击者目标**：匿名触发全量基金/字典同步：耗资源、污染本地缓存数据
- **前置条件**：服务端口对外可达（无网关证据，可达性不可判）
- **攻击路径**：
  1. /sync 前缀被验签豁免（证据：etrade/etrade-web/src/main/java/com/ect/fsp/etrade/filter/H5SignatureFilter.java:62）
  2. syncFundInfo 无鉴权注解，GET 即可触发全量同步（证据：etrade/etrade-web/src/main/java/com/ect/fsp/etrade/controller/SyncDataController.java:24）
  3. syncDictionary 同型（证据：etrade/etrade-web/src/main/java/com/ect/fsp/etrade/controller/SyncDataController.java:30）
- **影响**：匿名触发重复全量同步（资源耗尽/下游压力），或被用于干扰数据一致性；内部运维接口暴露于攻击面
- **修复建议**：/sync/* 补 token/IP 白名单鉴权，或从对外路由下线（仅保留 quartz 定时触发）
- **只读验证方式**：只读核对 SyncDataController.java 全部方法与 H5SignatureFilter.java:47-63 豁免清单；向网关侧确认该路径是否对外（不发起请求）

## 四、代码级 Bug 清单（非合规判定，属实现缺陷）

| ID | 类型 | 位置 | 问题 | 触发条件 | 修复建议 | 置信度 |
|---|---|---|---|---|---|---|
| BUG-01 | 加密/凭据 | `fsp-core/src/main/java/com/ect/fsp/core/utils/secret/AESUtil.java:38` | AES 默认 ECB 模式 + 硬编码密钥常量 + SHA1PRNG 旧派生——:24 硬编码 32 位密钥常量 encodeRules；:38/:94 Cipher.getInstance("AES") 未指定模式即 ECB/PKCS5Padding，相同明文产生相同密文；:107-126 用 SHA-256(常量)派生密钥并保留 SHA1PRNG 旧派生兜底。该工具已被业务响应字段加解密使用（AbstractBaseService.java:258） | 任意调用 AESEncode/AESDecode 的接口；密钥在源码中公开后等同明文传输 | 改 AES/GCM/NoPadding+随机 96bit IV 或 AES/CBC+随机 IV+HMAC；密钥移出源码走 KMS/配置注入并轮换 | 已证实 |
| BUG-02 | 加密/凭据 | `fsp-core/src/main/java/com/ect/fsp/core/utils/PwdEncryptUtils.java:144` | SM2 请求私钥明文入库且被日志完整输出——:144 generateKey 将私钥 hex 完整写入 info 日志；密钥对来源为 application.properties:56 sm2.req.private.key（64 位 hex 私钥随仓库提交，git 历史 d5cac3b93a 亦含）。私钥泄露即意味着可解密全部经该通道传输的请求体（含口令/证件号） | 任何能读仓库/日志的路径（含历史提交） | 删除日志输出；私钥迁 KMS 或硬件密码机生成保管，仓库改存公钥与配置引用；立即轮换该 SM2 密钥对 | 已证实 |
| BUG-03 | 输入校验 | `etrade/etrade-biz/src/main/java/com/ect/fsp/etrade/biz/comm/impl/TokenServiceImpl.java:159` | token 明文与 SFTP 私钥信息写入应用日志——:159 删除 token 时打印完整 token 串；同型：UserServiceImpl.java:285（token 全文）、SFTPUtils.java:137（SFTP 私钥）。token 可被日志读者直接复用进入账户（2h TTL 内有效） | 任何日志采集/运维查看路径 | 日志只输出脱敏前缀（如前 6 位）；SFTP 凭据字段改为掩码 | 已证实 |
| BUG-04 | 认证/权限逻辑 | `etrade/etrade-biz/src/main/java/com/ect/fsp/etrade/biz/user/impl/UserServiceImpl.java:1069` | 越权防护的 custNo/bangFlag 比对被整行注释停用——:1069 与 :1009 中 `// !zhjymmIn.getCustNo().equals(custNo)` 等比对被注释，PasswordServiceImpl.java:90 同型；归属校验退化为仅依赖中台返回的 bangFlag，若中台该开关未全量开启，横向越权面扩大 | 改密/换绑接口传入 custNo 与中台返回不符但 bangFlag=1 的场景 | 恢复服务端 custNo 强比对（中台 bangFlag 之外保留本地一致性校验），并注释说明保留原因与责任人 | 已证实 |
| BUG-05 | 配置/默认值 | `etrade/etrade-web/src/main/java/com/ect/fsp/etrade/controller/UserController.java:380` | @CrossOrigin 未限定 origin（等价任意来源）——:380（sfzUpload）、:393（sfzsc）、:405（khbbxxjyzhwdcx）与 ZyToWechatContorller.java:25 均裸 @CrossOrigin，无 allowedOrigins，任意站点浏览器可跨域调用这些接口（仍需 token，但降低了前端侧攻击成本并暴露 CORS 裸奔） | 任意第三方页面发起带 token 的跨域请求 | 显式 allowedOrigins 为业务域名白名单，或统一由网关 CORS 策略管理 | 已证实 |
| BUG-06 | 并发/线程安全 | `etrade/etrade-web/src/main/java/com/ect/fsp/etrade/common/SignatureUtil.java:26` | MAC 实例 ThreadLocal 缓存永不回收——MAC_CACHE 为 ThreadLocal<Map> 且无 remove 调用；线程池长期运行时每线程滞留一个 Map+Mac，属轻微内存泄漏；若未来扩算法/密钥维度会放大 | 长期运行的线程池 | 请求结束于 finally 中 MAC_CACHE.remove()，或改用每次新建 Mac（JDK 内部已有 provider 缓存，开销可接受） | 已证实 |

## 五、未采信项（证据不足/条款不存在，不得作为结论使用）

无。

## 六、修复优先序（影响 × 可利用难度 × 红线）

| 优先级 | 攻击链 | 影响 | 难度 | 置信度 | 对应条款 | 当前判定 |
|---|---|---|---|---|---|---|
| P1 | ATK-01 匿名接口 /restful/midware/**：任意中台功能号 + 原始请求体透传 | 高 | 低 | 已证实 | 2.3.2, 2.5.1, 2.7.1 | 2.3.2=不符合; 2.5.1=不符合; 2.7.1=不符合 |
| P2 | ATK-02 H5 验签机制可自签伪造：密钥=tradeMode 头，算法可降级，签名串由调用方全控 | 高 | 低 | 已证实 | 2.2.1, 2.1.1, 2.6.2 | 2.2.1=不符合; 2.1.1=符合; 2.6.2=不符合 |
| P3 | ATK-03 防重放标记可由攻击者自生成请求号绕过 | 高 | 低 | 已证实 | 2.2.1 | 2.2.1=不符合 |
| P4 | ATK-05 test 直通后门：requestNo=88888888 + h5Test=1 时绕过短信核验改密 | 高 | 中 | 待验证 | 2.8.4, 2.4.1 | 2.8.4=不符合; 2.4.1=不符合 |
| P5 | ATK-04 短信验证码链路可被批量轰炸/撞码（频控缺位） | 中 | 低 | 待验证 | 2.4.1, 2.4.2 | 2.4.1=不符合; 2.4.2=不适用 |
| P6 | ATK-06 匿名内部同步触发口 /sync/*（数据同步 DoS/脏数据） | 中 | 低 | 待验证 | 2.5.1, 2.7.1 | 2.5.1=不符合; 2.7.1=不符合 |

## 七、与合规判定的回写关系

| 攻击链 | 条款 | 当前判定 | 处理 |
|---|---|---|---|
| ATK-01 | 2.3.2 | 不符合 | 判定已覆盖；攻击链作为「利用路径」补充进整改说明 |
| ATK-01 | 2.5.1 | 不符合 | 判定已覆盖；攻击链作为「利用路径」补充进整改说明 |
| ATK-01 | 2.7.1 | 不符合 | 判定已覆盖；攻击链作为「利用路径」补充进整改说明 |
| ATK-02 | 2.2.1 | 不符合 | 判定已覆盖；攻击链作为「利用路径」补充进整改说明 |
| ATK-02 | 2.1.1 | 符合 | 判定为「符合」→ 需按本攻击链证据回写 overrides.json 后重新 judge |
| ATK-02 | 2.6.2 | 不符合 | 判定已覆盖；攻击链作为「利用路径」补充进整改说明 |
| ATK-03 | 2.2.1 | 不符合 | 判定已覆盖；攻击链作为「利用路径」补充进整改说明 |
| ATK-05 | 2.8.4 | 不符合 | 判定已覆盖；攻击链作为「利用路径」补充进整改说明 |
| ATK-05 | 2.4.1 | 不符合 | 判定已覆盖；攻击链作为「利用路径」补充进整改说明 |
| ATK-04 | 2.4.1 | 不符合 | 判定已覆盖；攻击链作为「利用路径」补充进整改说明 |
| ATK-04 | 2.4.2 | 不适用 | 判定为「不适用」→ 需按本攻击链证据回写 overrides.json 后重新 judge |
| ATK-06 | 2.5.1 | 不符合 | 判定已覆盖；攻击链作为「利用路径」补充进整改说明 |
| ATK-06 | 2.7.1 | 不符合 | 判定已覆盖；攻击链作为「利用路径」补充进整改说明 |
