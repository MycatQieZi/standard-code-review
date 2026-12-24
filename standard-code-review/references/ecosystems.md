# 生态与漏洞查询参考

本文档说明 `scan_stack.py` 支持的生态、每个生态对应的漏洞数据库查询键（PURL 类型 / OSV ecosystem），
以及"精确版本 vs 范围版本"在漏洞判定上的语义差异。供代码审计流程中"组件版本 → 漏洞信息"环节使用。

## 1. 支持的生态清单

| 生态 (scan 输出) | 主要来源文件 | 精确版本来源 | PURL type | OSV ecosystem | 典型漏洞库 |
|---|---|---|---|---|---|
| npm | package.json, package-lock.json, yarn.lock, pnpm-lock.yaml, bun.lockb | lockfile | npm | npm | npm advisory / OSV / GitHub Advisory |
| pypi | requirements*.txt, pyproject.toml, Pipfile, poetry.lock, Pipfile.lock, uv.lock | lockfile / `==` | pypi | PyPI | PyPI advisory / OSV / GHSA |
| maven | pom.xml | pom(含显式 version) | maven | Maven | OSV / NVD / Sonatype |
| gradle | build.gradle(.kts), gradle.properties | 显式版本坐标 | maven | Maven | OSV / NVD |
| gomod | go.mod, go.sum | go.mod require | golang | Go | Go vuln DB / OSV |
| cargo | Cargo.toml, Cargo.lock | Cargo.lock | cargo | crates.io | RustSec / OSV |
| composer | composer.json, composer.lock | lockfile | composer | Packagist | PHP Security Advisories / OSV |
| rubygems | Gemfile, Gemfile.lock | Gemfile.lock | gem | RubyGems | ruby-advisory-db / OSV |
| nuget | *.csproj, *.fsproj, *.vbproj, packages.lock.json, global.json | PackageReference Version | nuget | NuGet | GitHub Advisory / OSV |
| pub | pubspec.yaml, pubspec.lock | lockfile | pub | Pub | Dart security advisory |
| cocoapods | Podfile.lock | lockfile | cocoapods | CocoaPods | GitHub Advisory / OSV |
| swiftpm | Package.swift | from/version | swift | Swift | GitHub Advisory |
| docker | Dockerfile, docker-compose.yml, compose.yaml | image tag | (container) | - | Docker Hub scan / Trivy / Grype |
| k8s | *.yaml / *.yml (image:) | image tag | (container) | - | Trivy / Grype |
| helm | Chart.yaml (appVersion) | appVersion | (chart) | - | Trivy |
| runtime | .nvmrc, .python-version, .java-version, runtime.txt, global.json, engines, requires-python | 版本文件 | (runtime) | - | endoflife.date / 官方 EOL 公告 |
| middleware/database | docker-compose image、配置片段 | image tag | (varies) | - | NVD / 厂商公告 |

## 2. 版本语义与漏洞判定

- **pinned=true（精确版本）**：来自 lockfile 或 `==` 约束，可直接与漏洞库的受影响版本区间做包含判断，结论可信度高。
- **pinned=false（范围版本）**：来自清单文件的约束（如 `^4.18.2`、`>=2.28.0`、`~> 7.0.0`、`*`），实际安装版本未知。漏洞判定需要先解析出实际锁定版本，或按"约束范围内是否包含受影响版本"作保守判断，并在报告中标注不确定性。
- **version 为空 / `*` / latest**：未指定版本，必须人工确认实际部署版本后才能查漏洞。扫描器将其 version 置空、`pinned=false`。

## 大型 / 多模块项目（monorepo）专项

扫描器对 monorepo 与容器化中间件做了针对性优化，输出中新增以下字段与视图：

- **module 字段**：每条发现按来源路径推断所属子项目（找最近的含 `package.json`/`pom.xml`/`go.mod` 等项目标志文件的目录），顶层依赖标为 `(root)`。`summary.modules` 给出模块数，`by_module` 给出每模块发现数。
- **版本冲突检测**：`version_conflicts[]` 列出"同一组件在不同模块用了不同精确版本"的情况（如 jackson-databind 在 svc-a=2.12.0、svc-b=2.15.2）。这是大型项目最有价值的审计信号之一——版本碎片化意味着补丁可能遗漏。Markdown 报告里单列"版本冲突"章节，置顶显示。
- **去重视图**：`summary.distinct_pinned_components` 给出跨模块去重后的精确组件数，区别于原始发现数（同一组件在 10 处引用只算 1 个）。
- **属性解析不串味**：每个 pom 只用自身的 `<parent><relativePath>` 继承链解析属性，**不做全局属性合并**。避免 A 模块定义的 `${jackson.version}` 被 B 模块的同名属性覆盖导致版本张冠李戴。

## 中间件识别专项

- 扩展的中间件/数据库识别表（redis/mysql/postgres/clickhouse/oracle/sqlserver/mongodb/elasticsearch/opensearch/kafka/rabbitmq/rocketmq/activemq/nats/pulsar/nginx/traefik/kong/haproxy/zookeeper/consul/etcd/nacos/minio/keycloak/vault/flink/spark 等），`category` 标注为 middleware/database/tool。
- **镜像 tag 规范化**：`redis:7.2-alpine` → version=`7.2`；`postgres:15.4-bookworm` → `15.4`；`elasticsearch:8.11.0` → `8.11.0`。规范化后的版本才与 NVD CPE / Trivy 查询键兼容，原始 tag 保留在 `version_raw`。
- **digest 与 latest 降级**：`nginx@sha256:...` 与无 tag 镜像 `pinned=false`，`note` 标注 `digest-pinned` / `implicit latest`，需人工确认实际版本。
- 同一中间件在多处引用会保留多条发现（各有 module/source/line），`distinct_pinned_components` 提供去重计数。

### Maven / Gradle 属性占位符（${...}）解析

扫描器对属性占位符做两阶段处理，**绝不把 `${...}` 本身当成精确版本**：

1. 第一阶段收集所有 `pom.xml` 的 `<properties>`，并按 `<parent><relativePath>` 建立继承链（子模块继承父 pom 属性，子级覆盖父级）；同时注入 `project.version` / `project.parent.version` 等内置属性。Gradle 侧从 `gradle.properties` 收集属性。
2. 第二阶段对依赖版本做递归展开（支持 `${full.ref}` → `${spring.version}` → `5.3.30` 这种多层引用）。
   - 能解析出具体值 → `version` 写真实值，`version_raw` 保留原占位符，`pinned=true`，`note` 标注 `resolved from property <原占位符>`。
   - 解不出（如 `${env.XXX}`、`${settings.XXX}`、外部 profile 属性）→ `version` 保留占位符原文，`pinned=false`，`note` 标注 `UNRESOLVED property <...>`，需人工到 pom/profile 中确认。
   - Maven 范围版本 `[1.0,2.0)`、`(,1.0]` → `pinned=false`。

因此查漏洞时：**只用 `pinned=true` 的项直接匹配**；`pinned=false` 且带 `UNRESOLVED property` 的项先人工补全版本再查。

常见约束符含义：

| 写法 | 含义 | 示例 |
|---|---|---|
| `==1.2.3` | 精确等于 | Django==4.2.7 |
| `^1.2.3` | 兼容版本（npm：>=1.2.3 <2.0.0） | express ^4.18.2 |
| `~1.2.3` | 近似版本（>=1.2.3 <1.3.0） | rails ~> 7.0.0 |
| `>=1.2` | 大于等于 | requests>=2.28.0 |
| `1.x` / `*` | 任意版本 | redis * |

## 3. 漏洞查询建议流程

`lookup_vulns.py` 已实现以下流程，无需手工调用 API：

1. 从扫描 JSON 读取 `findings[]`，只取 `pinned=true` 且有 `purl` 的项（未固定的进 `skipped[]`，不查）。
2. 以 `purl` 为查询键，`POST https://api.osv.dev/v1/querybatch`，body `{"queries":[{"package":{"purl":..}}]}`，返回每个组件的漏洞 id 列表（**注意：querybatch 默认只返回 id + modified，字段极少**）。
3. 对每个唯一漏洞 id，`GET https://api.osv.dev/v1/vulns/{id}` 取完整记录（summary、severity、aliases、affected ranges、references）——脚本默认用 12 线程池并发，避免逐个串行请求的延迟；公共实例仍需控制调用频率。
4. 严重度取 `database_specific.severity`（CRITICAL/HIGH/MODERATE/LOW），缺失时从 CVSS v3/v4 向量推断；CVE 从 `aliases` 中提取 `CVE-\d{4}-\d+`；修复版本从 `affected[].ranges[].events[].fixed` 提取。
5. 输出按最高严重度排序的组件清单与漏洞明细。
6. 容器/中间件镜像（docker/k8s，无 PURL）：脚本列入 `skipped[]`，需用 Trivy / Grype 按 `name:version` 扫镜像或查 NVD CPE。
7. runtime 版本（无 PURL）：同样跳过，用 endoflife.date 判断是否 EOL。

### OSV API 要点

- 公开、免密钥、有速率限制（公共实例请控制并发，脚本默认 12 workers + 重试）。
- `querybatch` 是拿 id 的高效方式；完整详情必须再按 id 取，`v1/vulns:batchGet` 端点不存在。
- 若不依赖 PURL，也可用 `POST /v1/query` 单查 `{"package":{"name":..,"ecosystem":..},"version":..}`；脚本优先用 PURL 以覆盖 Maven namespace、npm scope 等复杂命名。
- 默认 `batch-size=500`、`timeout=30` 秒；详情缓存位于 `~/.cache/code-audit/osv`，TTL 为 7 天，当前没有禁用缓存的 CLI。
- 自动化测试应使用临时 HOME，避免读写开发者真实缓存；离线或缓存过期时按失败/未执行口径处理，不得声称已查无漏洞。

## 4. 已知限制

- pnpm-lock.yaml / yarn.lock 的解析为启发式（基于行内 `version` 字段），极端格式可能漏项；精确版本以 package-lock.json 为准。
- Python `pyproject.toml` 的 TOML 解析为轻量正则，覆盖 PEP621 `[project].dependencies` 与 Poetry 风格，复杂动态依赖（如依赖环境变量）无法解析。
- Maven/Gradle 中由 profile、环境变量（`${env.*}`）、settings（ `${settings.*}` ）或命令行 `-D` 注入的属性无法从源码推断，扫描器标记为 `UNRESOLVED property`，需人工确认。
- 扫描器只看文件文本内容，不执行构建、不解析传递依赖；传递依赖需靠 lockfile 覆盖。
- Maven 依赖若版本继承自 `<dependencyManagement>`（子模块依赖不写 `<version>`），扫描器不会跨 `dependencyManagement` 回填版本，此类项 version 为空、`pinned=false`。
- Docker 镜像 `latest` 标签视为未固定版本，漏洞判定前必须确认实际 digest。
