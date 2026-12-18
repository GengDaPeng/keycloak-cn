# Keycloak CN

面向中国大陆部署的 Keycloak 26.8.2 扩展。提供中文登录主题、手机号短信认证、离线图形验证码，以及微信开放平台、钉钉、企业微信和飞书登录。

Keycloak CN extends Keycloak 26.8.2 with an offline Chinese login theme, mainland China phone verification, Tencent Cloud, Aliyun and webhook SMS delivery, and identity brokering for WeChat, DingTalk, WeCom, and Feishu. Licensed under Apache-2.0.

| 功能 | 默认行为 |
| --- | --- |
| 中文白标主题 | 左侧本地 SVG，右侧登录表单。支持系统深色模式、移动端横幅和 Realm 品牌配置 |
| 密码与短信登录 | 登录页内切换保留已填内容，无网络请求或页面刷新。短信网关需单独配置 |
| 图形验证码 | 服务端生成 PNG，默认有效 180 秒，提交后单次消费 |
| 短信验证码 | 默认有效 300 秒，最多试错 5 次，同一手机号每 60 秒可发一次 |
| 发信网关 | 腾讯云 SMS V3 `SendSms`、阿里云 `SendSms`、签名 Webhook、自定义 Java 发信器 |
| 手机号与账号 | 手机号关联须唯一且已验证，自助注册默认关闭 |
| 自助换绑 | Bearer 访问令牌受众和客户端白名单校验，验证绑定当前用户及目标号码 |
| 第三方登录 | 微信、钉钉、企微 SPI；飞书使用 Keycloak 原生 OAuth v2 |

## Docker 本地体验

```sh
docker compose up --build -d
docker compose logs -f keycloak-cn
```

[示例 Realm 账号中心](http://localhost:8080/realms/cn-example/account/) 可用 `demo` 和 `keycloak-local-demo` 登录。[管理后台](http://localhost:8080/admin/) 使用 `admin` 和 `keycloak-local-admin`。这组公开凭据用于回环地址上的本地体验。正式部署请配置独立凭据、TLS 和公开主机名。

Compose 导入 [中文示例 Realm](examples/realm-cn-example.json)。`docker compose down` 停止服务，数据库卷默认保留，启动导入只创建尚不存在的 Realm。可通过 `DEMO_PORT` 修改本地端口。

## 独立 JAR 安装

**生产导入前务必移除 `realm-cn-example.json` 中的 `users` 示例测试账号段。** 该段会创建带有公开口令的启用账号。

1. 从 [GitHub Releases](https://github.com/GengDaPeng/keycloak-cn/releases) 下载同一版本的 SPI、主题 JAR 和 `SHA256SUMS.txt`，运行 `sha256sum -c SHA256SUMS.txt`。
2. 将两个 JAR 放到 Keycloak **26.8.2** 的 `providers/`，执行 `bin/kc.sh build --db=postgres --health-enabled=true`，然后按部署参数运行 `bin/kc.sh start --optimized`（管理健康端口 `:9000/health/ready` 可直接探活）。
3. 导入示例 Realm，或选择登录主题 `keycloak-cn`，启用国际化并设置默认语言 `zh-CN`。
4. 在 **Authentication → Flows** 配置浏览器流。保留顶层 Cookie、Identity Provider Redirector 和 Forms 子流程为 `ALTERNATIVE`。在 Forms 内加入 `CN Password & SMS Login`（`cn-login`），设为 `REQUIRED`。在 Bindings 将该流程绑定为 Browser Flow。
5. 如需独立图形验证码，将 `CN Offline CAPTCHA` 放在要保护的步骤之前，两者设为 `REQUIRED`。自定义 CSP 时，在 `img-src` 中允许 `data:`。

发行镜像位于 `ghcr.io/gengdapeng/keycloak-cn`，使用精确标签如 `v26.8.2-cn.7`，或跟随大版本滚动标签如 `26`。

## 密码登录的账号标识

示例账号可用已验证手机号 `13900001001` 和同一密码登录。密码、账号锁定和条件式通行密钥（Passkeys）由 Keycloak 处理。要求已识别用户重新确认密码时，页面只显示密码表单。

| `loginIdentifierMode` | 关闭 Login with email | 打开 Login with email |
| --- | --- | --- |
| `all`（默认） | 用户名、已验证手机号 | 用户名、已验证手机号、邮箱 |
| `phone` | 已验证手机号 | 已验证手机号、邮箱 |

在 `cn-login` 的执行配置设置 `loginIdentifierMode`，也可设置 Realm 属性 `cn_login_identifier_mode` 或环境变量 `KC_CN_LOGIN_IDENTIFIER_MODE`，前者优先。邮箱开关位于 **Realm settings → Login → Login with email**。手机号必须唯一且已验证。在 `all` 模式下，未匹配的数字输入仍可作为已有用户名登录。

纯短信流程可单独启用 `CN Phone SMS Login`（`cn-phone-otp`）。已有的双 `ALTERNATIVE` 流程也可继续使用内置 `Username Password Form` 和 `CN Phone SMS Login`，其页签通过服务端切换执行步骤。两种短信入口共享下列配置。

## 短信和手机号

普通参数依次读取认证器执行配置、Realm 属性和环境变量。下表的 Realm 属性转成大写并加 `KC_` 即为对应环境变量。阿里云签名密钥与 Webhook 共享密钥仅从标记为 secret 的执行配置或指定环境变量读取。换绑 REST 没有绑定认证器执行，须从环境注入密钥。普通 Realm 属性会出现在管理导出中，请勿保存密钥。

| 认证器配置 | Realm 属性 | 默认值或用途 |
| --- | --- | --- |
| `provider` | `cn_sms_provider` | `disabled`，启用时填 `tencent`、`aliyun`、`webhook` 或自定义 ID |
| `endpoint` | `cn_sms_endpoint` | 腾讯云/阿里云见下文；Webhook 必填完整 URL |
| `captchaTtlSeconds` | `cn_sms_captcha_ttl_seconds` | 180 秒 |
| `otpTtlSeconds` | `cn_sms_otp_ttl_seconds` | 300 秒 |
| `maxAttempts` | `cn_sms_max_attempts` | 5 次 |
| `sendCooldownSeconds` | `cn_sms_send_cooldown_seconds` | 60 秒，Realm 内按手机号共享 |
| `maxSendsPerPhoneHour` | `cn_sms_max_sends_per_phone_hour` | 同一手机号滚动 1 小时最多 5 次（1–100） |
| `maxSendsPerPhoneDay` | `cn_sms_max_sends_per_phone_day` | 同一手机号滚动 24 小时最多 10 次（1–200） |
| `maxSendsPerIp` | `cn_sms_max_sends_per_ip` | 同一来源 IP 窗口内统一上限（默认 60 次，上限 10000），全发送入口共享 |
| `ipWindowSeconds` | `cn_sms_ip_window_seconds` | 3600 秒，全发送入口统一默认窗口 |
| `maxSendsPerIpDay` | `cn_sms_max_sends_per_ip_day` | 同一来源 IP 滚动/分桶 24 小时上限，默认不低于 200 次（上限 50000，超过 64 时为 O(1) 原子分桶滑动窗口；合并后的来源分桶 `retryAfterSeconds` 为按桶上限时间戳计算的估算值），适配校园 NAT 出口 |
| `phoneAttribute` | `cn_sms_phone_attribute` | `phone_number` |
| `allowRegistration` | `cn_sms_allow_registration` | `false` |
| `requireConsent` | `cn_sms_require_consent` | `false`；平台部署设为 `true` 后强制要求外部留证，缺少 `consentEndpoint` 或 `consentSecret` 时严格 fail-closed 拒建号 |
| `consentEndpoint` | `cn_sms_consent_endpoint` | 可选，配置后 Web 短信自助注册建号前通过 HMAC-SHA256 签名请求外部平台协议留证接口（`GET /policies`、`POST /accept`、`POST /linked`） |
| `consentSecret` | 仅执行密钥或 `KC_CN_SMS_CONSENT_SECRET` | Web 注册建号前外部协议留证接口的 HMAC-SHA256 共享密钥 |

将已绑定号码存为 11 位 ASCII 数字，例如 `13900001001`，登录输入也接受 `+86`。手机号和 `phone_number_verified` 在 User Profile 中应仅允许管理员编辑。扩展会拒绝使用允许用户自行修改这两个属性的 User Profile 配置。接入外部目录或 IdP Mapper 时也应维护属性写入权限和号码唯一性。

已有账号必须启用且 `phone_number_verified=true`，发码与登录时分别检查。未验证号码需由本人换绑或可信管理员确认。匿名端对符合条件及被拒发的号码使用相同提示、冷却与错码反馈。后台确认网关接收后才放行有效验证码。来源 IP 使用 Keycloak 连接地址，反向代理部署应正确配置受信代理，否则多个访问者可能共用代理的配额。

启用 `allowRegistration` 后，用户可以在密码登录页底部点击“使用短信验证码注册”，直接切到短信页签。未注册用户勾选建号确认并通过短信验证后，系统创建随机用户名并写入 `phone_number_verified=true`。如需引导新用户设置密码，在 Realm 的 **Authentication → Required actions** 中启用 **Update Password** 并设为默认动作；用户将在首次登录完成前设置密码。补充资料、服务条款等原生 Required Actions 同样适用。

### 腾讯云短信（V3）

将 `provider` 设为 `tencent`。使用最小权限 CAM 凭据授权 `sms:SendSms`，准备已审批的短信应用（`SmsSdkAppId`）、短信签名与单验证码参数模板。同步发信统一经并发闸门限流（默认 32，可通过 `KC_CN_SMS_SYNC_MAX_CONCURRENCY` 在 4–256 范围内调整）。

| 认证器配置 | 配置来源 |
| --- | --- |
| `secretId` | `cn_sms_secret_id` / `KC_CN_SMS_SECRET_ID` |
| `tencentSecretKey`（也接受执行字段 `secretKey`） | 仅支持受保护执行配置或环境变量 `KC_CN_SMS_TENCENT_SECRET_KEY` |
| `sdkAppId` | `cn_sms_sdk_app_id` / `KC_CN_SMS_SDK_APP_ID` |
| `signName` | `cn_sms_sign_name` / `KC_CN_SMS_SIGN_NAME` |
| `templateId` | `cn_sms_template_id` / `KC_CN_SMS_TEMPLATE_ID` |
| `region` | `cn_sms_region` / `KC_CN_SMS_REGION`（默认 `ap-guangzhou`） |

默认端点为 `https://sms.tencentcloudapi.com/`。扩展使用纯 Java 21 `TC3-HMAC-SHA256` 签名 POST JSON 调用 `2021-01-11` `SendSms`（自动补齐 `+86` 号码前缀），在 HTTP 200 且 `Response.SendStatusSet[0].Code=Ok` 时确认发送成功，其余业务/传输错误精确区分为 `NOT_SENT`（自动退还配额）与 `UNKNOWN`（保留配额）。

### 阿里云短信

将 `provider` 设为 `aliyun`。使用最小权限 RAM 凭据授权 `dysms:SendSms`，准备已审批的短信签名和使用 `code` 变量的模板。

| 认证器配置 | 配置来源 |
| --- | --- |
| `accessKeyId` | `cn_sms_access_key_id` |
| `aliyunAccessKeySecret`（也接受执行字段 `accessKeySecret`） | 仅支持受保护执行配置或环境变量 `KC_CN_SMS_ALIYUN_ACCESS_KEY_SECRET` |
| `signName` | `cn_sms_sign_name` |
| `templateCode` | `cn_sms_template_code` |

默认端点为 `https://dysmsapi.aliyuncs.com/`。HTTPS 专有云可用 `endpoint` 覆盖。扩展使用 OpenAPI V3 `ACS3-HMAC-SHA256`，在 HTTP 200 且 JSON `Code=OK` 时确认提交成功。密钥可通过容器环境变量注入。 [阿里云 SendSms](https://next.api.aliyun.com/api/Dysmsapi/2017-05-25/SendSms) · [OpenAPI V3 签名](https://www.alibabacloud.com/help/en/sdk/product-overview/v3-request-structure-and-signature)

### 签名 Webhook

将 `provider` 设为 `webhook`，配置 `endpoint`，在执行密钥字段 `webhookSecret` 或环境变量 `KC_CN_SMS_WEBHOOK_SECRET` 中设置共享密钥。接收端收到 `POST application/json`，字段为 `requestId`、Unix 秒整数 `timestamp`、`phone`、字符串 `code`、`scene`（浏览器登录 `login`、本人换绑 `own-phone`、App 原生登录 `app-login`）及整数 `ttlSeconds`。

| 请求头 | 值 |
| --- | --- |
| `X-Keycloak-CN-Timestamp` | 与 JSON 一致的 Unix 秒 |
| `X-Keycloak-CN-Request-Id` | 与 JSON 一致的请求 ID |
| `X-Keycloak-CN-Signature` | `sha256=<小写十六进制>` |

使用 UTF-8 密钥对 `timestamp + "." + requestId + "." + 原始 HTTP body` 执行 HMAC-SHA256。接收端应比对签名、校验请求时间窗口，按请求 ID 去重，并在可靠接收后返回 2xx。扩展的短信和三个自定义身份源端点默认要求 HTTPS。仅在隔离测试中显式设置 `KC_CN_ALLOW_INSECURE_HTTP=true` 才允许明文 HTTP。生产环境应关闭请求体和身份凭据日志。

自定义网关实现 `SmsSenderFactory` 与 `SmsSender`，通过 Java `META-INF/services/io.github.gengdapeng.keycloakcn.SmsSenderFactory` 注册，将 JAR 与 SPI 一并部署。工厂可按上述优先级读取配置。

### App 原生登录（BFF 服务端接口 `cn-app-auth`）

App 通过自己的应用后端（BFF）登录。BFF 在 Keycloak 创建机密客户端，启用 **Client authentication** 和 **Service accounts roles**，添加 Audience Mapper 将 `cn-app-auth` 写入访问令牌的 `aud`，再将客户端 ID 加入下表白名单。BFF 用 `client_credentials` 获取令牌，以 `Authorization: Bearer <access_token>` 调用 `/realms/{realm}/cn-app-auth`。客户端凭据只保存在 BFF。接口验证手机号并返回 Keycloak 用户 ID（`subject`）和认证时间。BFF 负责 App 会话、协议记录以及业务要求的后续认证步骤。

| Realm 属性 | 默认值 | 含义 |
| --- | --- | --- |
| `cn_app_auth_clients` | 空，拒绝全部 | 允许调用的机密客户端 ID，逗号分隔 |
| `cn_app_auth_audience` | `cn-app-auth` | 服务账号访问令牌必须包含的受众 |
| `cn_app_auth_allow_registration` | `false` | 允许凭已验证的新手机号创建用户 |
| `cn_app_auth_captcha_policy` | `always` | `always` 每次发码都验证图形码，`risk` 允许有限免验，`never` 可直接发码。主动提交的图形码在三种策略下均须有效 |
| `cn_app_auth_captcha_free_sends` | 1 | `risk` 下同 Realm、客户端及来源在窗口内的免验次数，范围 0–20 |
| `cn_app_auth_captcha_window_seconds` | 3600 秒 | 免验次数各自到期的滑动窗口，范围 60–86400 秒 |

各属性支持同名大写环境变量并加 `KC_` 前缀，例如 `KC_CN_APP_AUTH_CLIENTS`。短信网关、受保护的手机号属性、验证码有效期和冷却沿用 Realm 的 `cn_sms_*` 配置及对应环境变量。App 接口对 `maxSendsPerIp` 的默认值为 60 次（1–1000），对 `ipWindowSeconds` 的默认值为 3600 秒（60–86400）。BFF 应根据受信连接确定稳定的 `source`（例如来自受信代理的客户端 IP），去除首尾空白后为 1–128 个字符。发码总额度按 Realm 和来源共享，手机号冷却也在 Realm 内共享。免图形码名额在检查短信频控前占用。

| 请求 | JSON 请求字段 | 成功响应 |
| --- | --- | --- |
| `GET /status` | — | `{available,registrationEnabled,captchaPolicy}` |
| `POST /captcha` | `source` | `{challengeId,image,expiresIn}`，图形为 PNG data URL |
| `POST /send` | `phone,source`，按策略附 `challengeId,captcha` | `{"status":"SENT","expiresIn":300,"cooldownSeconds":60}`，时间取实际配置 |
| `POST /authenticate` | `phone,code,source`，正式建号时附 `registrationRef` | `{"status":"SIGNUP_REQUIRED"}` 或 `{"status":"AUTHENTICATED","subject":"…","authTime":…}`，时间为 Unix 秒 |
| `GET /registrations/{registrationRef}` | — | `{"subject":"…"}`；用户名不存在返回 404 `not_found` |

图形码绑定 Realm、客户端和来源，短信码绑定 Realm、客户端和规范化手机号。同一客户端重新发码成功后，前一码失效。已有账号通过验证后直接登录。允许注册时，BFF 先提交手机号、短信码和来源。收到 `SIGNUP_REQUIRED` 后，App 展示协议，BFF 记录同意并用同一短信码和 `registrationRef` 再次提交。预校验保留验证码至原到期时间，正式提交只可成功一次。`registrationRef` 由 BFF 分配，用作 Realm 用户名，须匹配 `^[a-zA-Z][a-zA-Z0-9._-]{7,63}$`。BFF 应保存与注册请求的关联。查询按 Keycloak 用户名查找，范围包含已有用户；处理超时重试时须核对 BFF 自己的请求记录。登录及注册成功分别生成 `LOGIN`、`REGISTER` 事件，带有 `cn_channel=app-auth`。

错误响应均为 `{"error":"…"}`。400 表示 `phone_invalid`、`source_invalid` 或 `registration_ref_invalid`。401 的 `token_required` 要求有效服务令牌，`code_invalid` 和 `code_expired` 分别表示短信码不符或已过期。403 区分 `realm_unavailable`、`client_forbidden`、`captcha_required`、`account_unavailable` 和 `registration_disabled`。409 的 `phone_unavailable` 或 `registration_ref_in_use` 表示号码或用户名冲突。429 的 `rate_limited` 表示发码超限，`code_limited` 表示验证码已锁定。配置或短信网关不可用时返回 503 `unavailable`（或明确未发返回 503 `sms_not_sent` + `deliveryStatus=NOT_SENT`）。`cn-app-auth` 为私网机密 BFF 同步发信接口：静默抑发隐藏常规账号状态，同时向受信任 BFF 返回同步网关投递状态（由 BFF 决定向终端呈现的中性提示）。接口响应带 `Cache-Control: no-store`。

### 平台受控账号安全接口（`cn-account-security`）与主体绑定 AIA

私网 BFF 服务账号通过 `Authorization: Bearer <access_token>`（默认受众 `cn-account-security`，调用方白名单 `cn_account_security_clients` / `KC_CN_ACCOUNT_SECURITY_CLIENTS`，授权码浏览器目标客户端白名单 `cn_account_security_target_clients` 必填且仅允许显式列出的机密标准流客户端，严禁公网暴露）调用 `/realms/{realm}/cn-account-security`：

- **两步短信换绑**：`POST /phone-change/old/send`（只读库内原号）→ `POST /phone-change/old/verify`（签发绑定 9 项上下文的单次 proof）→ `POST /phone-change/new/send`（发信前即锁定目标新号并校验唯一/频控）→ `POST /phone-change/new/confirm`（事务内锁行、核对 `cn_phone_rev` 与 `cn_phone_op` 去重、同事务持久写入号码、只读多值回执属性 `cn_phone_op`（保留 30 天）与单条 `UPDATE_PROFILE` 审计）→ `GET /phone-change/operations/{operationId}?subject=...` 直接读取数据库持久回执。
- **旧号不可用强密码复核兜底**：`POST /phone-change/password-reauth/prepare` 签发 `cn-phone-change-reauth:<ticketId>`（无密码账号返回 `409 password_not_configured`，非授权机密浏览器客户端返回 `403 target_client_forbidden`）→ 浏览器强制新鲜密码复核（绝不接受 SSO/短信）→ `POST /phone-change/password-reauth/exchange` 单次换取 proof 后仍须完成新号短信核验。
- **主体绑定设密/改密**：`POST /password-action/prepare` 签发 `UPDATE_PASSWORD:<ticketId>`，`CnUpdatePasswordAction` 在展示、写盘与 `initiatedActionCanceled` 全链路单胜者校验 `subject` 与新鲜认证，并发首设密按主体加库锁重查凭据防 TOCTOU，同 PG 事务落库只读多值回执属性 `cn_pwd_op`（保留 30 天），并在无密码用户的 SSO 复核场景通过锁定脱敏手机号的短信验证完成首次设密；`GET /password-action/tickets/{ticketId}`（可选 `?subject=...`）优先读缓存并在缓存丢失时回查 PG `cn_pwd_op` 持久回执。
- **受控会话吊销**：`POST /sessions/revoke-others`（可选 `keepIdpSessionId`，校验归属后仅保留该会话并清除其余在线与离线会话；省略则全清）与 `POST /sessions/revoke-all`（可选 `onlyIdpSessionId` 精确清理单会话；省略则全清在线与离线会话），均触发 OIDC Back-Channel Logout 并记 `LOGOUT` 审计事件。
- **注册句柄回查**：`GET /registrations/{registrationRef}` 返回 `{"subject":"…"}`（拒绝服务账号）。
- **安全事件投递查询、人工重放与主体级授权撤销**：`GET /security-events/deliveries/{deliveryId}` 查询本 Realm 投递与事件快照；`POST /security-events/deliveries/{deliveryId}/replay` 对隔离态（`QUARANTINED`）或阻断/降级投递显式重放（已投递返回 `409 already_delivered`，目标已从实时配置移除返回 `409 target_not_configured`）；`POST /security-events/authorization-revoked` 触发主体级 `AUTHORIZATION_REVOKED`。

### 源端账号安全事件捕获与外发（Outbox / `secevent+jwt`）

SPI 通过 `JpaEntityProvider` + Liquibase 在 Keycloak PostgreSQL 中建立 `cn_subject_security_state`、`cn_security_event_outbox`、`cn_security_event_delivery` 三表，并以全局 `EventListenerProvider`（`cn-security-events`）与 `UserModel.UserRemovedEvent` 在同一数据库事务内（经 PostgreSQL `pg_advisory_xact_lock` 串行化）捕获中央账号安全事件：

- **捕获范围**：Admin `USER UPDATE` 真实 `enabled` 翻转（`ACCOUNT_DISABLED` / `ACCOUNT_ENABLED`，启用保留累计 `revocationVersion` 与 `revokedThrough`）、Admin/自助删号（`ACCOUNT_DELETED`）、Admin `POST /users/{id}/logout` 与 `PUT /users/{id}/reset-password`（`SESSIONS_REVOKED`）、私网 `POST /cn-account-security/security-events/authorization-revoked`（`AUTHORIZATION_REVOKED`）。
- **零误报护栏**：普通资料更新、自助改密/换号、`revoke-others`/`revoke-all`、单会话删除、普通 Web `LOGOUT`、单客户端 `REVOKE_GRANT`、原生防爆破锁定、服务账号与事务回滚均不写入 outbox。
- **配置注入与投递状态机**：通过受保护只读非符号链接文件注入 `KC_CN_SECURITY_EVENT_TARGETS_FILE`（每个启用广播的 Realm 须包含唯一 `PLATFORM` 目标与学校 `org_*` 清单，示例见 [security-event-targets.example.json](examples/security-event-targets.example.json)）与 `KC_CN_SECURITY_EVENT_SIGNING_KEY_FILE`（`version: 1`、`kid`、`alg` ∈ `EdDSA/RS256/ES256/PS256`、`privateKeyPem`，ES256 严格校验 `secp256r1`/P-256，严禁写入 Realm JSON 或日志；未配置时优雅关闭）。生产部署契约（`D-1313`）：生产环境唯一允许以只读 Secret 卷挂载至 `/run/cn-sec:ro`（不含相对段的绝对路径，祖先须为 `/` `0755 root:root` → `/run` `0755 root:root`，密文目录严格 `0500` UID `1000`，密文文件严格 `0400` UID `1000`，严禁放进 `0775` 的 `/opt/keycloak/conf` 或其他路径；`/tmp` 粘滞祖先与 `0700`/`0600` 权限仅限测试夹具），运行时纯 JDK 21（无 JNI/FFI/`--add-opens`）从根 `/` 逐层通过 `SecureDirectoryStream`（`openat(O_NOFOLLOW)` + `fstat(dirfd)`）拒绝一切非 `/tmp` 粘滞的 `g+w`/`o+w` 祖先与符号链接，硬上限锁定为 `targets.json` ≤ `256 KiB`（`262144` 字节）与 `signing-key.json` ≤ `64 KiB`（`65536` 字节），每次加载均经固定 `dirfd` 完整读取字节并以内容 `SHA-256` 作解析缓存键（同 inode 同大小同 `mtime` 原地覆写亦立即生效），不支持 `SecureDirectoryStream` 或读取/解析失败一律 fail-closed 不回退旧缓存。每次投递在获取行锁后按本 Realm 实时配置刷新目标路由并重新计算完整 30s 租约截止时间（保留历史事件已提交的 `sourceRef`/`issuer`；若目标已从实时配置移除则 fail-closed 切 `QUARANTINED / TARGET_REMOVED`），现签短期 `typ: "secevent+jwt"` Compact-JWS（固定 `exp = iat + 300`、每次新 `jti`）并以 `Authorization: Bearer <JWS>` + 空 JSON `{}` POST 至目标。后台由 `TimerProvider`（默认 5s，`KC_CN_SECURITY_EVENT_POLL_INTERVAL_MS`）与事务提交后即时唤醒非阻塞驱动独立工作线程，按单条 `FOR UPDATE SKIP LOCKED` + 唯一 128-bit 租约令牌（30s 租约）调度，HTTP 强制覆盖响应体的 10s 总超时与 64 KiB 响应体上限（400/401/403/409 超大或慢响应体保留状态码分类）：200 且响应体为严格单一无重复键 JSON 对象、`data.processingStatus == "APPLIED"`、`data.eventId` 匹配且 `data.auditRef` 非空时记为 `DELIVERED`；超时/429/5xx/残缺 200 按请求完成时刻起算有界抖动退避 `RETRYING`（`1s→2s→5s→15s→30s→60s→5m→15m`），第 10 次起切 `DEGRADED_RETRYING`（每 15m 持续续投 + 高优告警，永不终结为 `DEAD`）；401/403 切 `AUTH_BLOCKED`（5m 重探）；400/409 切 `QUARANTINED` 供私网查询与人工重放。

发码网关明确未发（4xx 且非 408、501、建连前异常、阿里云明确非 `OK` 业务错误码）返回 `503 {"error":"sms_not_sent","deliveryStatus":"NOT_SENT"}` 并按归属安全释放本次预占配额；408、500/502/503/504、超时或缺失业务码返回 `503 {"error":"unavailable","deliveryStatus":"UNKNOWN"}` 并保留配额。`cn-own-phone` 同步接入同一套 5A 配额与投递语义。

### 本人自助换绑

接口前缀为 `/realms/{realm}/cn-own-phone`。为调用客户端设置 Audience Mapper，使访问令牌 `aud` 包含 `cn-own-phone`。Realm 属性 `cn_own_phone_clients` 填允许的客户端 ID，用逗号分隔。`cn_own_phone_audience` 可修改默认受众。环境变量对应 `KC_CN_OWN_PHONE_CLIENTS` 与 `KC_CN_OWN_PHONE_AUDIENCE`。

三个接口均使用当前用户的 Bearer Access Token 和 JSON 请求体，`phone` 为目标手机号。

| POST 路径 | 请求字段 | 成功响应 |
| --- | --- | --- |
| `/captcha` | `phone` | 200 `{challengeId,image,expiresIn}`，`image` 为 PNG data URL |
| `/send` | `phone,challengeId,captcha` | 200 `{requestId,expiresIn}` |
| `/confirm` | `phone,requestId,code` | 204，更新号码及验证标志 |

令牌无效或受众错误返回 401。客户端不在白名单，或证明无效、跨用户、目标号码不匹配、重放时返回 403。号码已占用或并发操作冲突时返回 409，发送冷却时返回 429。浏览器应用应同源访问，或由应用后端调用。

换绑面向由 Keycloak 本地数据库管理的账号。发码时记录原号码和内部修订号 `cn_phone_rev`（初始为空），确认时在当前数据库事务内锁定用户行、检查两个值和目标号码的占用情况，再一起更新手机号、验证标志和修订号。请将修订号配置为只读属性（示例配置为管理员可查看，管理员和用户均不可编辑）。PostgreSQL 以事务级咨询锁协调目标号码，其他 JPA 数据库使用 Realm 行锁。号码写入要求数据库连接使用 READ COMMITTED 隔离级别。

本人换回原号会产生新的修订号，之前的证明返回 409。管理员只改姓名不影响证明，管理员将号码 A 改为 B 后，基于 A 的证明也返回 409。若管理员在证明有效期内将 A 改为 B 又恢复为 A，且修订号未变，该证明仍可使用。管理端沿用上游用户更新流程。与自助确认同时发生的管理员写入，按上游和数据库的并发行为处理。

## 国内身份源

在 **Identity Providers** 添加对应类型。在平台登记回调地址 `https://<keycloak-host>/realms/<realm>/broker/<alias>/endpoint`，保留部署的路径前缀。使用 Keycloak First Broker Login 流程处理账号关联和本地身份核验。三个扩展在运行时固定 `trustEmail=false`。可在配置中覆盖 `authorizationUrl`、`tokenUrl`、`userInfoUrl`。

| 提供方 | 类型与必填配置 | 身份键 |
| --- | --- | --- |
| 微信开放平台 | `wechat`，网站应用 AppID 与 AppSecret，启用网站扫码 | 默认强制 `unionid`。设置 `requireUnionId=false` 可退回应用范围的 `openid` |
| 钉钉 | `dingtalk`，Client ID、Client Secret，启用 OAuth 与用户资料权限 | 默认 `unionId`。设置 `idClaim=openId` 可使用应用范围的 `openId` |
| 企业微信 | `wecom`，CorpID 填 `clientId`，应用 Secret 填 `clientSecret`，另填 `agentId` | 默认 `corpId:userid`。支持成员 `open_userid`，默认拒绝外部身份 |
| 飞书 | 原生 `oauth2`，使用 [配置模板](examples/idp/feishu-oauth2.json) 并填应用凭据 | `data.open_id` |

企微 `mode=web_qr` 使用企业应用扫码，`mode=oauth2` 使用网页授权并默认请求 `snsapi_base`。按企业微信后台要求配置可信域名、应用可见范围和出口 IP。企业应用 `access_token` 按配置在进程内缓存，到期前 120 秒刷新，返回 `40014` 或 `42001` 时重取并重试一次。飞书模板使用官方 v3 Token 端点 `https://accounts.feishu.cn/oauth/v3/token`，由 Keycloak 原生 `client_secret_post` 发送表单编码请求，再从用户资料读取 `data.open_id`。 [飞书 OAuth 文档](https://open.feishu.cn/document/uAjLw4CM/ukTMukTMukTM/authentication-management/access-token/get-user-access-token-v3)

## 白标和零公网外联

`GET /realms/{realm}/cn-branding/config` 提供可选的名称、副标题、系统名、Logo 和背景。未配置字段使用内置主题。 [接口契约与 URL 规则](examples/branding-api.md)

登录主题使用 Keycloakify 11.16.4、React、TypeScript、Vite、Tailwind CSS 和 shadcn/ui（Radix）。共享布局采用 shadcn/ui 的 `new-york`、`neutral` 和 `login-02`。桌面左图右表，低于 `lg`（64rem）时品牌区收为顶部横幅。主题维护密码登录、短信登录、本地图形验证码和钱包页面，其余登录页复用 Keycloakify 的 `DefaultPage`。所有页面共享 `Template.tsx` 和语言选择器。

主题资源和图形验证码从本地加载，中文使用操作系统字体。镜像设置 `LIQUIBASE_ANALYTICS_ENABLED=false`。示例 Realm 默认未配置短信网关和第三方身份源。启用这些功能后，运行流量由配置决定。E2E 从空库启动前捕获 Keycloak 命名空间内的 DNS，并记录浏览器请求，短信和身份源使用沙盒 Mock。首次构建和测试安装需要拉取各自的依赖。

## 构建、测试与上游升级

```sh
docker run --rm -v "$PWD:/workspace" -v keycloak-cn-m2:/root/.m2 -w /workspace \
  maven:3.9-eclipse-temurin-21 mvn clean test package
# 本机需 Node 24、JDK 和 Maven
(cd theme && npm ci && npm run typecheck && npm run build-keycloak-theme)
mkdir -p verified
cp spi/target/keycloak-cn-spi.jar theme/dist_keycloak/keycloak-cn-theme.jar verified/
python3 tests/e2e/verify-providers.py verified LICENSE
docker build --build-arg PROVIDER_SOURCE=verified --build-context verified=./verified -t keycloak-cn:test .
E2E_VERIFIED_DIR="$PWD/verified" tests/e2e/run-e2e.sh
```

也可单独执行 `docker build -t keycloak-cn:test .`，由构建容器从源码生成两个 JAR。

发行 SPI 使用 `SecureRandom` 生成图形码，仅提供标准 Java `CaptchaCodeGenerator` 扩展接口。E2E 启动未挂载插件的原始镜像验证随机模式，再把独立编译的测试 JAR 只读挂载到临时容器。测试 JAR 使用沙盒临时密钥，脚本退出时自动删除。

E2E 使用 Docker、Node 24、Python 3 和 Playwright Chromium。macOS 优先使用已安装的 Chrome。Linux 可通过 `E2E_BROWSER_EXECUTABLE` 复用 Chrome，或由脚本将 Chromium 下载到临时目录。沙盒在退出时自动清理，截图保存在 `/tmp/keycloak-cn-e2e-shots/`。

1. 阅读 [Keycloak Release](https://github.com/keycloak/keycloak/releases) 与 [升级指南](https://www.keycloak.org/docs/latest/upgrading/index.html)。
2. 同步修改父 POM 的 `keycloak.version`、Dockerfile 中的 Keycloak 镜像标签，以及根 POM、两个模块的父版本和主题的 npm 版本。
   对照新版本原生登录页面和 `authChecker.js`，复核钱包轮询和 `DefaultPage` 的邮箱验证流程。
3. 备份数据库和 Realm 配置。在隔离环境完整重跑 Maven、容器和浏览器 E2E，再验证数据库升级与回滚。
4. 推送已审查的 `v*-cn.*` 标签。发布流水线先运行与 CI 相同的完整验收。双架构镜像和 Release 附件使用本次验收上传的同一对 JAR。

许可证见 [Apache-2.0](LICENSE)。
