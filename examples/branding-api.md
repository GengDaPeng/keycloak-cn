# Realm 品牌配置

从 v26.8.2-cn.2 起，Keycloakify v11 的共享登录壳层在所有页面应用此配置。

浏览器从当前 Realm 的同源路径 `GET /realms/{realm}/cn-branding/config` 请求配置。接口公开，无需登录。响应为 UTF-8 JSON，缓存每次使用前须重新验证；停用 Realm 返回 403。

| JSON 字段 | Realm 属性 | 环境变量 |
| --- | --- | --- |
| `name` | `cn_branding_name` | `KC_CN_BRANDING_NAME` |
| `subtitle` | `cn_branding_subtitle` | `KC_CN_BRANDING_SUBTITLE` |
| `systemName` | `cn_branding_system_name` | `KC_CN_BRANDING_SYSTEM_NAME` |
| `logoUrl` | `cn_branding_logo_url` | `KC_CN_BRANDING_LOGO_URL` |
| `backgroundUrl` | `cn_branding_background_url` | `KC_CN_BRANDING_BACKGROUND_URL` |

Realm 的非空配置优先。所有字段可选。空配置响应 `{}`，登录页显示内置 SVG 和当前语言的默认文案。文本按纯文本渲染，每字段最长 180 字符。

图片 URL 最长 2,048 字符，允许 `https://`、`http://` 或以一个 `/` 开头的同源绝对路径。服务器和浏览器拒绝 `javascript:`、`data:`、`//host`、反斜杠、凭据和控制字符。管理员可以显式配置外部 HTTPS 图片，并在 Realm 的内容安全策略（CSP）响应头中通过 `img-src` 放行图片来源。图片请求不发送 Referer。URL 无效、被 CSP 阻止或加载失败时，页面使用 JAR 自带的插画和标识。默认空配置不会请求外部资源。

```json
{
  "name": "示例产品",
  "subtitle": "登录以访问应用",
  "logoUrl": "/assets/brand/logo.svg",
  "backgroundUrl": "/assets/brand/cover.webp",
  "systemName": "示例身份中心"
}
```
