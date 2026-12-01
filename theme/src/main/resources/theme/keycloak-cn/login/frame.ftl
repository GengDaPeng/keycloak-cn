<#ftl output_format="HTML" auto_esc=true>
<#macro icon name><svg class="icon" aria-hidden="true" focusable="false"><use href="${url.resourcesPath}/symbols.svg#${name}"/></svg></#macro>

<#macro page title description="" showMessage=true>
<!doctype html>
<html lang="${(locale.currentLanguageTag)!"en"}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${title} · ${msg("cnSystem")}</title>
  <link rel="icon" href="${url.resourcesPath}/mark.svg">
  <link rel="stylesheet" href="${url.resourcesPath}/theme.css">
  <#if enableWebAuthnConditionalUI?has_content>
    <script type="importmap">{"imports":{"rfc4648":"${url.resourcesCommonPath}/vendor/rfc4648/rfc4648.js"}}</script>
  </#if>
  <script defer src="${url.resourcesPath}/brand.js"></script>
</head>
<body data-login-url="${url.loginUrl}">
  <div class="shell">
    <aside class="hero" aria-label="${msg("cnSystem")}">
      <img class="hero-art" id="brand-background" src="${url.resourcesPath}/illustration.svg" alt="" referrerpolicy="no-referrer">
      <div class="brand">
        <span class="brand-mark" id="brand-mark"><@icon "mark"/></span>
        <span id="brand-system">${msg("cnSystem")}</span>
      </div>
      <div class="hero-copy">
        <h2 id="brand-name">${msg("cnBrandName")}</h2>
        <p id="brand-subtitle">${msg("cnBrandSubtitle")}</p>
      </div>
    </aside>
    <main class="work">
      <article class="panel">
        <header class="panel-header">
          <h1>${title}</h1>
          <#if description?has_content><p>${description}</p></#if>
        </header>
        <#if showMessage && message?has_content && message.summary?has_content>
          <div class="notice <#if message.type == 'error'>notice-error</#if>" role="<#if message.type == 'error'>alert<#else>status</#if>">${message.summary}</div>
        </#if>
        <#nested>
      </article>
    </main>
  </div>
</body>
</html>
</#macro>

<#macro methods active>
  <#local passwordId="" phoneId="">
  <#list (auth.authenticationSelections)![] as option>
    <#if option.authenticationExecution.authenticator == "cn-phone-otp">
      <#local phoneId=option.authExecId>
    <#elseif option.authenticationExecution.authenticator == "auth-username-password-form">
      <#local passwordId=option.authExecId>
    </#if>
  </#list>
  <#if passwordId?has_content && phoneId?has_content>
    <form class="methods" id="cn-methods" method="post" action="${url.loginAction}" aria-label="${msg("cnLoginMethods")}">
      <#if active == "password">
        <span aria-current="page">${msg("cnPasswordTab")}</span>
        <button name="authenticationExecution" value="${phoneId}">${msg("cnSmsTab")}</button>
      <#else>
        <button name="authenticationExecution" value="${passwordId}">${msg("cnPasswordTab")}</button>
        <span aria-current="page">${msg("cnSmsTab")}</span>
      </#if>
    </form>
  </#if>
  <#if auth?? && auth.showTryAnotherWayLink() && (!(passwordId?has_content && phoneId?has_content) || auth.authenticationSelections?size gt 2)>
    <form method="post" action="${url.loginAction}" class="other-method">
      <button class="text-button" name="tryAnotherWay" value="on">${msg("doTryAnotherWay")}</button>
    </form>
  </#if>
</#macro>

<#macro providers>
  <#if social?? && social.providers?has_content>
    <section class="social" aria-label="${msg("cnOtherSignIn")}">
      <div class="divider">${msg("cnOtherSignIn")}</div>
      <ul>
        <#list social.providers as provider>
          <#local known=["wechat", "dingtalk", "wecom", "feishu"]>
          <#local iconName="link">
          <#if known?seq_contains(provider.alias)>
            <#local iconName=provider.alias>
          <#elseif known?seq_contains(provider.providerId)>
            <#local iconName=provider.providerId>
          </#if>
          <#local label=provider.displayName!provider.alias>
          <#if label == provider.alias && known?seq_contains(provider.alias)>
            <#local label=msg("cnIdp_" + provider.alias)>
          </#if>
          <li><a id="social-${provider.alias}" class="secondary" href="${provider.loginUrl}"><@icon iconName/> ${label}</a></li>
        </#list>
      </ul>
    </section>
  </#if>
</#macro>

<#macro usernameLabel>
  <#if !realm.loginWithEmailAllowed>${msg("username")}<#elseif realm.registrationEmailAsUsername>${msg("email")}<#else>${msg("usernameOrEmail")}</#if>
</#macro>

<#macro captchaFields>
  <div class="field">
    <label for="captcha">${msg("cnCaptchaLabel")}</label>
    <input type="hidden" name="challengeId" value="${cnChallengeId}">
    <div class="captcha-row">
      <input id="captcha" name="captcha" maxlength="8" autocomplete="off" autocapitalize="characters" spellcheck="false" dir="ltr">
      <img id="cn-captcha-image" src="${cnCaptchaImage}" width="172" height="56" alt="${msg("cnCaptchaAlt")}">
      <button class="text-button" name="intent" value="refresh" formnovalidate>${msg("cnCaptchaRefresh")}</button>
    </div>
  </div>
</#macro>
