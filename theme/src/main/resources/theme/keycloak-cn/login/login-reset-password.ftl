<#ftl output_format="HTML" auto_esc=true>
<#import "frame.ftl" as ui>
<@ui.page msg("emailForgotTitle") msg("cnResetPasswordDescription")>
  <form id="kc-reset-password-form" class="stack" action="${url.loginAction}" method="post">
    <#if auth.showUsername()>
      <input type="hidden" name="username" value="${auth.attemptedUsername}">
    <#else>
      <div class="field">
        <label for="username"><@ui.usernameLabel/></label>
        <input id="username" name="username" value="${(auth.attemptedUsername)!''}" autocomplete="username" dir="ltr" required autofocus>
      </div>
      <#if messagesPerField.existsError("username")>
        <div class="notice notice-error" role="alert">${messagesPerField.get("username")}</div>
      </#if>
    </#if>
    <button class="primary" type="submit">${msg("doSubmit")}</button>
    <a class="center" href="${url.loginUrl}">${msg("backToLogin")}</a>
  </form>
</@ui.page>
