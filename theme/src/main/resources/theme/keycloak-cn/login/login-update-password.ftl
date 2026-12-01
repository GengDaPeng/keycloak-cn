<#ftl output_format="HTML" auto_esc=true>
<#import "frame.ftl" as ui>
<@ui.page title=msg("updatePasswordTitle") description=msg("cnUpdatePasswordDescription") showMessage=(!messagesPerField.existsError("password","password-confirm"))>
  <form id="kc-passwd-update-form" class="stack" method="post" action="${url.loginAction}">
    <div class="field">
      <label for="password-new">${msg("passwordNew")}</label>
      <input id="password-new" type="password" name="password-new" autocomplete="new-password" autofocus required>
    </div>
    <div class="field">
      <label for="password-confirm">${msg("passwordConfirm")}</label>
      <input id="password-confirm" type="password" name="password-confirm" autocomplete="new-password" required>
    </div>
    <#if messagesPerField.existsError("password","password-confirm")>
      <div class="notice notice-error" role="alert">${messagesPerField.getFirstError("password","password-confirm")}</div>
    </#if>
    <label class="check"><input type="checkbox" name="logout-sessions" value="on" checked>${msg("logoutOtherSessions")}</label>
    <button class="primary" type="submit" name="login">${msg("doSubmit")}</button>
    <#if isAppInitiatedAction??><button class="secondary" name="cancel-aia" value="true" formnovalidate>${msg("doCancel")}</button></#if>
  </form>
</@ui.page>
