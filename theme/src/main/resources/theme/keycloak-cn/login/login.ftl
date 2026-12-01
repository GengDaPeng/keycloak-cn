<#ftl output_format="HTML" auto_esc=true>
<#import "frame.ftl" as ui>
<#import "passkeys.ftl" as passkeys>
<@ui.page title=msg("cnSignIn") description=msg("cnSignInDescription") showMessage=(!messagesPerField.existsError("username","password"))>
  <@ui.methods "password"/>
  <#if realm.password>
    <form id="kc-form-login" class="stack" action="${url.loginAction}" method="post">
      <#if !usernameHidden??>
        <div class="field">
          <label for="username"><@ui.usernameLabel/></label>
          <input id="username" name="username" value="${(login.username)!''}" autocomplete="${(enableWebAuthnConditionalUI?has_content)?then('username webauthn','username')}" dir="ltr"
                 autofocus required aria-invalid="${messagesPerField.existsError('username','password')?c}">
        </div>
      </#if>
      <div class="field">
        <div class="field-header">
          <label for="password">${msg("password")}</label>
          <#if realm.resetPasswordAllowed><a href="${url.loginResetCredentialsUrl}">${msg("doForgotPassword")}</a></#if>
        </div>
        <input id="password" name="password" type="password" autocomplete="current-password"
               required aria-invalid="${messagesPerField.existsError('username','password')?c}"
               <#if usernameHidden??>autofocus</#if>>
      </div>
      <#if messagesPerField.existsError("username","password")>
        <div class="notice notice-error" role="alert">${messagesPerField.getFirstError("username","password")}</div>
      </#if>
      <#if realm.rememberMe && !usernameHidden??>
        <label class="check"><input type="checkbox" name="rememberMe" <#if (login.rememberMe)??>checked</#if>>${msg("rememberMe")}</label>
      </#if>
      <input type="hidden" name="credentialId" value="${(auth.selectedCredential)!''}">
      <button id="kc-login" class="primary" type="submit" name="login">${msg("doLogIn")}</button>
    </form>
  </#if>
  <@passkeys.conditionalUIData/>
  <@ui.providers/>
  <#if realm.password && realm.registrationAllowed && !registrationDisabled??>
    <p class="muted center">${msg("noAccount")} <a href="${url.registrationUrl}">${msg("doRegister")}</a></p>
  </#if>
</@ui.page>
