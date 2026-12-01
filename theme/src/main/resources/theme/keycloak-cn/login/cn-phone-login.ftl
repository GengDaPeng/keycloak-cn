<#ftl output_format="HTML" auto_esc=true>
<#import "frame.ftl" as ui>
<@ui.page msg("cnSignIn") msg("cnSmsDescription")>
  <@ui.methods "sms"/>
  <form id="cn-phone-login" class="stack" action="${url.loginAction}" method="post">
    <div class="field">
      <label for="phone">${msg("cnPhoneLabel")}</label>
      <input id="phone" type="tel" name="phone" value="${cnPhone}" maxlength="16" autocomplete="tel-national"
             placeholder="${msg("cnPhonePlaceholder")}" required dir="ltr">
    </div>
    <@ui.captchaFields/>
    <div class="field">
      <label for="otp">${msg("cnOtpLabel")}</label>
      <div class="code-row">
        <input id="otp" name="otp" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" dir="ltr" required>
        <button class="secondary" name="intent" value="send" formnovalidate>${msg("cnSendOtp")}</button>
      </div>
    </div>
    <#if cnAllowRegistration>
      <label class="check"><input type="checkbox" name="confirmRegistration" value="true"
        <#if cnConfirmRegistration>checked</#if>>${msg("cnConfirmRegistration")}</label>
    </#if>
    <button class="primary" type="submit" name="intent" value="login">${msg("doLogIn")}</button>
  </form>
  <@ui.providers/>
</@ui.page>
