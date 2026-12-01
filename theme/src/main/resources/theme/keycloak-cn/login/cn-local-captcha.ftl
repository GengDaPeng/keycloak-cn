<#ftl output_format="HTML" auto_esc=true>
<#import "frame.ftl" as ui>
<@ui.page msg("cnCaptchaTitle") msg("cnCaptchaDescription")>
  <form class="stack" action="${url.loginAction}" method="post">
    <@ui.captchaFields/>
    <button class="primary" type="submit" name="intent" value="verify">${msg("doContinue")}</button>
  </form>
</@ui.page>
