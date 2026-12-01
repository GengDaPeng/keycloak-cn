<#ftl output_format="HTML" auto_esc=true>
<#import "frame.ftl" as ui>
<@ui.page msg("pageExpiredTitle") msg("cnExpiredDescription")>
  <div class="stack">
    <a id="loginRestartLink" class="primary" href="${url.loginRestartFlowUrl}">${msg("cnRestartLogin")}</a>
    <a id="loginContinueLink" class="secondary" href="${url.loginAction}">${msg("doContinue")}</a>
  </div>
</@ui.page>
