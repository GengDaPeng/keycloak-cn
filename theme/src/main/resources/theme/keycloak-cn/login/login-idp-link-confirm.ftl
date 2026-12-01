<#ftl output_format="HTML" auto_esc=true>
<#import "frame.ftl" as ui>
<@ui.page msg("confirmLinkIdpTitle")>
  <form id="kc-register-form" class="stack" action="${url.loginAction}" method="post">
    <button class="primary" name="submitAction" id="linkAccount" value="linkAccount">${msg("confirmLinkIdpContinue", idpDisplayName)}</button>
    <#if !hideReviewButton?has_content>
      <button class="secondary" name="submitAction" id="updateProfile" value="updateProfile">${msg("confirmLinkIdpReviewProfile")}</button>
    </#if>
  </form>
</@ui.page>
