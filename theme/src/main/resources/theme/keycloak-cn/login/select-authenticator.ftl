<#ftl output_format="HTML" auto_esc=true>
<#import "frame.ftl" as ui>
<@ui.page msg("loginChooseAuthenticator")>
  <form id="kc-select-credential-form" class="stack" action="${url.loginAction}" method="post">
    <#list auth.authenticationSelections as option>
      <button class="secondary method-option" name="authenticationExecution" value="${option.authExecId}">
        <strong>${msg(option.displayName)}</strong>
        <small>${msg(option.helpText)}</small>
      </button>
    </#list>
  </form>
</@ui.page>
