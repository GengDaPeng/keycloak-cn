<#ftl output_format="HTML" auto_esc=true>
<#import "frame.ftl" as ui>
<@ui.page msg("errorTitle")>
  <div class="stack">
    <#if traceId??><p class="muted" id="traceId">${msg("traceIdSupportMessage", traceId)}</p></#if>
    <#if !skipLink?? && (client.baseUrl)?has_content>
      <a id="backToApplication" class="secondary" href="${client.baseUrl}">${msg("backToApplication")}</a>
    </#if>
  </div>
</@ui.page>
