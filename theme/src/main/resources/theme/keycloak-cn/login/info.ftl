<#ftl output_format="HTML" auto_esc=true>
<#import "frame.ftl" as ui>
<@ui.page msg(messageHeader!"cnInfoTitle")>
  <div class="stack">
    <#if requiredActions?? && requiredActions?has_content>
      <ul><#list requiredActions as action><li>${msg("requiredAction." + action)}</li></#list></ul>
    </#if>
    <#if !skipLink??>
      <#if pageRedirectUri?has_content>
        <a class="primary" href="${pageRedirectUri}">${msg("backToApplication")}</a>
      <#elseif actionUri?has_content>
        <a class="primary" href="${actionUri}">${msg("proceedWithAction")}</a>
      <#elseif (client.baseUrl)?has_content>
        <a class="secondary" href="${client.baseUrl}">${msg("backToApplication")}</a>
      </#if>
    </#if>
  </div>
</@ui.page>
