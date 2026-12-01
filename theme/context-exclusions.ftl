<#-- Only the broker username is displayed on the link-email page. -->
<#if (path?size == 0 && key == "identityProviderBrokerCtx") || (areSamePath(path, ["brokerContext"]) && key != "username")>
    <#continue>
</#if>
<#-- The native verification page displays the current user's address. -->
<#if xKeycloakify.pageId == "login-verify-email.ftl" && path?size == 0 && key == "user">
    <#local address = (object[key].email)!"">
    <#local outSeq += ['"user": {"email": "' + address?js_string + '"},']>
    <#continue>
</#if>
<#-- Keep Keycloakify's exclusion of the internal AuthenticationExecutionModel.
     Export only its public provider identifier beside authExecId for the login tabs. -->
<#if areSamePath(path, ["auth", "authenticationSelections", "*"])>
    <#if key == "authenticationExecution">
        <#local provider = (object[key].authenticator)!"">
        <#local outSeq += ['"providerId": "' + provider?js_string + '",']>
        <#continue>
    </#if>
    <#if !["authExecId","displayName","helpText","iconCssClass"]?seq_contains(key)>
        <#continue>
    </#if>
</#if>
