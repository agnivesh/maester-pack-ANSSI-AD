function Get-MtAnssiAdCriticalTarget {
    <#
    .SYNOPSIS
    Lists the objects ANSSI needs to read to analyse a domain, and how to find each one.

    .DESCRIPTION
    ANSSI names AdminSDHolder, the Administrator (RID 500) and krbtgt (RID 502) accounts, Domain
    Admins (RID 512), Schema Admins (RID 518) and Enterprise Admins (RID 519). The last two are
    groups of the forest root domain and are listed only for it. AdminSDHolder is looked up by
    name in CN=System of the domain (its name is not translated); the others by objectSid in the
    whole domain, since their names are translated in localized installations.

    Returns one object per target with Object (a label), SearchBase, Scope and Filter, in the
    order above.

    .PARAMETER DomainSid
    The SID of the domain.

    .PARAMETER NamingContext
    The distinguished name of the domain naming context.

    .PARAMETER IsForestRoot
    The domain is the forest root domain.

    .EXAMPLE
    Get-MtAnssiAdCriticalTarget -DomainSid $sid -NamingContext 'DC=contoso,DC=com' -IsForestRoot

    Returns the six targets.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [string] $DomainSid,

        [Parameter(Mandatory)]
        [string] $NamingContext,

        [switch] $IsForestRoot
    )

    $wanted = @(@(500, 'Administrator'), @(502, 'krbtgt'), @(512, 'Domain Admins'))
    if ($IsForestRoot) { $wanted += @(@(518, 'Schema Admins'), @(519, 'Enterprise Admins')) }

    [pscustomobject]@{
        Object     = 'AdminSDHolder'
        SearchBase = "CN=System,$NamingContext"
        Scope      = 'OneLevel'
        Filter     = '(&(objectClass=container)(cn=AdminSDHolder))'
    }
    foreach ($pair in $wanted) {
        [pscustomobject]@{
            Object     = "$($pair[1]) (RID $($pair[0]))"
            SearchBase = $NamingContext
            Scope      = 'Subtree'
            Filter     = "(objectSid=$(ConvertTo-MtAnssiAdSidFilter -Sid "$DomainSid-$($pair[0])"))"
        }
    }
}
