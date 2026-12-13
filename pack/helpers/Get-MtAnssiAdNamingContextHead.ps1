function Get-MtAnssiAdNamingContextHead {
    <#
    .SYNOPSIS
    Returns the heads of the naming contexts of the domain and forest, from the RootDSE.

    .DESCRIPTION
    Returns Domain, Configuration and Schema, the naming contexts named by the RootDSE that
    Maester read; Held, those three followed by the DNS partitions that the domain controller
    lists in its namingContexts; and NotHeld, the DNS partitions it does not list. The DNS
    partitions are DomainDnsZones of the domain and ForestDnsZones of the forest. One in NotHeld
    is held by other domain controllers, or does not exist: a check that needs it names it as not
    assessed. Throws when the RootDSE is missing or does not name the domain, configuration or
    schema naming context, so a caller never searches an empty base.

    .PARAMETER RootDse
    The RootDSE property of the state returned by Get-MtADDomainState.

    .EXAMPLE
    Get-MtAnssiAdNamingContextHead -RootDse $adState.RootDSE

    Returns, for example, DC=contoso,DC=com in Domain and the partitions to search in Held.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $RootDse
    )

    $head = @([string]$RootDse.DefaultNamingContext, [string]$RootDse.ConfigurationNamingContext,
        [string]$RootDse.SchemaNamingContext)
    if (@($head | Where-Object { $_ }).Count -ne 3) {
        throw 'The RootDSE does not name the domain, configuration and schema naming contexts.'
    }
    $dns = @("DC=DomainDnsZones,$($RootDse.DefaultNamingContext)",
        "DC=ForestDnsZones,$($RootDse.RootDomainNamingContext)".TrimEnd(','))
    $held, $notHeld = $dns.Where({ $RootDse.NamingContexts -contains $_ }, 'Split')
    return [PSCustomObject]@{
        Domain        = $head[0]
        Configuration = $head[1]
        Schema        = $head[2]
        Held          = [string[]]@($head + $held)
        NotHeld       = [string[]]@($notHeld)
    }
}
