function Get-MtAnssiAdUnseenRodc {
    <#
    .SYNOPSIS
    Lists the read-only domain controllers that only the sites show.

    .DESCRIPTION
    The sites of the Configuration partition hold an entry for each domain controller, which
    names its computer account. When neither Maester nor the pack's own search returned the
    account of a read-only entry, the entry alone shows that the read-only domain controller
    (RODC) exists. Returns these RODCs in the form of Select-MtAnssiAdUncollectedRodc, with the
    distinguished name as the name. The entries of other domains are left out. An entry whose
    class Maester could not read looks writable (Get-MtAnssiAdDomainController) and is missed.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Computers and DomainControllers
    categories.

    .PARAMETER Known
    The distinguished names of the RODCs that Maester or the pack's own search returned.

    .EXAMPLE
    Get-MtAnssiAdUnseenRodc -State $adState -Known $rodcs.DistinguishedName

    Returns the RODCs whose account neither source returned.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $State,

        [AllowNull()] [AllowEmptyCollection()]
        [string[]] $Known
    )

    $readOnly = [pscustomobject]@{
        Computers         = $State.Computers
        DomainControllers = @($State.DomainControllers | Where-Object { $_.IsReadOnly -eq $true })
    }
    $unseen = Get-MtAnssiAdUnseenController -State $readOnly `
        -DomainDn ([string]$State.ProtocolEvidence.DefaultNamingContext)
    foreach ($dn in $unseen) {
        if ($dn -in $Known) { continue }
        [pscustomobject]@{
            DistinguishedName = $dn
            Computer          = [pscustomobject]@{ Name = $dn }
        }
    }
}
