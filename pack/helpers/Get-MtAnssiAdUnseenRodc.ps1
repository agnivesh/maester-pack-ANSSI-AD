function Get-MtAnssiAdUnseenRodc {
    <#
    .SYNOPSIS
    Lists the domain controllers that may be read-only, but whose account does not tell.

    .DESCRIPTION
    The sites of the Configuration partition hold an entry for each domain controller, which
    names its computer account. Maester reads whether the entry is read-only from that account
    and reports false when it cannot read it. So an entry proves nothing about the type when
    neither Maester nor the pack's own search returned the account, or Maester returned it
    without userAccountControl: the domain controller may be a read-only one (RODC), whatever
    IsReadOnly says. Returns these domain controllers in the form of
    Select-MtAnssiAdUncollectedRodc, with the distinguished name as the name. The entries of
    other domains are left out.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Computers and DomainControllers
    categories.

    .PARAMETER Known
    The distinguished names of the RODCs that Maester returned and of the accounts that the
    pack's own search returned.

    .EXAMPLE
    Get-MtAnssiAdUnseenRodc -State $adState -Known $known

    Returns the domain controllers that may be read-only.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $State,

        [AllowNull()] [AllowEmptyCollection()]
        [string[]] $Known
    )

    $seen = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@($Known), [System.StringComparer]::OrdinalIgnoreCase)
    $hidden = @(Get-MtAnssiAdUnseenController -State $State `
            -DomainDn ([string]$State.ProtocolEvidence.DefaultNamingContext))
    $unread = @(Get-MtAnssiAdDomainController -Computer $State.Computers `
            -DomainController $State.DomainControllers | Where-Object {
            $null -eq (ConvertTo-MtAnssiAdUserAccountControl `
                    -Value $_.Computer.UserAccountControl)
        } | ForEach-Object { [string]$_.DistinguishedName })
    foreach ($dn in $hidden + $unread) {
        if (-not $seen.Add($dn)) { continue }
        [pscustomobject]@{
            DistinguishedName = $dn
            Computer          = [pscustomobject]@{ Name = $dn }
        }
    }
}
