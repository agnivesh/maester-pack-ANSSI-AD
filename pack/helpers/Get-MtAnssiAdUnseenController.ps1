function Get-MtAnssiAdUnseenController {
    <#
    .SYNOPSIS
    Lists the domain controllers that the sites show but whose computer account was not returned.

    .DESCRIPTION
    The sites of the Configuration partition hold an entry for each domain controller of the
    forest, which names its computer account (serverReference). When the account is hidden from
    the identity that read, only this entry shows that the domain controller exists: a check that
    goes through the accounts would leave it out without a word.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Computers and DomainControllers
    categories.

    .PARAMETER DomainDn
    The distinguished name of the domain root. Domain controllers of other domains are left out.

    .PARAMETER WritableOnly
    Leave out the read-only domain controllers, which are not members of a privileged group.

    .EXAMPLE
    Get-MtAnssiAdUnseenController -State $adState -DomainDn 'DC=contoso,DC=com'

    Returns the distinguished names of these computer accounts.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [object] $State,

        [Parameter(Mandatory)]
        [string] $DomainDn,

        [switch] $WritableOnly
    )

    $seen = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    $found = Get-MtAnssiAdDomainController -Computer $State.Computers `
        -DomainController $State.DomainControllers
    foreach ($item in $found) { $null = $seen.Add([string]$item.DistinguishedName) }
    foreach ($entry in $State.DomainControllers) {
        if ($WritableOnly -and $entry.IsReadOnly -eq $true) { continue }
        $dn = [string]$entry.ServerReference
        $isHere = Test-MtAnssiAdDnInDomain -DistinguishedName $dn -DomainDn $DomainDn
        if ($isHere -and $seen.Add($dn)) { $dn }
    }
}
