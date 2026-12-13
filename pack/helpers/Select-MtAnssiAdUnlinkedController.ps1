function Select-MtAnssiAdUnlinkedController {
    <#
    .SYNOPSIS
    Returns the domain controller entries of the sites that name no computer account.

    .DESCRIPTION
    Not even the domain of such a domain controller is known, so it may be a read-only one of the
    domain that is checked. Returns the entries in the form of Select-MtAnssiAdUncollectedRodc,
    with the distinguished name of the entry as the name.

    .PARAMETER DomainController
    The domain controller entries, as collected for the DomainControllers category.

    .EXAMPLE
    Select-MtAnssiAdUnlinkedController -DomainController $adState.DomainControllers

    Returns the entries without serverReference.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $DomainController
    )

    foreach ($entry in $DomainController | Where-Object { -not $_.ServerReference }) {
        $dn = [string]$entry.DistinguishedName
        [pscustomobject]@{
            DistinguishedName = $dn
            Computer          = [pscustomobject]@{ Name = $dn }
        }
    }
}
