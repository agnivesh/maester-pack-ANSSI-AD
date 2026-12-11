function Search-MtAnssiAdRodc {
    <#
    .SYNOPSIS
    Reads attributes of the read-only domain controller accounts with the pack's own search.

    .DESCRIPTION
    Runs one Search-MtAnssiAdLdap under the domain naming context, limited to the computer
    accounts with PARTIAL_SECRETS_ACCOUNT (0x4000000) in userAccountControl or the Read-only
    Domain Controllers primary group (521), and returns their rows. It throws when the search
    throws.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .PARAMETER Attribute
    The attributes to read, such as msDS-NeverRevealGroup.

    .EXAMPLE
    Search-MtAnssiAdRodc -Evidence $adState.ProtocolEvidence -Attribute 'msDS-NeverRevealGroup'

    Returns one row per read-only domain controller account.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $Evidence,

        [Parameter(Mandatory)]
        [string[]] $Attribute
    )

    $filter = '(&(objectCategory=computer)(|(userAccountControl:1.2.840.113556.1.4.803:=' +
    '67108864)(primaryGroupID=521)))'
    return @(Search-MtAnssiAdLdap -Evidence $Evidence -Filter $filter -Attribute $Attribute)
}
