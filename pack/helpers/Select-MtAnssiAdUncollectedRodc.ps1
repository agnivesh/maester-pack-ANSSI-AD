function Select-MtAnssiAdUncollectedRodc {
    <#
    .SYNOPSIS
    Keeps the read-only domain controllers that only the pack's search returned.

    .DESCRIPTION
    The search also returns a computer whose primary group is 521, which an administrator can set
    on a writable domain controller. The type of each row therefore comes from
    Get-MtAnssiAdDomainControllerType, as for the computers Maester collected, and a row it
    types Writable is left out. A row whose flags were not read is kept: it could be a read-only
    domain controller. Returns DistinguishedName and Computer, whose Name is the account name, or
    the distinguished name when the account name was not read.

    .PARAMETER Row
    The rows of Search-MtAnssiAdRodc with sAMAccountName, userAccountControl and primaryGroupID.

    .PARAMETER Known
    The distinguished names of the read-only domain controllers that Maester returned.

    .EXAMPLE
    Select-MtAnssiAdUncollectedRodc -Row $rows -Known $known.DistinguishedName

    Returns the read-only domain controllers to add.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Row,

        [AllowNull()] [AllowEmptyCollection()]
        [string[]] $Known
    )

    $seen = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@($Known), [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($item in $Row) {
        $dn = [string]$item.DistinguishedName
        if ($seen.Contains($dn)) { continue }
        $type = Get-MtAnssiAdDomainControllerType -Entry $null -Computer ([pscustomobject]@{
                UserAccountControl = @($item.Attribute['userAccountControl'])[0]
                PrimaryGroupId     = @($item.Attribute['primaryGroupID'])[0]
            })
        if ($type -eq 'Writable') { continue }

        $name = [string]@($item.Attribute['sAMAccountName'])[0]
        if (-not $name) { $name = $dn }
        [pscustomobject]@{
            DistinguishedName = $dn
            Computer          = [pscustomobject]@{ Name = $name }
        }
    }
}
