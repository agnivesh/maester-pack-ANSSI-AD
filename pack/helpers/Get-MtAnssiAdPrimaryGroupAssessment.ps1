function Get-MtAnssiAdPrimaryGroupAssessment {
    <#
    .SYNOPSIS
    Compares the primary group of computer accounts with the default of their type.

    .DESCRIPTION
    Returns one object for each computer account, with the default values for its type, whether
    it could be assessed, and whether it deviates from the default.

    Defaults: computer accounts 515 (Domain Computers), writable domain controllers 516 (Domain
    Controllers), read-only domain controllers 521 (Read-only Domain Controllers). The type comes
    from userAccountControl only: PARTIAL_SECRETS_ACCOUNT (0x04000000) makes a read-only domain
    controller, SERVER_TRUST_ACCOUNT (0x2000) a writable one. The primary group cannot give the
    type, since it is the value under test.

    An account is returned with Assessed false and IsDeviation $null when its primary group ID was
    not read, or when its userAccountControl was not read (see
    ConvertTo-MtAnssiAdUserAccountControl) and its primary group is one of the three defaults. An
    account of unknown type with any other primary group deviates whatever its type, so it is
    assessed and gets the type Unknown.

    User accounts are assessed by Get-MtAnssiAdUserPrimaryGroupAssessment.

    .PARAMETER Computer
    The computer accounts, as collected for the Computers category.

    .PARAMETER UnknownDefault
    The primary groups that can be right for an account of unknown type. The default is that of
    the computers; for accounts that may also be users, add 513 and 514.

    .EXAMPLE
    Get-MtAnssiAdPrimaryGroupAssessment -Computer $computers | Where-Object IsDeviation

    Returns the computer accounts whose primary group is not the default of their type.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Computer,

        [int[]] $UnknownDefault = @(515, 516, 521)
    )

    $expectedByType = [ordered]@{
        Computer                 = @(515)
        DomainController         = @(516)
        ReadOnlyDomainController = @(521)
        Unknown                  = $UnknownDefault
    }

    $assessed = [System.Collections.Generic.List[object]]::new()
    foreach ($item in $Computer) {
        if ($null -eq $item) { continue }

        $flags = ConvertTo-MtAnssiAdUserAccountControl -Value $item.UserAccountControl
        $type = if ($null -eq $flags) { 'Unknown' }
        elseif (($flags -band 0x04000000) -ne 0) { 'ReadOnlyDomainController' }
        elseif (($flags -band 0x2000) -ne 0) { 'DomainController' }
        else { 'Computer' }
        $expected = $expectedByType[$type]

        $groupId = 0
        $isDeviation = $null
        if ([int]::TryParse([string]$item.PrimaryGroupId, [ref]$groupId)) {
            $isDeviation = $expected -notcontains $groupId
        } else {
            $groupId = $null
        }
        # An unknown type with a default group could be right or wrong: it is not assessed.
        if ("${type}:$isDeviation" -eq 'Unknown:False') { $isDeviation = $null }

        $assessed.Add([PSCustomObject]@{
                DistinguishedName = $item.DistinguishedName
                Name              = $item.Name
                Type              = $type
                Enabled           = $item.Enabled
                PrimaryGroupId    = $groupId
                Expected          = ($expected -join ' or ')
                IsDeviation       = $isDeviation
                Assessed          = $null -ne $isDeviation
            })
    }

    return $assessed.ToArray()
}
