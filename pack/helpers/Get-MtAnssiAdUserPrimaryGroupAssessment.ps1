function Get-MtAnssiAdUserPrimaryGroupAssessment {
    <#
    .SYNOPSIS
    Compares the primary group of user accounts with the default for users.

    .DESCRIPTION
    Returns one object for each user account, in the shape of Get-MtAnssiAdPrimaryGroupAssessment:
    Type User, the expected values, whether it could be assessed, and whether it deviates.

    Defaults: 513 (Domain Users) for every user, and 514 (Domain Guests), the default of the
    built-in Guest account. Any user with 514 passes: the search does not read objectSid, so it
    cannot tell the Guest account (RID 501) from the others. The enabled state comes from the
    ACCOUNTDISABLE flag (0x2) of userAccountControl.

    A user is returned with Assessed false and IsDeviation $null only when its primary group ID
    was not read: that value is never guessed. Every row of the search is a user, so the expected
    group does not depend on userAccountControl; when that value was not read (see
    ConvertTo-MtAnssiAdUserAccountControl) the user is still assessed and Enabled is $null.

    .PARAMETER User
    The user rows returned by Get-MtAnssiAdDirectUser.

    .EXAMPLE
    Get-MtAnssiAdUserPrimaryGroupAssessment -User $read.User | Where-Object IsDeviation

    Returns the user accounts whose primary group is neither 513 nor 514.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $User
    )

    $expected = @(513, 514)
    $assessed = [System.Collections.Generic.List[object]]::new()
    foreach ($item in $User) {
        if ($null -eq $item) { continue }

        $flags = ConvertTo-MtAnssiAdUserAccountControl -Value $item.UserAccountControl
        $groupId = 0
        if (-not [int]::TryParse([string]$item.PrimaryGroupId, [ref]$groupId)) { $groupId = $null }
        $enabled = if ($null -eq $flags) { $null } else { ($flags -band 0x2) -eq 0 }
        $isDeviation = $null
        if ($null -ne $groupId) {
            $isDeviation = $expected -notcontains $groupId
        }

        $assessed.Add([PSCustomObject]@{
                DistinguishedName = $item.DistinguishedName
                Name              = $item.Name
                Type              = 'User'
                Enabled           = $enabled
                PrimaryGroupId    = $groupId
                Expected          = ($expected -join ' or ')
                IsDeviation       = $isDeviation
                Assessed          = $null -ne $isDeviation
            })
    }

    return $assessed.ToArray()
}
