function Get-MtAnssiAdPrimaryGroupScope {
    <#
    .SYNOPSIS
    Assesses the primary group of the computer and user accounts for ANSSI-AD-031 and 061, and
    describes what was assessed.

    .DESCRIPTION
    The computers come from Maester's collection (the Computers category of the state). Maester
    does not collect the primaryGroupID of users, so the users are read by the pack itself with
    Get-MtAnssiAdDirectUser. Both are assessed against the default of their type.

    Returns:
    - Assessment: every account, from Get-MtAnssiAdPrimaryGroupAssessment and
      Get-MtAnssiAdUserPrimaryGroupAssessment.
    - Accounts: what was assessed, for the result, such as '120 accounts (20 computer, 100 user)',
      or '20 computer accounts' when the users were not read.
    - Detail: the number of accounts that could not be assessed, if any, then how the users were
      read or why they were not assessed.
    - Complete: true only when the users were read and every account was assessed. A test must not
      pass when it is false.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Computers category.

    .EXAMPLE
    $scope = Get-MtAnssiAdPrimaryGroupScope -State $adState

    Returns the assessment of every account and the sentences for the test result.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $State
    )

    $read = Get-MtAnssiAdDirectUser -State $State
    $computers = @(Get-MtAnssiAdPrimaryGroupAssessment -Computer $State.Computers)
    $users = @(Get-MtAnssiAdUserPrimaryGroupAssessment -User $read.User)
    $assessment = $computers + $users
    $unassessed = @($assessment.Where({ -not $_.Assessed })).Count

    $accounts = "$($computers.Count) computer accounts"
    if ($null -ne $read.User) {
        $accounts = "$($assessment.Count) accounts ($($computers.Count) computer, " +
        "$($users.Count) user)"
    }
    $detail = $read.Note
    if ($unassessed -gt 0) {
        $detail = "$unassessed of $($assessment.Count) accounts could not be assessed: their " +
        "primaryGroupID or their userAccountControl attribute was not read. $detail"
    }

    return [pscustomobject]@{
        Assessment = $assessment
        Accounts   = $accounts
        Detail     = $detail
        Complete   = $unassessed -eq 0 -and $null -ne $read.User
    }
}
