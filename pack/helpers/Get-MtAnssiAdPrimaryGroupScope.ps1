function Get-MtAnssiAdPrimaryGroupScope {
    <#
    .SYNOPSIS
    Assesses the primary group of the computer and user accounts for ANSSI-AD-031 and 061, and
    describes what was assessed.

    .DESCRIPTION
    The computers come from Maester's collection (the Computers category of the state). Maester
    does not collect the primaryGroupID of users, so the users are read by the pack itself with
    Get-MtAnssiAdDirectUser. Both are assessed against the default of their type. That read also
    finds accounts that hide their class; those that Maester did not return are assessed too
    (Get-MtAnssiAdUncollectedPrimaryGroup).

    Returns:
    - Assessment: every account, from Get-MtAnssiAdPrimaryGroupAssessment and
      Get-MtAnssiAdUserPrimaryGroupAssessment.
    - Accounts: what was assessed, for the result, such as '120 accounts (20 computer, 100 user)',
      or '20 computer accounts' when the users were not read.
    - Detail: the number and the names of the accounts that could not be assessed, if any, the
      gap of List Object mode, then how the users were read or why they were not assessed.
    - Limit: what the read cannot show, for a passing result.
    - Complete: true only when the users were read, every account was assessed and List Object
      mode is known to be off. A test must not pass when it is false.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Computers and Configuration
    categories.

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
    $users = @(Get-MtAnssiAdUserPrimaryGroupAssessment -User $read.User)
    $uncollected = @(Get-MtAnssiAdUncollectedPrimaryGroup -Account $read.Other `
            -Collected $State.Computers)
    $untyped = @($uncollected.Where({ $_.Untyped }) | ForEach-Object { $_.Assessment })
    $computers = @(Get-MtAnssiAdPrimaryGroupAssessment -Computer $State.Computers) +
    @($uncollected.Where({ -not $_.Untyped }) | ForEach-Object { $_.Assessment })
    $assessment = $computers + $users + $untyped
    $unassessed = @($assessment.Where({ -not $_.Assessed }))

    $accounts = "$($computers.Count) computer accounts"
    if ($assessment.Count -gt $computers.Count) {
        $unknown = if ($untyped.Count -gt 0) { ", $($untyped.Count) of unknown type" } else { '' }
        $accounts = "$($assessment.Count) accounts ($($computers.Count) computer, " +
        "$($users.Count) user$unknown)"
    }
    $listObject = Get-MtAnssiAdListObjectGap -State $State
    $gap = ''
    if ($unassessed.Count -gt 0) {
        $gap = "$($unassessed.Count) of $($assessment.Count) accounts could not be assessed " +
        "($(Format-MtAnssiAdObjectName -InputObject $unassessed)): their primaryGroupID, or the " +
        'userAccountControl or class that gives the expected value, was not read.'
    }
    $limit = 'An account that hides its class and also its primary group or its account type ' +
    "from the identity can go unnoticed. $(Get-MtAnssiAdListContentsLimit) $($listObject.Note)"

    return [pscustomobject]@{
        Assessment = $assessment
        Accounts   = $accounts
        Detail     = @($gap, $listObject.Gap, $read.Note).Where({ $_ }) -join ' '
        Limit      = $limit.Trim()
        Complete   = -not $gap -and -not $listObject.Gap -and $null -ne $read.User
    }
}
