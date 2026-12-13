function Read-MtAnssiAdPrivilegedMember {
    <#
    .SYNOPSIS
    Reads the members of the groups and fills the result of Get-MtAnssiAdPrivilegedAccount.

    .DESCRIPTION
    Reads the members of the groups and the primary groups of the users
    (Read-MtAnssiAdGroupMemberMap), builds the index and finds the privileged accounts
    (Complete-MtAnssiAdPrivilegedAccount). Sets Reason when the read fails.

    .PARAMETER Result
    The result object of Get-MtAnssiAdPrivilegedAccount.

    .PARAMETER State
    The state returned by Get-MtADDomainState, whose categories are there.

    .EXAMPLE
    Read-MtAnssiAdPrivilegedMember -Result $result -State $adState

    Returns the same object, filled.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $Result,
        [Parameter(Mandatory)] [object] $State
    )

    $context = Get-MtAnssiAdReadContext -State $State
    try {
        $map = Read-MtAnssiAdGroupMemberMap -State $State
    } catch {
        $Result.Reason = Format-MtAnssiAdReadFailure -ErrorRecord $_ `
            -Subject 'The members of the groups and the primary groups of the users' `
            -SafeIdentity $context.SafeIdentity
        return $Result
    }

    $Result.DomainSid = [string]$State.Domain.DomainSID.Value
    $Result.Index = Get-MtAnssiAdDirectoryIndex -User $State.Users -Computer $State.Computers `
        -Group $State.Groups -PrimaryGroup $map.PrimaryGroup -DomainSid $Result.DomainSid
    $Result.MemberMap = $map.Member
    $Result.NoMember = $map.NoMember
    $Result.HiddenCount = $map.HiddenCount
    $Result.PrimaryGroup = $map.PrimaryGroup
    $Result.KeyAdmin = $map.KeyAdmin
    $Result.ReadNote = Format-MtAnssiAdReadNote -Context $context `
        -Subject 'The members of the groups and the primary groups of the users'
    return Complete-MtAnssiAdPrivilegedAccount -Result $Result -State $State
}
