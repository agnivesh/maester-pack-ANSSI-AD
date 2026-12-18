function Add-MtAnssiAdPrivilegedTarget {
    <#
    .SYNOPSIS
    Extends the delegations of Get-MtAnssiAdDcDelegation to the services of every privileged
    account.

    .DESCRIPTION
    Returns the result unchanged without Privileged. Otherwise sets Account to the accounts that
    delegate to a domain controller, to krbtgt or to a service of a privileged account, and adds
    TargetGap: why other targets may be privileged too (Format-MtAnssiAdPrivilegedTargetGap),
    empty when the list of privileged accounts is complete or no account has a delegation. The
    gap, and EmptyNote of Privileged when an account has a delegation, are also put before
    ReadNote, and so is RootNote in a child domain. A check that finds nothing
    must not pass with a TargetGap.

    .PARAMETER Result
    The result object of Get-MtAnssiAdDcDelegation.

    .PARAMETER Row
    The rows of the accounts with msDS-AllowedToDelegateTo.

    .PARAMETER Controller
    The domain controllers, as returned by Get-MtAnssiAdDomainController.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount, or $null.

    .PARAMETER ForeignHost
    The host names of the domain controllers without a computer account in this domain, as Host of
    Get-MtAnssiAdForeignController.

    .EXAMPLE
    Add-MtAnssiAdPrivilegedTarget -Result $result -Row $rows -Controller $controllers `
        -Privileged $privileged

    Returns the result, extended.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $Result,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Row,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Controller,
        [AllowNull()] [object] $Privileged,
        [hashtable] $ForeignHost = @{}
    )

    if ($null -eq $Privileged) { return $Result }
    $Result.Account = @(Get-MtAnssiAdPrivilegedDelegation -Row $Row -Controller $Controller `
            -PrivilegedAccount $Privileged.Account -ForeignHost $ForeignHost)
    $gap = Format-MtAnssiAdPrivilegedTargetGap -Privileged $Privileged `
        -DelegationCount @($Row).Count
    if ($gap) { $Result.ReadNote = "$gap $($Result.ReadNote)" }
    if (@($Row).Count -gt 0) { $Result.ReadNote = "$($Privileged.EmptyNote)$($Result.ReadNote)" }
    # A reason why the accounts are not known names the root already.
    if (-not $gap.Contains($Privileged.RootNote)) {
        $Result.ReadNote = "$($Privileged.RootNote)$($Result.ReadNote)"
    }
    $Result.ReadNote = "$($Result.ReadNote) $($Privileged.SearchNote)".Trim()
    return $Result | Add-Member -NotePropertyName TargetGap -NotePropertyValue $gap -PassThru
}
