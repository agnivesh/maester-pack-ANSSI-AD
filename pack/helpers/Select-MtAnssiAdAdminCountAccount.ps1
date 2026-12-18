function Select-MtAnssiAdAdminCountAccount {
    <#
    .SYNOPSIS
    Finds the accounts with adminCount 0, and those with adminCount 1 that are in no protected
    group.

    .DESCRIPTION
    Takes the accounts that have an adminCount (a search with the filter (adminCount=*)) and
    returns Finding and Unassessed, judging each one with Get-MtAnssiAdAdminCountStatus.

    Level 3 (ANSSI): every account with adminCount 0 is a finding, enabled or not, privileged or
    not.

    Level 1 (ANSSI): an enabled account with adminCount 1 is a finding unless it is in a protected
    group. These are not findings: an account of the privileged accounts of
    Get-MtAnssiAdPrivilegedAccount, the account of one of the other groups that AdminSDHolder
    protects (Cleared: Replicator and Read-only Domain Controllers), and the krbtgt account (RID
    502 of this domain, which AdminSDHolder protects without a group). A disabled account is not
    reported at level 1; the krbtgt accounts of read-only domain controllers are always disabled.

    A level 1 candidate is not assessed, and never a finding, when the privileged list may be
    incomplete, when ClearedUnread says the other protected groups were not read, or when its
    userAccountControl was not read. An adminCount that is missing or is not 0 or 1 is not
    assessed.

    .PARAMETER Row
    The rows of Search-MtAnssiAdLdap with adminCount, userAccountControl, sAMAccountName and
    objectClass.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount.

    .PARAMETER Cleared
    The distinguished names of the accounts that are in Replicator or Read-only Domain Controllers.

    .PARAMETER ClearedUnread
    True when Cleared could not be read.

    .EXAMPLE
    Select-MtAnssiAdAdminCountAccount -Row $rows -Privileged $privileged -Cleared @() `
        -ClearedUnread $false

    Returns Finding (Name, Type, Enabled, AdminCount, Level, DistinguishedName) and Unassessed.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Row,

        [Parameter(Mandatory)]
        [object] $Privileged,

        [AllowNull()] [AllowEmptyCollection()]
        [string[]] $Cleared,

        [Parameter(Mandatory)]
        [bool] $ClearedUnread
    )

    $protected = [string[]]@(@($Privileged.Account.DistinguishedName) + @($Cleared) |
            Where-Object { $_ })
    $context = [pscustomobject]@{
        Exempt    = [System.Collections.Generic.HashSet[string]]::new(
            $protected, [System.StringComparer]::OrdinalIgnoreCase)
        KrbtgtSid = "$($Privileged.DomainSid)-502"
        Index     = $Privileged.Index
        Doubt     = $ClearedUnread -or -not $Privileged.Complete
    }

    $levelOf = @{ Level1 = 1; Level3 = 3 }
    $finding = [System.Collections.Generic.List[object]]::new()
    $unassessed = 0
    foreach ($item in $Row) {
        $account = ConvertTo-MtAnssiAdAdminCountRow -Row $item
        $status = Get-MtAnssiAdAdminCountStatus -Account $account -Context $context
        if ($status -eq 'Unassessed') { $unassessed++ }
        if ($levelOf.ContainsKey($status)) {
            $account | Add-Member -NotePropertyName Level -NotePropertyValue $levelOf[$status]
            $finding.Add($account)
        }
    }
    return [pscustomobject]@{ Finding = $finding.ToArray(); Unassessed = $unassessed }
}
