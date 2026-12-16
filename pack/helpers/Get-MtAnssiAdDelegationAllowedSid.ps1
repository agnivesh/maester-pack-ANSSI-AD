function Get-MtAnssiAdDelegationAllowedSid {
    <#
    .SYNOPSIS
    Returns the effective allowed trustee SIDs from the ordered entries of a DACL.

    .DESCRIPTION
    Walks the non-inherit-only entries of a security descriptor DACL in order. Tracks earlier
    Deny entries and excludes any Allow entry whose trustee and access mask are cancelled by an
    earlier Deny entry (Get-MtAnssiAdCancellingDeny). Returns Sid (each effective allowed SID
    once, first-seen order) and Unsettled. An Allow entry is unsettled, and not listed in Sid,
    when an earlier Deny entry covering the control-access right names a trustee outside the
    deny scope Get-MtAnssiAdCancellingDeny considers (the trustee itself and Everyone and
    Authenticated Users where they hold): such a Deny may name a group the trustee belongs to,
    whose SID an access check compares from the requester's token (Microsoft, "How AccessCheck
    Works"), and this helper has no membership data to settle it.

    .PARAMETER Ace
    The DACL entries returned by Get-MtAnssiAdSecurityDescriptorAce.

    .EXAMPLE
    Get-MtAnssiAdDelegationAllowedSid -Ace $aces

    Returns the effective allowed SIDs and whether any Allow entry could not be settled.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Ace
    )

    $deny = [System.Collections.Generic.List[object]]::new()
    $sids = [System.Collections.Generic.List[string]]::new()
    $unsettled = $false

    foreach ($entry in @($Ace | Where-Object { -not $_.InheritOnly })) {
        if ($entry.Type -eq 'Deny') {
            $deny.Add($entry)
            continue
        }
        if ($entry.Type -ne 'Allow' -or -not $entry.Sid -or
            ($entry.Mask -band 0x10000100) -eq 0 -or $entry.ObjectType) { continue }
        if (Get-MtAnssiAdCancellingDeny -Ace $entry -Deny $deny -Bit 0x100) { continue }
        $scope = @(Get-MtAnssiAdDenyScope -Sid $entry.Sid)
        $maybeGroupDeny = @($deny | Where-Object {
                ($_.Mask -band 0x100) -eq 0x100 -and -not $_.ObjectType -and
                $_.Sid -notin $scope })
        if ($maybeGroupDeny.Count -gt 0) {
            $unsettled = $true
            continue
        }
        $sids.Add([string]$entry.Sid)
    }
    return [pscustomobject]@{
        Sid       = [string[]]@($sids | Select-Object -Unique)
        Unsettled = $unsettled
    }
}
