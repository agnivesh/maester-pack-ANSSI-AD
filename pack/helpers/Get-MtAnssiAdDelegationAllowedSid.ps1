function Get-MtAnssiAdDelegationAllowedSid {
    <#
    .SYNOPSIS
    Returns the effective allowed trustee SIDs from the ordered entries of a DACL.

    .DESCRIPTION
    Walks the non-inherit-only entries of a security descriptor DACL in order. Tracks earlier
    Deny entries and excludes any Allow entry whose trustee and access mask are cancelled by an
    earlier Deny entry (Get-MtAnssiAdCancellingDeny). Returns each effective allowed SID once,
    preserving first-seen order.

    .PARAMETER Ace
    The DACL entries returned by Get-MtAnssiAdSecurityDescriptorAce.

    .EXAMPLE
    Get-MtAnssiAdDelegationAllowedSid -Ace $aces

    Returns the effective allowed SIDs.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Ace
    )

    $deny = [System.Collections.Generic.List[object]]::new()
    $sids = [System.Collections.Generic.List[string]]::new()

    foreach ($entry in @($Ace | Where-Object { -not $_.InheritOnly })) {
        if ($entry.Type -eq 'Deny') {
            $deny.Add($entry)
            continue
        }
        if ($entry.Type -ne 'Allow' -or -not $entry.Sid -or
            ($entry.Mask -band 0x30000100) -eq 0 -or $entry.ObjectType) { continue }
        if (-not (Get-MtAnssiAdCancellingDeny -Ace $entry -Deny $deny -Bit 0x100)) {
            $sids.Add([string]$entry.Sid)
        }
    }
    return [string[]]@($sids | Select-Object -Unique)
}
