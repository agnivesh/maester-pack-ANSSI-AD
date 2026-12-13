function Get-MtAnssiAdWalkRoot {
    <#
    .SYNOPSIS
    Returns the distinguished names of the groups whose members the privileged checks walk.

    .DESCRIPTION
    These are the privileged groups of ANSSI (Get-MtAnssiAdPrivilegedGroupSid) and Protected Users
    (RID 525), found by SID among the groups Maester collected, and DnsAdmins, which has no fixed
    RID and is found by its account name.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Domain and Groups categories.

    .EXAMPLE
    Get-MtAnssiAdWalkRoot -State $adState

    Returns the distinguished names.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)]
        [object] $State
    )

    $domainSid = [string]$State.Domain.DomainSID.Value
    if (-not $domainSid) { return [string[]]@() }
    $sids = @(Get-MtAnssiAdPrivilegedGroupSid -DomainSid $domainSid) + "$domainSid-525"
    $roots = foreach ($group in $State.Groups) {
        $isDnsAdmins = $group.SamAccountName -eq 'DnsAdmins'
        if ($isDnsAdmins -or [string]$group.Sid.Value -in $sids) {
            [string]$group.DistinguishedName
        }
    }
    return [string[]]@($roots)
}
