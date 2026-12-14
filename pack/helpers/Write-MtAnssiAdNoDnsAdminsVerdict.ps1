function Write-MtAnssiAdNoDnsAdminsVerdict {
    <#
    .SYNOPSIS
    Writes the verdict on DnsAdmins when neither Maester nor the pack found a group of that name.

    .DESCRIPTION
    The DNS service creates both the group and the MicrosoftDNS container below CN=System. When
    the container is not found either, no Microsoft DNS service was set up in the domain and the
    test passes. When the container is there, the group must be too: it is hidden or was
    renamed, and the test is skipped, as it is when the container cannot be read, Gap is set or
    List Object mode can hide the group (Get-MtAnssiAdListObjectGap).

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Configuration category.

    .PARAMETER DomainDn
    The distinguished name of the domain root.

    .PARAMETER Gap
    Why the group could not be looked for (Get-MtAnssiAdDnsAdminsMember), or empty.

    .EXAMPLE
    return Write-MtAnssiAdNoDnsAdminsVerdict -State $adState -DomainDn $domainDn

    Writes the result and returns $true or $null.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [object] $State,

        [Parameter(Mandatory)]
        [string] $DomainDn,

        [AllowEmptyString()]
        [string] $Gap = ''
    )

    $read = Read-MtAnssiAdPermission -State $State -Subject 'The MicrosoftDNS container' `
        -DistinguishedName "CN=MicrosoftDNS,CN=System,$DomainDn"
    $reason = $read.Reason
    if (-not $reason -and $read.Object[0].Problem -notlike 'Not found*') {
        $reason = 'The group DnsAdmins was not found, although the DNS service has its ' +
        "container in the domain: the group is hidden or was renamed. $($read.Note)"
    }
    $reason = "$reason $Gap".Trim()
    $listObject = Get-MtAnssiAdListObjectGap -State $State
    if (-not $reason) { $reason = $listObject.Gap }
    if ($reason) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $reason
        return $null
    }
    Add-MtTestResultDetail -Severity (Get-MtAnssiAdSeverity -Grade 1) -Result (
        'The domain has no group named DnsAdmins, and no MicrosoftDNS container of the DNS ' +
        'service was found, so it has no Microsoft DNS service, unless both are hidden from ' +
        "the identity that read. $($read.Note) $($listObject.Note)".Trim())
    return $true
}
