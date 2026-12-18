function Resolve-MtAnssiAdMemberOrigin {
    <#
    .SYNOPSIS
    Sets the origin of a member of a privileged group from its SID.

    .DESCRIPTION
    Sets Origin (Foreign, Forest, Domain or Unknown), Default and Reason on the member and returns
    it. See Get-MtAnssiAdOutsideMember for the meaning of each origin.

    .PARAMETER Member
    An object with Sid and Origin, Default and Reason properties.

    .PARAMETER ForestSid
    The result of Get-MtAnssiAdForestDomainSid.

    .PARAMETER OwnSid
    The SID of the scanned domain.

    .PARAMETER RootSid
    The SID of the forest root when the scanned domain is a child domain, empty otherwise.

    .EXAMPLE
    Resolve-MtAnssiAdMemberOrigin -Member $member -ForestSid $forest -OwnSid $own -RootSid ''

    Returns the member with its origin.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $Member,
        [Parameter(Mandatory)] [object] $ForestSid,
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $OwnSid,
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $RootSid
    )

    $sid = [string]$Member.Sid
    $domain = [regex]::Match($sid, '^(S-1-5-21-\d+-\d+-\d+)-\d+$').Groups[1].Value
    if (-not $sid) {
        $Member.Reason = 'the SID of the member was not read'
    } elseif (-not $domain) {
        $Member.Reason = 'its SID is not a domain SID, so its origin cannot be settled'
    } elseif ($domain -eq $OwnSid) {
        $Member.Origin = 'Domain'
    } elseif ($domain -in $ForestSid.Sid) {
        $Member.Origin = 'Forest'
        $Member.Default = [bool]$RootSid -and $sid -eq "$RootSid-519"
    } elseif ($ForestSid.Reason) {
        $Member.Reason = 'the domains of the forest could not be read'
    } else {
        $Member.Origin = 'Foreign'
    }
    return $Member
}
