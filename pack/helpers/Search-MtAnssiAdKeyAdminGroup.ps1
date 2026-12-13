function Search-MtAnssiAdKeyAdminGroup {
    <#
    .SYNOPSIS
    Looks for Key Admins and Enterprise Key Admins by their SID when Maester did not return them.

    .DESCRIPTION
    These two privileged groups do not exist in older domains, so their absence means nothing. A
    group that hides its objectClass looks absent as well: no search by class finds it (MS-ADTS
    3.1.1.4.3). This searches by objectSid alone, only for those of the two that are not among the
    groups. Returns DistinguishedName and Sid of each one found. A group that hides its SID as
    well is not found; only an administrator of the domain can change its permissions.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Domain and Groups categories.

    .EXAMPLE
    Search-MtAnssiAdKeyAdminGroup -State $adState

    Returns nothing in a domain where Maester returned both, or that has none.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $State
    )

    $domainSid = [string]$State.Domain.DomainSID.Value
    if (-not $domainSid) { return }
    $known = @($State.Groups | ForEach-Object { [string]$_.Sid.Value })
    $absent = @("$domainSid-526", "$domainSid-527" | Where-Object { $_ -notin $known })
    if ($absent.Count -eq 0) { return }
    $term = $absent | ForEach-Object { "(objectSid=$(ConvertTo-MtAnssiAdSidFilter -Sid $_))" }
    foreach ($row in Search-MtAnssiAdLdap -Evidence $State.ProtocolEvidence `
            -Filter "(|$(-join $term))" -Attribute @() -BinaryAttribute 'objectSid') {
        $sid = ConvertFrom-MtAnssiAdSidValue -Value @($row.Attribute['objectSid'])[0]
        if ($sid -in $absent) {
            [pscustomobject]@{ DistinguishedName = [string]$row.DistinguishedName; Sid = $sid }
        }
    }
}
