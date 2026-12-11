function Get-MtAnssiAdDomainSid {
    <#
    .SYNOPSIS
    Returns the SID of the domain from the domain object that Maester collected.

    .DESCRIPTION
    The SIDs of the groups that Windows creates in every domain, such as the Allowed RODC
    Password Replication Group (RID 571), are the domain SID followed by a fixed RID. Their names
    are translated in localized installations, so the checks find them by SID.

    Maester returns the domain SID as a SecurityIdentifier on Windows, as an object with a Value
    property elsewhere, and as the raw bytes when it could not decode them. Each form is read.

    Returns the SID as text, such as S-1-5-21-1-2-3, or $null when there is no domain or its SID
    is missing or is not a domain SID (S-1-5-21 followed by three numbers).

    .PARAMETER Domain
    The Domain property of the state returned by Get-MtADDomainState.

    .EXAMPLE
    $domainSid = Get-MtAnssiAdDomainSid -Domain $adState.Domain

    Returns S-1-5-21-3623811015-3361044348-30300820 for that domain.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $Domain
    )

    $value = $Domain.DomainSID
    if ($value -is [byte[]]) {
        $text = ConvertFrom-MtAnssiAdSidByte -Byte $value
    } elseif ($null -ne $value -and $null -ne $value.PSObject.Properties['Value']) {
        $text = [string]$value.Value
    } else {
        $text = [string]$value
    }

    if ($text -cmatch '^S-1-5-21-\d{1,10}-\d{1,10}-\d{1,10}$') { return $text }
    Write-Verbose "The domain SID '$text' is not a domain SID."
    return $null
}
