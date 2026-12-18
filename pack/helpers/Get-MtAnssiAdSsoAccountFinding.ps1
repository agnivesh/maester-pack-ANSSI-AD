function Get-MtAnssiAdSsoAccountFinding {
    <#
    .SYNOPSIS
    Judges each account of Entra seamless single sign-on: password age, delegation, encryption.

    .DESCRIPTION
    Joins Get-MtAnssiAdSsoPasswordFinding, Get-MtAnssiAdSsoDelegationFinding and
    Get-MtAnssiAdSsoEncryptionFinding for every row. Returns one object per account with Name,
    DistinguishedName, AgeDays, Finding, Note and Unassessed (lists of sentences) and Severity:
    Medium when the only finding is a password from 31 to 90 days old, High for any other
    finding (a password never set or over 90 days old, delegation, no AES type), empty without
    a finding.

    .PARAMETER Row
    The rows of Read-MtAnssiAdSsoAccount.

    .PARAMETER Now
    The time of the domain controller, in UTC.

    .EXAMPLE
    Get-MtAnssiAdSsoAccountFinding -Row $read.Account -Now $clock.Time
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Row,

        [Parameter(Mandatory)]
        [datetime] $Now
    )

    $accounts = foreach ($item in $Row) {
        $password = Get-MtAnssiAdSsoPasswordFinding -Attribute $item.Attribute -Now $Now
        $delegation = Get-MtAnssiAdSsoDelegationFinding -Attribute $item.Attribute
        $encryption = Get-MtAnssiAdSsoEncryptionFinding -Attribute $item.Attribute
        $finding = @($password.Finding) + @($delegation.Finding) + @($encryption.Finding)
        $severity = ''
        if ($finding.Count -gt 0) {
            $severity = if ($password.Severe -or @($delegation.Finding).Count -gt 0 -or
                @($encryption.Finding).Count -gt 0) { 'High' } else { 'Medium' }
        }
        [pscustomobject]@{
            Name              = [string]@($item.Attribute['sAMAccountName'])[0]
            DistinguishedName = [string]$item.DistinguishedName
            AgeDays           = $password.AgeDays
            Finding           = $finding
            Severity          = $severity
            Note              = @($encryption.Note)
            Unassessed        = @($password.Unassessed) + @($delegation.Unassessed) +
            @($encryption.Unassessed)
        }
    }
    return @($accounts)
}
