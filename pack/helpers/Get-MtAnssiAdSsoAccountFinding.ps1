function Get-MtAnssiAdSsoAccountFinding {
    <#
    .SYNOPSIS
    Judges each account of Entra seamless single sign-on: password age, delegation, encryption.

    .DESCRIPTION
    Joins Get-MtAnssiAdSsoPasswordFinding, Get-MtAnssiAdSsoDelegationFinding and
    Get-MtAnssiAdSsoEncryptionFinding for every row. Returns one object per account with Name,
    DistinguishedName, AgeDays, Finding, Note and Unassessed (lists of sentences).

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
        [pscustomobject]@{
            Name              = [string]@($item.Attribute['sAMAccountName'])[0]
            DistinguishedName = [string]$item.DistinguishedName
            AgeDays           = $password.AgeDays
            Finding           = @($password.Finding) + @($delegation.Finding) +
            @($encryption.Finding)
            Note              = @($encryption.Note)
            Unassessed        = @($password.Unassessed) + @($delegation.Unassessed) +
            @($encryption.Unassessed)
        }
    }
    return @($accounts)
}
