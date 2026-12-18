function Get-MtAnssiAdSsoPasswordFinding {
    <#
    .SYNOPSIS
    Judges the password age of the account of Entra seamless single sign-on.

    .DESCRIPTION
    Microsoft asks for the Kerberos decryption key of the account to be rolled over at least
    every 30 days. A password older than 30 whole days, or never set, is a finding. A pwdLastSet
    that was not read is not assessed (a value of 0 is never set, not new). Returns Finding,
    Unassessed (lists of sentences), AgeDays (the whole days, or $null when unknown) and Severe,
    true when the password was never set or is older than 90 days, the limit of the Defender for
    Identity assessment.

    .PARAMETER Attribute
    The attribute table of a row of Read-MtAnssiAdSsoAccount.

    .PARAMETER Now
    The time of the domain controller, in UTC.

    .EXAMPLE
    Get-MtAnssiAdSsoPasswordFinding -Attribute $row.Attribute -Now $clock.Time
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [System.Collections.IDictionary] $Attribute,

        [Parameter(Mandatory)]
        [datetime] $Now
    )

    $result = [pscustomobject]@{ Finding = @(); Unassessed = @(); AgeDays = $null; Severe = $false }
    $changed = ConvertFrom-MtAnssiAdFileTime -Value @($Attribute['pwdLastSet'])
    if (-not $changed.Read) {
        $result.Unassessed = @('pwdLastSet was not read')
    } elseif ($null -eq $changed.Date) {
        $result.Finding = @('the password was never set')
        $result.Severe = $true
    } else {
        $result.AgeDays = [int][math]::Floor(($Now - $changed.Date).TotalDays)
        $result.Severe = $result.AgeDays -gt 90
        if ($result.AgeDays -gt 30) {
            $result.Finding = @("the password was changed $($result.AgeDays) days ago; Microsoft " +
                'asks for a change at least every 30 days')
        }
    }
    return $result
}
