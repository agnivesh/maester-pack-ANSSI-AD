function Get-MtAnssiAdLogonUsageOid {
    <#
    .SYNOPSIS
    Returns the usages that let a certificate be used to log on.

    .DESCRIPTION
    Client Authentication, PKINIT Client Authentication, Smart Card Logon, and the two usages for
    any purpose (Get-MtAnssiAdAnyPurposeOid).

    .EXAMPLE
    Get-MtAnssiAdLogonUsageOid

    Returns the object identifiers.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param()

    return @('1.3.6.1.5.5.7.3.2', '1.3.6.1.5.2.3.4', '1.3.6.1.4.1.311.20.2.2') +
    @(Get-MtAnssiAdAnyPurposeOid)
}
