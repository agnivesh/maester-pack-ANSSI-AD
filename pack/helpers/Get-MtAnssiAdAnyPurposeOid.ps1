function Get-MtAnssiAdAnyPurposeOid {
    <#
    .SYNOPSIS
    Returns the usage OIDs that place no limit on what a certificate can be used for.

    .DESCRIPTION
    Any Purpose (2.5.29.37.0) and Any Application Policy (1.3.6.1.4.1.311.10.12.1,
    XCN_OID_ANY_APPLICATION_POLICY: Microsoft, "no restrictions on the applications that can use
    the certificate"). The checks that treat a usage as unlimited take the OIDs from here.

    .EXAMPLE
    Get-MtAnssiAdAnyPurposeOid

    Returns the two OIDs.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param()

    return [string[]]('2.5.29.37.0', '1.3.6.1.4.1.311.10.12.1')
}
