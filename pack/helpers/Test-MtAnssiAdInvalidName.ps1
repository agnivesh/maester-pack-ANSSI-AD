function Test-MtAnssiAdInvalidName {
    <#
    .SYNOPSIS
    Tells whether a failed search ended because its base is not a valid distinguished name.

    .DESCRIPTION
    A distinguished name that comes from a text attribute, such as a gPLink, can be malformed. A
    directory then answers invalidDNSyntax (LDAP result 34), or the client library refuses the
    name with the same code. The message of Search-MtAnssiAdLdap ends with the result code.
    Returns $false for any other error.

    .PARAMETER ErrorRecord
    The error a search threw ($_ in a catch block).

    .EXAMPLE
    if (Test-MtAnssiAdInvalidName -ErrorRecord $_) { $problem = 'Malformed name' }

    Treats the name as one that cannot be read.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [System.Management.Automation.ErrorRecord] $ErrorRecord
    )

    $code = [System.DirectoryServices.Protocols.ResultCode]::InvalidDNSyntax
    $exception = $ErrorRecord.Exception
    while ($null -ne $exception) {
        if ($exception -is [System.DirectoryServices.Protocols.DirectoryOperationException] -and
            $exception.Response.ResultCode -eq $code) { return $true }
        if ($exception -is [System.DirectoryServices.Protocols.LdapException] -and
            $exception.ErrorCode -eq [int]$code) { return $true }
        $exception = $exception.InnerException
    }
    return [bool]($ErrorRecord.Exception.Message -match 'ended with InvalidDNSyntax\.$')
}
