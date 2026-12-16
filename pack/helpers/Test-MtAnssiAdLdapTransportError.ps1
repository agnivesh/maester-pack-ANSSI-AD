function Test-MtAnssiAdLdapTransportError {
    <#
    .SYNOPSIS
    Tells whether a failed search lost its connection to the directory.

    .DESCRIPTION
    A transport failure (the server went away, the connection could not be made, or a request
    timed out) makes the client library throw a LdapException whose ErrorCode is a Windows LDAP
    client code, not a ResultCode of the directory: 81 (serverDown), 85 (timeout) or 91
    (connectError). The ResultCode enum has no names for these codes, so they are compared as
    integers, as Test-MtAnssiAdInvalidName does for its code. Off Windows the transport failures
    can carry the libldap codes behind them (-1, -5, -11) instead, which are accepted too. The
    whole exception chain is walked,
    because a .NET method call surfaces wrapped in a MethodInvocationException. Returns $false for
    any other error, including a search the directory answered with a failure code: its connection
    is still usable.

    .PARAMETER ErrorRecord
    The error a search threw ($_ in a catch block).

    .EXAMPLE
    if (Test-MtAnssiAdLdapTransportError -ErrorRecord $_) { $retry = $true }

    Treats the failure as a lost connection, worth one retry on a fresh connection.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [System.Management.Automation.ErrorRecord] $ErrorRecord
    )

    $transportCodes = @(81, 85, 91, -1, -5, -11)
    $exception = $ErrorRecord.Exception
    while ($null -ne $exception) {
        if ($exception -is [System.DirectoryServices.Protocols.LdapException] -and
            $exception.ErrorCode -in $transportCodes) { return $true }
        $exception = $exception.InnerException
    }
    return $false
}
