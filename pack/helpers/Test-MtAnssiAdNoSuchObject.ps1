function Test-MtAnssiAdNoSuchObject {
    <#
    .SYNOPSIS
    Tells whether a failed search ended because its base object does not exist for the reader.

    .DESCRIPTION
    A directory answers noSuchObject (LDAP result 32) when the base of a search does not exist,
    and also when the identity that reads may not see it. System.DirectoryServices.Protocols
    raises a DirectoryOperationException whose response carries that result code; PowerShell
    may wrap it in a MethodInvocationException. Search-MtAnssiAdLdap also throws a message that
    ends with the result code when a response does not end with Success. Returns $true for
    either form of noSuchObject, $false for any other error, such as a connection, bind or
    access failure.

    .PARAMETER ErrorRecord
    The error a search threw ($_ in a catch block).

    .EXAMPLE
    if (Test-MtAnssiAdNoSuchObject -ErrorRecord $_) { $problem = 'Not found' }

    Treats an object hidden from the reader as not found.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [System.Management.Automation.ErrorRecord] $ErrorRecord
    )

    $noSuchObject = [System.DirectoryServices.Protocols.ResultCode]::NoSuchObject
    $exception = $ErrorRecord.Exception
    while ($null -ne $exception) {
        $isLdap = $exception -is [System.DirectoryServices.Protocols.DirectoryOperationException]
        if ($isLdap -and $exception.Response.ResultCode -eq $noSuchObject) { return $true }
        $exception = $exception.InnerException
    }
    return [bool]($ErrorRecord.Exception.Message -match 'ended with NoSuchObject\.$')
}
