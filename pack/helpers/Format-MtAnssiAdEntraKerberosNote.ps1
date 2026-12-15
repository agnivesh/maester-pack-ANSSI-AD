function Format-MtAnssiAdEntraKerberosNote {
    <#
    .SYNOPSIS
    Writes the sentence that names the Microsoft Entra Kerberos object left out of a test.

    .DESCRIPTION
    A test that leaves the AzureADKerberos object out of its domain controllers says so in its
    result, whatever the verdict. When the object could not be told apart from a read-only
    controller, the sentence says that instead. Returns an empty string when there is nothing
    to say. Names go through Get-MtSafeMarkdown.

    .PARAMETER Resolution
    The object returned by Resolve-MtAnssiAdEntraKerberosController.

    .EXAMPLE
    Format-MtAnssiAdEntraKerberosNote -Resolution $resolved

    Returns the sentence, or an empty string.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [object] $Resolution
    )

    if ($null -ne $Resolution.Entra) {
        $name = Get-MtSafeMarkdown ([string]$Resolution.Entra.Computer.Name)
        return "The computer account $name is the Microsoft Entra Kerberos server object (found " +
            'by its SID). It stands for no server, so it is not counted as a domain controller.'
    }
    if (@($Resolution.Undetermined).Count -gt 0) {
        $names = (@($Resolution.Undetermined) | ForEach-Object { Get-MtSafeMarkdown $_ }) -join ', '
        return "It could not be told whether $names (read-only, without an entry in the sites) " +
            "is the Microsoft Entra Kerberos server object, which stands for no server: " +
            "$(Get-MtSafeMarkdown $Resolution.Reason). It is judged as a domain controller."
    }
    return ''
}
