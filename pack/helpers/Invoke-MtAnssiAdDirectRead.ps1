function Invoke-MtAnssiAdDirectRead {
    <#
    .SYNOPSIS
    Runs a read with the pack's own LDAP connection and says who read what, or why it failed.

    .DESCRIPTION
    Maester core does not collect everything the checks need, so the pack reads some data itself
    (Search-MtAnssiAdLdap), on the domain controller and with the TLS mode of Maester's
    connection, as the identity running Maester (Get-MtAnssiAdCurrentIdentity).

    Calls Read with the ProtocolEvidence of the state and returns Rows (the objects it returned,
    without null ones; $null when the read threw), Identity and SafeIdentity, Server and TlsMode
    (escaped for markdown), Failure (a markdown-safe sentence when the read threw: the error on
    one line, at most 300 characters; otherwise $null) and CredentialNote. A caller never treats
    Rows $null as an empty answer: the data was not assessed.

    When Maester was given a credential (Get-MtSession shows ADCredential), the pack cannot use
    it: it reads anyway as the current identity, and CredentialNote says so. Nothing is cached.

    .PARAMETER State
    The state returned by Get-MtADDomainState; its ProtocolEvidence gives the connection details.

    .PARAMETER Subject
    What is read, as the start of the failure sentence, for example 'User accounts'.

    .PARAMETER Read
    A script block that receives the ProtocolEvidence and returns the objects read.

    .EXAMPLE
    Invoke-MtAnssiAdDirectRead -State $adState -Subject 'User accounts' -Read {
        param($Evidence) Search-MtAnssiAdLdapUser -Evidence $Evidence }

    Returns the user rows in Rows, or a Failure sentence for the test result.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $State,

        [Parameter(Mandatory)]
        [string] $Subject,

        [Parameter(Mandatory)]
        [scriptblock] $Read
    )

    $identity = Get-MtAnssiAdCurrentIdentity
    $safeIdentity = Get-MtSafeMarkdown $identity
    $credentialNote = ''
    if ($null -ne (Get-MtSession).ADCredential) {
        $credentialNote = " Maester's own connection uses the credential it was given; the pack " +
        "cannot use it and reads as $safeIdentity, whose read access can differ."
    }

    $rows = $null
    $failure = $null
    try {
        $rows = @(& $Read $State.ProtocolEvidence | Where-Object { $null -ne $_ })
    } catch {
        $message = ($_.Exception.Message -replace '\s+', ' ').Trim()
        if ($message.Length -gt 300) { $message = $message.Substring(0, 300) + '...' }
        if ($message.Length -eq 0) { $message = 'The error gave no message.' }
        $failure = "$Subject were not assessed: the pack could not read them as " +
        "$safeIdentity. $(Get-MtSafeMarkdown $message)"
        Write-Verbose "Reading $Subject failed: $message"
    }

    $evidence = $State.ProtocolEvidence
    return [pscustomobject]@{
        Rows           = $rows
        Identity       = $identity
        SafeIdentity   = $safeIdentity
        Server         = Get-MtSafeMarkdown ([string]$evidence.ResolvedServer)
        TlsMode        = Get-MtSafeMarkdown ([string]$evidence.TlsMode)
        Failure        = $failure
        CredentialNote = $credentialNote
    }
}
