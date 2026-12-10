function Get-MtAnssiAdDirectUser {
    <#
    .SYNOPSIS
    Reads the user accounts with the pack's own LDAP connection and says how they were read.

    .DESCRIPTION
    Maester core does not collect every attribute of the user accounts, such as primaryGroupID.
    This reads them with Search-MtAnssiAdLdapUser on the domain controller and with the TLS mode
    of Maester's connection, as the identity running Maester (Get-MtAnssiAdCurrentIdentity).

    Returns User, Identity and Note. User holds the rows read, or $null when the users were not
    read: the read failed, or returned no account (a domain always holds some, so an empty answer
    points to missing read access). Note is a markdown-safe sentence for the result: how and as
    whom the users were read, or why they were not assessed, with the error on one line.

    When Maester was given a credential (Get-MtSession shows ADCredential), the pack cannot use
    it: it reads anyway as the current identity and the note says so.

    Nothing is cached: every call reads the directory again, so a later run never reuses old
    users.

    .PARAMETER State
    The state returned by Get-MtADDomainState; its ProtocolEvidence gives the connection details.

    .EXAMPLE
    $read = Get-MtAnssiAdDirectUser -State $adState

    Returns the user rows in $read.User and a sentence for the test result in $read.Note.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $State
    )

    $identity = Get-MtAnssiAdCurrentIdentity
    $safeIdentity = Get-MtSafeMarkdown $identity
    $credentialNote = ''
    if ($null -ne (Get-MtSession).ADCredential) {
        $credentialNote = " Maester's own connection uses the credential it was given; the pack " +
        "cannot use it and reads as $safeIdentity, whose read access can differ."
    }

    $user = $null
    try {
        $rows = @(Search-MtAnssiAdLdapUser -Evidence $State.ProtocolEvidence |
                Where-Object { $null -ne $_ })
        if ($rows.Count -gt 0) {
            $user = $rows
            $evidence = $State.ProtocolEvidence
            $server = Get-MtSafeMarkdown ([string]$evidence.ResolvedServer)
            $note = "The $($rows.Count) user accounts were read by the pack as $safeIdentity " +
            "from $server over $($evidence.TlsMode), the domain controller and TLS mode of " +
            "Maester's connection."
        } else {
            $note = "User accounts were not assessed: the pack, reading as $safeIdentity, " +
            'received none. A domain always holds them: the identity may lack read access.'
        }
    } catch {
        $message = ($_.Exception.Message -replace '\s+', ' ').Trim()
        if ($message.Length -gt 300) { $message = $message.Substring(0, 300) + '...' }
        if ($message.Length -eq 0) { $message = 'The error gave no message.' }
        $note = 'User accounts were not assessed: the pack could not read them as ' +
        "$safeIdentity. $(Get-MtSafeMarkdown $message)"
        Write-Verbose "Reading the user accounts failed: $message"
    }

    return [pscustomobject]@{
        User     = $user
        Identity = $identity
        Note     = $note + $credentialNote
    }
}
