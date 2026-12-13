function Get-MtAnssiAdDirectUser {
    <#
    .SYNOPSIS
    Reads the user accounts with the pack's own LDAP connection and says how they were read.

    .DESCRIPTION
    Maester core does not collect every attribute of the user accounts, such as primaryGroupID.
    This reads them with Search-MtAnssiAdLdapUser -AnyClass on the domain controller and with the
    TLS mode of Maester's connection, as the identity running Maester
    (Get-MtAnssiAdReadContext).

    Returns User, Other, Identity and Note. User holds the rows read, or $null when the users were
    not read: the read failed, or returned no account (a domain always holds some, so an empty
    answer points to missing read access). Note is a markdown-safe sentence for the result: how
    and as whom the users were read, or why they were not assessed, with the error on one line.
    Other holds the computers and the accounts of unknown type that the search returned with
    them.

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

    $context = Get-MtAnssiAdReadContext -State $State
    $user = $null
    $other = @()
    try {
        $found = @(Search-MtAnssiAdLdapUser -Evidence $State.ProtocolEvidence -AnyClass |
                Where-Object { $null -ne $_ })
        $rows = @($found | Where-Object { $_.Type -eq 'User' })
        $other = @($found | Where-Object { $_.Type -in 'Computer', 'Unknown' })
        if ($rows.Count -gt 0) {
            $user = $rows
            $note = "The $($rows.Count) user accounts were read by the pack as " +
            "$($context.SafeIdentity) from $($context.Server) over $($context.TlsMode), the " +
            "domain controller and TLS mode of Maester's connection."
        } else {
            $note = 'User accounts were not assessed: the pack, reading as ' +
            "$($context.SafeIdentity), received none. A domain always holds them: the identity " +
            'may lack read access.'
        }
    } catch {
        $note = Format-MtAnssiAdReadFailure -Subject 'User accounts' -ErrorRecord $_ `
            -SafeIdentity $context.SafeIdentity
    }

    return [pscustomobject]@{
        User     = $user
        Other    = $other
        Identity = $context.Identity
        Note     = $note + $context.CredentialNote
    }
}
