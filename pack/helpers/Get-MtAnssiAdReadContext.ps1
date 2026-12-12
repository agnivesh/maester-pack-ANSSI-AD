function Get-MtAnssiAdReadContext {
    <#
    .SYNOPSIS
    Says who reads the directory when the pack reads it with its own LDAP connection.

    .DESCRIPTION
    Maester core does not collect everything the checks need, so the pack reads some data itself
    (Search-MtAnssiAdLdap), on the domain controller and with the TLS mode of Maester's
    connection, as the identity running Maester (Get-MtAnssiAdCurrentIdentity). A test that
    reads states these facts in its result.

    Returns Identity, and SafeIdentity, Server and TlsMode escaped for markdown, and
    CredentialNote: when Maester was given a credential (Get-MtSession shows ADCredential), the
    pack cannot use it and reads anyway as the current identity, and the note says so; otherwise
    it is empty.

    .PARAMETER State
    The state returned by Get-MtADDomainState; its ProtocolEvidence gives the connection details.

    .EXAMPLE
    $context = Get-MtAnssiAdReadContext -State $adState

    Returns the facts to put in a test result about the pack's own read.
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

    $evidence = $State.ProtocolEvidence
    return [pscustomobject]@{
        Identity       = $identity
        SafeIdentity   = $safeIdentity
        Server         = Get-MtSafeMarkdown ([string]$evidence.ResolvedServer)
        TlsMode        = Get-MtSafeMarkdown ([string]$evidence.TlsMode)
        CredentialNote = $credentialNote
    }
}
