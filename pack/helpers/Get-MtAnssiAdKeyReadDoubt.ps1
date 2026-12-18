function Get-MtAnssiAdKeyReadDoubt {
    <#
    .SYNOPSIS
    Says why an empty search for msDS-KeyCredentialLink may prove nothing, or nothing when it does.

    .DESCRIPTION
    A search on an attribute that the reader cannot read returns no sign of the objects that hold
    it, and Microsoft documents who may write msDS-KeyCredentialLink but not who may read it. A
    pass therefore needs a sign that the reader has full read access. The sign is the token of
    the bound identity on the controller that answers (Read-MtAnssiAdTokenGroup): BUILTIN
    Administrators (S-1-5-32-544), the Domain Admins of this domain (its SID with -512) or SYSTEM
    (S-1-5-18). The Enterprise Admins of the forest root are members of Administrators in every
    domain, so their token holds S-1-5-32-544.

    The sign is not proof: membership of a group does not show the right, and an explicit deny on
    the attribute for an administrator group removes the objects from the search. The descriptors
    of the objects are not read, and the result says so. That a token filtered by UAC (on the
    controller itself) lacks these SIDs is expected, but the documentation of tokenGroups does
    not confirm it; such an administrator gets the doubt.

    Returns an empty string with the sign, and otherwise the sentence to give: that the test
    needs an administrator of the domain, with the error when the token could not be read.

    .PARAMETER State
    The state returned by Get-MtADDomainState, with Domain and ProtocolEvidence.

    .PARAMETER SafeIdentity
    The identity that reads, escaped for markdown (Get-MtAnssiAdReadContext).

    .EXAMPLE
    Get-MtAnssiAdKeyReadDoubt -State $adState -SafeIdentity $context.SafeIdentity

    Returns '' for a Domain Admin.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [object] $State,
        [Parameter(Mandatory)] [string] $SafeIdentity
    )

    $why = ''
    try {
        $token = Read-MtAnssiAdTokenGroup -Evidence $State.ProtocolEvidence
        $domainSid = Get-MtAnssiAdDomainSid -Domain $State.Domain
        $accepted = @('S-1-5-32-544', 'S-1-5-18')
        if ($domainSid) { $accepted += "$domainSid-512" }
        if (@($token.Sid | Where-Object { $_ -in $accepted }).Count -gt 0) { return '' }
        $why = if (@($token.Sid).Count -eq 0) {
            'The root DSE returned no value for tokenGroups, so the groups of the identity ' +
            'are not known.'
        } else {
            'The token of the identity holds neither Administrators, the Domain Admins of ' +
            'this domain nor SYSTEM.'
        }
    } catch {
        $why = Format-MtAnssiAdReadFailure -ErrorRecord $_ -SafeIdentity $SafeIdentity `
            -Subject 'The groups of the reading identity (tokenGroups)'
    }
    return "Whether $SafeIdentity may read msDS-KeyCredentialLink is not shown by its token, " +
        'and a search returns nothing for an object whose attribute the reader cannot read, ' +
        "so an empty result proves nothing. $why The test needs an administrator of the " +
        'domain to pass ' +
        '(an administrator whose token is filtered by UAC on the controller itself is expected ' +
        'not to qualify; this is not confirmed).'
}
