function Format-MtAnssiAdAnonymousLdapNote {
    <#
    .SYNOPSIS
    Says whether the forest allows anonymous LDAP searches.

    .DESCRIPTION
    The seventh character of dSHeuristics (fLDAPBlockAnonOps) with the value 2 allows them, within
    the permissions of the objects (MS-ADTS 5.1.3). Any other value, or none, blocks them. An
    attribute that the identity may not read looks like one without a value, and the sentence
    says so.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Configuration category.

    .EXAMPLE
    Format-MtAnssiAdAnonymousLdapNote -State $adState

    Returns the sentence for the result.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [object] $State
    )

    if ($null -eq $State.Configuration) {
        return 'Maester did not return the configuration, so it is not known whether the ' +
        'directory answers anonymous LDAP searches too.'
    }
    $value = [string]$State.Configuration.DsHeuristics
    if (-not $value) {
        return 'The attribute dSHeuristics returned no value, as in a default domain, where ' +
        'anonymous LDAP searches are blocked. If it is set but not readable, they may be allowed.'
    }
    if ($value -match '^.{6}2') {
        return 'The directory also answers anonymous LDAP searches (seventh character of ' +
        'dSHeuristics is 2), so whatever these rights reach can be read over LDAP.'
    }
    return 'Anonymous LDAP searches are blocked (the seventh character of ' +
    'dSHeuristics is not 2). This does not block the Security Account Manager protocol.'
}
