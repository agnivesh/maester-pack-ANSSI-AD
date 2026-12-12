function Search-MtAnssiAdLdapUser {
    <#
    .SYNOPSIS
    Reads the user accounts of the domain over LDAP, on the domain controller and with the TLS
    mode of Maester's connection.

    .DESCRIPTION
    Runs one search with Search-MtAnssiAdLdap, as the identity running Maester, under
    DefaultNamingContext with a fixed filter, (&(objectCategory=person)(objectClass=user)), and
    fixed attributes: distinguishedName, sAMAccountName, userAccountControl and primaryGroupID.
    Each entry becomes a row from ConvertTo-MtAnssiAdLdapUser. It throws whenever
    Search-MtAnssiAdLdap throws, so a caller never works on part of the users.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .EXAMPLE
    Search-MtAnssiAdLdapUser -Evidence $adState.ProtocolEvidence

    Returns one row for each user account.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $Evidence
    )

    $entries = Search-MtAnssiAdLdap -Evidence $Evidence `
        -Filter '(&(objectCategory=person)(objectClass=user))' `
        -Attribute 'distinguishedName', 'sAMAccountName', 'userAccountControl', 'primaryGroupID'
    $rows = foreach ($entry in $entries) {
        ConvertTo-MtAnssiAdLdapUser -DistinguishedName $entry.DistinguishedName `
            -Attribute $entry.Attribute
    }
    return @($rows)
}
