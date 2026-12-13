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

    That filter misses a user that hides its class or its category, because a value the identity
    cannot read does not match (MS-ADTS 3.1.1.4.3). With AnyClass the same search also returns,
    whatever their class, the accounts that can have a modified primary group: every account
    whose sAMAccountType is that of a user, every account in a group other than 513, 514 and 515,
    the users and domain controllers in 515, and the computers in 513 or 514. The ordinary
    computers are not returned. sAMAccountType and primaryGroupID are indexed. Each row then has
    the Type of Get-MtAnssiAdAccountType. An account that hides its class and also its primary
    group or its account type can still be missed.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .PARAMETER AnyClass
    Also return the accounts described above, and give every row its Type.

    .EXAMPLE
    Search-MtAnssiAdLdapUser -Evidence $adState.ProtocolEvidence

    Returns one row for each user account.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $Evidence,

        [switch] $AnyClass
    )

    $filter = '(&(objectCategory=person)(objectClass=user))'
    $attributes = 'distinguishedName', 'sAMAccountName', 'userAccountControl', 'primaryGroupID'
    if ($AnyClass) {
        # 67119616: PARTIAL_SECRETS, SERVER_TRUST, INTERDOMAIN_TRUST or NORMAL_ACCOUNT.
        # 12288: SERVER_TRUST or WORKSTATION_TRUST.
        $filter = "(|$filter(sAMAccountType=805306368)" +
        '(primaryGroupID<=512)(primaryGroupID>=516)' +
        '(&(primaryGroupID=515)(userAccountControl:1.2.840.113556.1.4.804:=67119616))' +
        '(&(|(primaryGroupID=513)(primaryGroupID=514))(|(sAMAccountType=805306369)' +
        '(userAccountControl:1.2.840.113556.1.4.804:=12288))))'
        $attributes += 'objectClass', 'sAMAccountType'
    }
    $entries = Search-MtAnssiAdLdap -Evidence $Evidence -Filter $filter -Attribute $attributes
    $rows = foreach ($entry in $entries) {
        $row = ConvertTo-MtAnssiAdLdapUser -DistinguishedName $entry.DistinguishedName `
            -Attribute $entry.Attribute
        if ($AnyClass) {
            $type = Get-MtAnssiAdAccountType -Attribute $entry.Attribute
            $row | Add-Member -NotePropertyName 'Type' -NotePropertyValue $type
        }
        $row
    }
    return @($rows)
}
