function Get-MtAnssiAdCarriedClass {
    <#
    .SYNOPSIS
    Returns the classes of the sensitive objects that inherit entries from an object.

    .DESCRIPTION
    The domain root and the organizational units hold accounts and groups, the domain root holds
    the GPOs and the organizational units below it, an organizational unit holds the nested
    organizational units below it, and the root of the Configuration partition holds the sites.
    The classes derived from user and computer are named too, since an entry is inherited by
    exact class.

    .PARAMETER ObjectClass
    The values of objectClass of the object, the most specific last.

    .EXAMPLE
    Get-MtAnssiAdCarriedClass -ObjectClass 'top', 'organizationalUnit'

    Returns user, computer, the classes derived from them, and group.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [string[]] $ObjectClass
    )

    $principal = @('user', 'computer', 'inetOrgPerson', 'msDS-ManagedServiceAccount',
        'msDS-GroupManagedServiceAccount', 'msDS-DelegatedManagedServiceAccount', 'group')
    $carried = @{
        'domainDNS'          = $principal + @('groupPolicyContainer', 'organizationalUnit')
        'organizationalUnit' = $principal + 'organizationalUnit'
        'configuration'      = @('site')
    }
    $key = [string]@($ObjectClass)[-1]
    if ($carried.ContainsKey($key)) { return $carried[$key] }
}
