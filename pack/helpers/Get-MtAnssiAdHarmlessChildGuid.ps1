function Get-MtAnssiAdHarmlessChildGuid {
    <#
    .SYNOPSIS
    Returns the classes whose creation below an object gives no control of it.

    .DESCRIPTION
    Exchange lets its groups create objects of some classes everywhere in the domain. Returned are
    the GUIDs of those that are no account and hold none: msExchDynamicDistributionList,
    msExchActiveSyncDevices, msExchActiveSyncDevice and publicFolder.

    With Account, the GUIDs of user, inetOrgPerson, computer, group, contact and
    organizationalUnit are added. They matter at the root of a domain, but not below the objects of
    the DFS Replication or DNS service, which read no object of these classes.

    .PARAMETER Account
    Add the classes of accounts, groups, contacts and organizational units.

    .EXAMPLE
    Get-MtAnssiAdHarmlessChildGuid

    Returns the GUIDs of the Exchange classes.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [switch] $Account
    )

    $guid = @('018849b0-a981-11d2-a9ff-00c04f8eedd8', 'c975c901-6cea-4b6f-8319-d67f45449506',
        'e8b2aff2-59a7-4eac-9a70-819adef701dd', 'f0f8ffac-1191-11d0-a060-00aa006c33ed')
    if ($Account) {
        $class = 'user', 'inetOrgPerson', 'computer', 'group', 'contact', 'organizationalUnit'
        $guid += @($class | ForEach-Object { Get-MtAnssiAdClassGuid -ObjectClass $_ })
    }
    return [string[]]$guid
}
