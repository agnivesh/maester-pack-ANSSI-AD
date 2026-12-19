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

    $class = @('msExchDynamicDistributionList', 'msExchActiveSyncDevices', 'msExchActiveSyncDevice',
        'publicFolder')
    if ($Account) {
        $class += 'user', 'inetOrgPerson', 'computer', 'group', 'contact', 'organizationalUnit'
    }
    return [string[]]@($class | ForEach-Object { Get-MtAnssiAdClassGuid -ObjectClass $_ })
}
