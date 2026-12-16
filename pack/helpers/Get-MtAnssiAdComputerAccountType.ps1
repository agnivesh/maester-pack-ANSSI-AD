function Get-MtAnssiAdComputerAccountType {
    <#
    .SYNOPSIS
    Returns MSA when a computer entry is a managed service account, else Computer.

    .DESCRIPTION
    Maester's Computers entries carry no ObjectClass, and its ServiceAccounts category lists
    only group managed service accounts, so a standalone managed service account (a subclass
    of computer) arrives as a computer with no class to judge by. The pack's own search for
    managed service accounts (Read-MtAnssiAdManagedServiceAccount) finds it by class: when
    the entry's distinguished name is in ManagedDn it is an MSA. Else its ObjectClass, when
    returned, decides. An entry matched by neither is reported as a computer: the search
    finds managed accounts a reader can see by class or by what only they carry, and ordinary
    computers are not in it.

    .PARAMETER Item
    A collected computer account object.

    .PARAMETER ManagedDn
    The distinguished names of the managed service accounts the pack's own search found.

    .EXAMPLE
    Get-MtAnssiAdComputerAccountType -Item $computer -ManagedDn $foundDn
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [object] $Item,

        [AllowEmptyCollection()]
        [string[]] $ManagedDn = @()
    )

    if ($null -eq $Item) { return 'Computer' }
    $dn = [string]$Item.DistinguishedName
    if ($dn -and $dn -in $ManagedDn) { return 'MSA' }
    $prop = $Item.PSObject.Properties['ObjectClass']
    if ($null -eq $prop -or $null -eq $prop.Value) { return 'Computer' }
    $msaClasses = @(
        'msDS-ManagedServiceAccount'
        'msDS-GroupManagedServiceAccount'
        'msDS-DelegatedManagedServiceAccount'
    )
    foreach ($cls in @($prop.Value)) {
        if ($cls -in $msaClasses) { return 'MSA' }
    }
    return 'Computer'
}
