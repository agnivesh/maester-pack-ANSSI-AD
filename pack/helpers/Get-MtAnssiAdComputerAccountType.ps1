function Get-MtAnssiAdComputerAccountType {
    <#
    .SYNOPSIS
    Returns MSA when a computer entry's ObjectClass indicates a managed service account.

    .PARAMETER Item
    A collected computer account object.

    .EXAMPLE
    Get-MtAnssiAdComputerAccountType -Item $computer
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [object] $Item
    )

    if ($null -eq $Item) { return 'Computer' }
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
