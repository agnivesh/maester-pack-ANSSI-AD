function Test-MtAnssiAdPsoReadable {
    <#
    .SYNOPSIS
    Tells whether the pack's own search returned proof that its identity can read PSOs.

    .DESCRIPTION
    The rows are those of the fine-grained password policies (PSO, class msDS-PasswordSettings)
    and of their container (class msDS-PasswordSettingsContainer). An object can be listed without
    its attributes being readable, so each row must hold a value that the defaults give only to
    those who can read PSOs: msDS-MinimumPasswordLength for a PSO, whenCreated for the container,
    which has the same default permissions. Returns $false when there is no row or when one of
    them lacks its value.

    .PARAMETER Row
    The rows, with objectClass, whenCreated and msDS-MinimumPasswordLength.

    .EXAMPLE
    Test-MtAnssiAdPsoReadable -Row $rows

    Returns $true or $false.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Row
    )

    $readable = $false
    foreach ($item in $Row) {
        $name = 'whenCreated'
        if (@($item.Attribute['objectClass']) -contains 'msDS-PasswordSettings') {
            $name = 'msDS-MinimumPasswordLength'
        }
        if (-not @($item.Attribute[$name])[0]) { return $false }
        $readable = $true
    }
    return $readable
}
