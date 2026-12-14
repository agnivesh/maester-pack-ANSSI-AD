function Merge-MtAnssiAdManagedAccount {
    <#
    .SYNOPSIS
    Joins what Maester and the pack's own search returned for one managed service account.

    .DESCRIPTION
    The pack's search gives the account's own values, read directly. Maester gives the computer
    entry (the values of the Computers category) and the entry of the ServiceAccounts category.
    Each value comes from the search when it was read there, else from the computer entry, else
    from the service account entry. Maester's password date of $null means the password was
    never set, so it counts as read when the computer entry exists; the service account entry
    holds no password date.

    Returns DistinguishedName, Name, Type, Enabled, PasswordRead, PasswordLastSet, LastLogonDate
    and Source: Maester when only Maester identified the account as managed, Pack when only the
    search did, Both otherwise.

    .PARAMETER Computer
    The entry of the Computers category, or $null.

    .PARAMETER Searched
    The result of ConvertTo-MtAnssiAdManagedAccount, or $null.

    .PARAMETER Service
    The entry of the ServiceAccounts category, or $null.

    .PARAMETER MaesterType
    What Maester's data says the account is (gMSA, MSA, dMSA), or empty when it does not tell.

    .EXAMPLE
    Merge-MtAnssiAdManagedAccount -Computer $entry -Searched $row -Service $null -MaesterType ''

    Returns the account with the search's values and Source Pack.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [object] $Computer,
        [AllowNull()] [object] $Searched,
        [AllowNull()] [object] $Service,
        [AllowEmptyString()] [string] $MaesterType
    )

    $own = @($Searched, $Computer, $Service).Where({ $null -ne $_ }, 'First')[0]
    $type = @($Searched.Type, $MaesterType).Where({ $_ -and $_ -ne 'Unknown' }, 'First')[0]
    if (-not $type) { $type = 'Unknown' }
    $source = 'Both'
    if (-not $Searched) { $source = 'Maester' } elseif (-not $MaesterType) { $source = 'Pack' }

    $enabled = @($Searched.Enabled, $Computer.Enabled, $Service.Enabled).Where(
        { $null -ne $_ }, 'First')[0]
    $passwordRead = [bool]($Searched.PasswordRead -or $Computer)
    $passwordDate = if ($Searched.PasswordRead) { $Searched.PasswordLastSet } else {
        $Computer.PasswordLastSet }
    $logon = @($Searched.LastLogonDate, $Computer.LastLogonDate).Where({ $_ }, 'First')[0]
    $name = [string]@($Computer.Name, $Searched.Name, $own.DistinguishedName).Where(
        { $_ }, 'First')[0]
    return [pscustomobject]@{
        DistinguishedName = $own.DistinguishedName
        Name              = $name
        Type              = $type
        Enabled           = $enabled
        PasswordRead      = $passwordRead
        PasswordLastSet   = $passwordDate
        LastLogonDate     = $logon
        Source            = $source
    }
}
