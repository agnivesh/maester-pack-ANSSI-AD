function Get-MtAnssiAdManagedServiceAccount {
    <#
    .SYNOPSIS
    Finds the group managed and standalone managed service accounts among the computers.

    .DESCRIPTION
    Managed service accounts are objects of the computer class. Returns one object for each
    computer whose object classes include msDS-GroupManagedServiceAccount (Type gMSA) or
    msDS-ManagedServiceAccount (Type MSA), with the properties the date checks need. Delegated
    managed service accounts and ordinary computers are not returned.

    A computer whose distinguished name is in ServiceAccount is a gMSA too, even when its object
    classes were not returned: Maester's ServiceAccounts category lists the gMSAs of the domain.
    A standalone MSA can only be found by its object classes.

    .PARAMETER Computer
    The computer accounts, as collected for the Computers category, with ObjectClass.

    .PARAMETER ServiceAccount
    The gMSAs, as collected for the ServiceAccounts category, with DistinguishedName.

    .EXAMPLE
    Get-MtAnssiAdManagedServiceAccount -Computer $computers -ServiceAccount $serviceAccounts

    Returns the gMSAs and MSAs with Name, Type, Enabled, PasswordLastSet and LastLogonDate.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [AllowNull()]
        [object[]] $Computer,

        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $ServiceAccount
    )

    # Distinguished names compare without regard to case; an empty one matches nothing.
    $listed = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($entry in $ServiceAccount) {
        if ($entry.DistinguishedName) { [void]$listed.Add([string]$entry.DistinguishedName) }
    }

    $accounts = [System.Collections.Generic.List[object]]::new()
    foreach ($item in $Computer) {
        $type = $null
        $isListed = $item.DistinguishedName -and $listed.Contains([string]$item.DistinguishedName)
        if ($isListed -or $item.ObjectClass -contains 'msDS-GroupManagedServiceAccount') {
            $type = 'gMSA'
        } elseif ($item.ObjectClass -contains 'msDS-ManagedServiceAccount') {
            $type = 'MSA'
        } else {
            continue
        }

        $accounts.Add([PSCustomObject]@{
                DistinguishedName = $item.DistinguishedName
                Name              = $item.Name
                Type              = $type
                Enabled           = $item.Enabled
                PasswordLastSet   = $item.PasswordLastSet
                LastLogonDate     = $item.LastLogonDate
            })
    }

    return $accounts.ToArray()
}
