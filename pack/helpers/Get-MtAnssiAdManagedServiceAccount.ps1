function Get-MtAnssiAdManagedServiceAccount {
    <#
    .SYNOPSIS
    Joins the managed service accounts that Maester and the pack's own search found.

    .DESCRIPTION
    Maester gives no object class for computers, so it identifies only the gMSAs of its
    ServiceAccounts category and the computers that do return a class: group managed (gMSA),
    standalone (MSA) and delegated (dMSA) managed service accounts. The pack's own search
    (Read-MtAnssiAdManagedServiceAccount) finds all three. This returns the union, one object for
    each account, with the properties the date checks need (Merge-MtAnssiAdManagedAccount):
    Name, Type, Enabled, PasswordRead, PasswordLastSet, LastLogonDate and Source (Maester, Pack
    or Both: who identified it as managed). Ordinary computers are not returned.

    A computer whose distinguished name is in ServiceAccount is a gMSA even when its object
    classes were not returned. The accounts of Computer come first, in order, then the others.

    .PARAMETER Computer
    The computer accounts, as collected for the Computers category, with ObjectClass.

    .PARAMETER ServiceAccount
    The gMSAs, as collected for the ServiceAccounts category, with DistinguishedName.

    .PARAMETER Searched
    The Account of Read-MtAnssiAdManagedServiceAccount. Null when the search was not made or failed.

    .EXAMPLE
    Get-MtAnssiAdManagedServiceAccount -Computer $computers -ServiceAccount $serviceAccounts `
        -Searched $read.Account

    Returns the gMSAs, MSAs and dMSAs with Name, Type, Enabled, PasswordLastSet and LastLogonDate.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [AllowNull()]
        [object[]] $Computer,

        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $ServiceAccount,

        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Searched
    )

    # Distinguished names compare without regard to case; an empty one matches nothing.
    $listed = @{}
    @($ServiceAccount).Where({ $_.DistinguishedName }) |
        ForEach-Object { $listed[[string]$_.DistinguishedName] = $_ }
    $found = @{}
    @($Searched).Where({ $_.DistinguishedName }) |
        ForEach-Object { $found[[string]$_.DistinguishedName] = $_ }

    $accounts = [System.Collections.Generic.List[object]]::new()
    $computerByDn = @{}
    $order = [System.Collections.Generic.List[string]]::new()
    foreach ($item in $Computer) {
        $dn = [string]$item.DistinguishedName
        if ($dn) {
            $computerByDn[$dn] = $item
            $order.Add($dn)
            continue
        }
        $type = Get-MtAnssiAdMaesterManagedType -Computer $item -Listed $listed
        if ($type) {
            $accounts.Add((Merge-MtAnssiAdManagedAccount -Computer $item -Searched $null `
                        -Service $null -MaesterType $type))
        }
    }
    $order.AddRange([string[]]@($Searched.DistinguishedName | Where-Object { $_ }))
    $order.AddRange([string[]]@($ServiceAccount.DistinguishedName | Where-Object { $_ }))

    $done = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($dn in $order) {
        if (-not $done.Add($dn)) { continue }
        $item = $computerByDn[$dn]
        $type = Get-MtAnssiAdMaesterManagedType -Computer $item -DistinguishedName $dn `
            -Listed $listed
        if (-not $type -and -not $found.ContainsKey($dn)) { continue }
        $accounts.Add((Merge-MtAnssiAdManagedAccount -Computer $item -Searched $found[$dn] `
                    -Service $listed[$dn] -MaesterType $type))
    }
    return $accounts.ToArray()
}
