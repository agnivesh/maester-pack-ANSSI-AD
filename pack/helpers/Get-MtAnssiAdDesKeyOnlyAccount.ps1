function Get-MtAnssiAdDesKeyOnlyAccount {
    <#
    .SYNOPSIS
    Finds user, computer, and managed service accounts restricted to Kerberos DES encryption.

    .DESCRIPTION
    An account, enabled or disabled, is returned with Assessed true when USE_DES_KEY_ONLY
    (0x200000) is set. Managed service accounts that also appear in Computers are deduplicated by
    distinguishedName or objectSid and tagged as MSA, using the Computer entry's
    userAccountControl and reporting fields when ServiceAccounts lacks them. A standalone MSA in
    Computers is tagged as MSA when the pack's own managed-account search (ManagedAccount)
    names its distinguished name, or when its ObjectClass (which Maester's Computers entries do
    not return) is an MSA class. Returns Account and deduplicated Total count.

    .PARAMETER User
    The user accounts, as collected for the Users category.

    .PARAMETER Computer
    The computer accounts, as collected for the Computers category.

    .PARAMETER ServiceAccount
    The managed service accounts, as collected for the ServiceAccounts category.

    .PARAMETER ManagedAccount
    The managed service accounts of the pack's own search (Read-MtAnssiAdManagedServiceAccount).

    .EXAMPLE
    Get-MtAnssiAdDesKeyOnlyAccount -User $adState.Users -Computer $adState.Computers `
        -ServiceAccount $adState.ServiceAccounts -ManagedAccount $read.Account
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $User,

        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Computer,

        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $ServiceAccount,

        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $ManagedAccount
    )

    $managedDn = @($ManagedAccount |
            ForEach-Object { [string]$_.DistinguishedName } | Where-Object { $_ })
    $computerUac = Get-MtAnssiAdComputerUacMap -Computer $Computer
    $seen = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    $found = [System.Collections.Generic.List[object]]::new()
    $total = 0
    $accountsByType = [ordered]@{ User = $User; MSA = $ServiceAccount; Computer = $Computer }
    foreach ($type in $accountsByType.Keys) {
        foreach ($item in $accountsByType[$type]) {
            $fallbackUac = $null
            $fallbackItem = $null
            $itemType = $type
            if ($type -ne 'User') {
                $status = Get-MtAnssiAdUnseenFallbackUac -Item $item -Seen $seen `
                    -ComputerUac $computerUac
                if ($status.IsDuplicate) { continue }
                $fallbackUac = $status.FallbackUac
                $fallbackItem = $status.FallbackItem
                if ($type -eq 'Computer') {
                    $itemType = Get-MtAnssiAdComputerAccountType -Item $item -ManagedDn $managedDn
                }
            }
            $total++
            $desOnly = Get-MtAnssiAdDesKeyOnlyFlag -Item $item -Type $itemType `
                -FallbackUac $fallbackUac
            if ($desOnly -eq $false) { continue }
            $found.Add((Get-MtAnssiAdDesKeyOnlyRow -Item $item -Type $itemType `
                        -FallbackItem $fallbackItem -Assessed ($desOnly -eq $true)))
        }
    }
    return [PSCustomObject]@{
        Account = $found.ToArray()
        Total   = $total
    }
}
