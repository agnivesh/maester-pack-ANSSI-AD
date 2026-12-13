function ConvertTo-MtAnssiAdPrivilegedAccount {
    <#
    .SYNOPSIS
    Merges the paths to the privileged accounts into one object per account.

    .DESCRIPTION
    An account can be reached through several privileged groups and through several links
    (member or primary group). Returns one object per account, by distinguished name without
    regard to case, with DistinguishedName, Kind, Item, Group (the privileged groups that reach
    it, sorted) and Link (Member and or PrimaryGroup, sorted).

    .PARAMETER Hit
    Objects with Entry (an index entry), Group (the name of a privileged group) and Link.

    .EXAMPLE
    ConvertTo-MtAnssiAdPrivilegedAccount -Hit $hits

    Returns the privileged accounts.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Hit
    )

    $merged = [ordered]@{}
    foreach ($path in $Hit) {
        $dn = [string]$path.Entry.Item.DistinguishedName
        $key = $dn.ToLowerInvariant()
        if (-not $merged.Contains($key)) {
            $merged[$key] = @{
                Dn    = $dn
                Entry = $path.Entry
                Group = [System.Collections.Generic.SortedSet[string]]::new(
                    [System.StringComparer]::OrdinalIgnoreCase)
                Link  = [System.Collections.Generic.SortedSet[string]]::new()
            }
        }
        $null = $merged[$key].Group.Add([string]$path.Group)
        $null = $merged[$key].Link.Add([string]$path.Link)
    }

    foreach ($account in $merged.Values) {
        [pscustomobject]@{
            DistinguishedName = $account.Dn
            Kind              = $account.Entry.Kind
            Item              = $account.Entry.Item
            Group             = [string[]]@($account.Group)
            Link              = [string[]]@($account.Link)
        }
    }
}
