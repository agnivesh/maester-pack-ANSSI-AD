function Get-MtAnssiAdAccountIdentityKey {
    <#
    .SYNOPSIS
    Returns normalized distinguishedName and objectSid keys for deduplicating directory accounts.

    .PARAMETER Item
    A collected account object.

    .EXAMPLE
    Get-MtAnssiAdAccountIdentityKey -Item $account
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [AllowNull()]
        [object] $Item
    )

    if ($null -eq $Item) { return [string[]]@() }
    $keys = [System.Collections.Generic.List[string]]::new()
    if (-not [string]::IsNullOrWhiteSpace($Item.DistinguishedName)) {
        $keys.Add("dn:$($Item.DistinguishedName)")
    }
    $sid = if ($null -ne $Item.Sid -and $null -ne $Item.Sid.PSObject.Properties['Value']) {
        [string]$Item.Sid.Value
    }
    else {
        [string]$Item.Sid
    }
    if (-not [string]::IsNullOrWhiteSpace($sid)) {
        $keys.Add("sid:$sid")
    }
    return $keys.ToArray()
}
