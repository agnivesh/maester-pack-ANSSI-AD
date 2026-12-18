# Builds msDS-KeyCredentialLink values as the directory returns them: B:<hex length>:<hex>:<DN>.
# MS-ADTS 2.2.20: a 4-byte version (0x200), then entries of Length (2 bytes), Identifier (1 byte)
# and Value, sorted by identifier.
function New-KeyCredentialValue {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
        'PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Builds a test value in memory and changes no system state.')]
    param(
        [string] $OwnerDn = 'CN=owner,DC=contoso,DC=com',
        [int] $Usage = 1,
        [int] $Source = 0,
        [guid] $Device = [guid]::Empty,
        [datetime] $Created = [datetime]::new(2026, 3, 1, 0, 0, 0, [DateTimeKind]::Utc),
        [AllowNull()] [object] $CreatedTicks = $null,
        [byte[]] $ExtraEntry = @(),
        [string[]] $Omit = @(),
        [switch] $NoUsage,
        [switch] $Truncate,
        [int] $Version = 0x200
    )
    $entries = [ordered]@{
        '1' = [byte[]]@(1..32)
        '3' = [byte[]]@(7, 7, 7, 7)
        '4' = [byte[]]@($Usage)
        '5' = [byte[]]@($Source)
        '6' = $Device.ToByteArray()
        '9' = [BitConverter]::GetBytes($Created.ToFileTimeUtc())
    }
    if ($null -ne $CreatedTicks) { $entries['9'] = [BitConverter]::GetBytes([long]$CreatedTicks) }
    if ($NoUsage) { $entries.Remove('4') }
    foreach ($id in $Omit) { $entries.Remove($id) }
    $bytes = [System.Collections.Generic.List[byte]]::new()
    $bytes.AddRange([BitConverter]::GetBytes([uint32]$Version))
    foreach ($id in $entries.Keys) {
        $bytes.AddRange([BitConverter]::GetBytes([uint16]$entries[$id].Length))
        $bytes.Add([byte][int]$id)
        $bytes.AddRange([byte[]]$entries[$id])
    }
    $bytes.AddRange([byte[]]$ExtraEntry)
    $blob = $bytes.ToArray()
    if ($Truncate) { $blob = $blob[0..($blob.Length - 4)] }
    $hex = -join ($blob | ForEach-Object { $_.ToString('X2') })
    "B:$($hex.Length):${hex}:$OwnerDn"
}
