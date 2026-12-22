# Builds the bytes of self-relative security descriptors for the unit tests (MS-DTYP 2.4.6): an
# owner SID, then a DACL of the entries given. Dot-source it in a BeforeAll block.

function ConvertTo-BinarySid {
    param([string] $Sid)
    $parts = $Sid -split '-'
    if ($parts.Count -lt 4 -or $parts[0] -ne 'S') {
        throw "Invalid SID '$Sid' passed to ConvertTo-BinarySid."
    }
    $bytes = [System.Collections.Generic.List[byte]]::new()
    $bytes.Add([byte]$parts[1])
    $bytes.Add([byte]($parts.Count - 3))
    $authority = [uint64]$parts[2]
    for ($shift = 40; $shift -ge 0; $shift -= 8) {
        $bytes.Add([byte](($authority -shr $shift) -band 0xff))
    }
    for ($index = 3; $index -lt $parts.Count; $index++) {
        $bytes.AddRange([BitConverter]::GetBytes([uint32]$parts[$index]))
    }
    , $bytes.ToArray()
}

function ConvertTo-BinaryAce {
    param([hashtable] $Entry)
    $body = [System.Collections.Generic.List[byte]]::new()
    $mask = 0x20
    if ($Entry.ContainsKey('Mask')) { $mask = $Entry.Mask }
    $body.AddRange([BitConverter]::GetBytes([uint32]$mask))
    if ($Entry.Type -in 5, 6, 11, 12) {
        $objectFlags = 0
        if ($Entry.ObjectType) { $objectFlags = $objectFlags -bor 1 }
        if ($Entry.InheritedObjectType) { $objectFlags = $objectFlags -bor 2 }
        $body.AddRange([BitConverter]::GetBytes([uint32]$objectFlags))
        if ($Entry.ObjectType) { $body.AddRange(([guid]$Entry.ObjectType).ToByteArray()) }
        if ($Entry.InheritedObjectType) {
            $body.AddRange(([guid]$Entry.InheritedObjectType).ToByteArray())
        }
    }
    $body.AddRange((ConvertTo-BinarySid -Sid $Entry.Sid))
    if ($Entry.ContainsKey('Extra')) { $body.AddRange([byte[]]::new($Entry.Extra)) }
    $ace = [System.Collections.Generic.List[byte]]::new()
    $ace.Add([byte]$Entry.Type)
    $ace.Add([byte]$Entry.Flags)
    $ace.AddRange([BitConverter]::GetBytes([uint16](4 + $body.Count)))
    $ace.AddRange($body)
    , $ace.ToArray()
}

function ConvertTo-BinaryDescriptor {
    param([object[]] $Ace = @(), [switch] $NoDacl, [string] $Owner = 'S-1-5-32-544')
    $header = [System.Collections.Generic.List[byte]]::new()
    $header.AddRange([byte[]](1, 0, 4, 0x80))
    $ownerBytes = ConvertTo-BinarySid -Sid $Owner
    $header.AddRange([BitConverter]::GetBytes([uint32]20))
    $header.AddRange([BitConverter]::GetBytes([uint32]0))
    $header.AddRange([BitConverter]::GetBytes([uint32]0))
    $daclOffset = 0
    if (-not $NoDacl) { $daclOffset = 20 + $ownerBytes.Length }
    $header.AddRange([BitConverter]::GetBytes([uint32]$daclOffset))
    $header.AddRange($ownerBytes)
    if (-not $NoDacl) {
        $entries = [System.Collections.Generic.List[byte]]::new()
        foreach ($item in $Ace) { $entries.AddRange((ConvertTo-BinaryAce -Entry $item)) }
        $header.AddRange([byte[]](2, 0))
        $header.AddRange([BitConverter]::GetBytes([uint16](8 + $entries.Count)))
        $header.AddRange([BitConverter]::GetBytes([uint16]$Ace.Count))
        $header.AddRange([byte[]](0, 0))
        $header.AddRange($entries)
    }
    , $header.ToArray()
}
