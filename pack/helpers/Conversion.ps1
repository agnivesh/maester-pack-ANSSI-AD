function ConvertFrom-MtAnssiAdBinaryAce {
    <#
    .SYNOPSIS
    Reads one access control entry from the bytes of a security descriptor.

    .DESCRIPTION
    Reads the entry that starts at the given offset: its type, flags, access mask and, for object
    entries (types 5, 6, 11 and 12), the object type and inherited object type GUIDs that the
    object flags announce, then the trustee SID. Inherits is true for an entry that every level
    below inherits (CONTAINER_INHERIT without NO_PROPAGATE_INHERIT), and ReachesChildren for one
    that the direct children inherit, at least (CONTAINER_INHERIT). Types 0 and 5 are Allow, 1
    and 6 are Deny. The callback types carry a condition that is not evaluated: 9 and 11 are read
    as Allow and 10 and 12 as ConditionalDeny, all with Conditional set. A compound allow entry
    (4) throws, because its grant cannot be read. Any other type is returned as Other with no Sid.
    The caller checks that the entry size fits in the bytes. Throws when the SID, its
    sub-authorities included, does not fit in the entry.

    .PARAMETER Bytes
    The bytes of the security descriptor.

    .PARAMETER Offset
    The position of the entry in the bytes.

    .PARAMETER Index
    The position of the entry in the DACL, returned as Index.

    .EXAMPLE
    ConvertFrom-MtAnssiAdBinaryAce -Bytes $descriptor -Offset 48 -Index 0

    Returns the first entry of a DACL that starts at position 40.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [byte[]] $Bytes,

        [Parameter(Mandatory)]
        [int] $Offset,

        [Parameter(Mandatory)]
        [int] $Index
    )

    $aceType = $Bytes[$Offset]
    $aceFlags = $Bytes[$Offset + 1]
    $size = [int][BitConverter]::ToUInt16($Bytes, $Offset + 2)
    if ($aceType -eq 4) {
        throw "Entry $Index is a compound allow entry: its grant cannot be read."
    }
    $type = @{
        0 = 'Allow'; 5 = 'Allow'; 9 = 'Allow'; 11 = 'Allow'
        1 = 'Deny'; 6 = 'Deny'; 10 = 'ConditionalDeny'; 12 = 'ConditionalDeny'
    }[[int]$aceType]
    if ($null -eq $type) { $type = 'Other' }
    $conditional = $aceType -in 9, 10, 11, 12

    $objectType = ''
    $inheritedObjectType = ''
    $sidOffset = $Offset + 8
    if ($aceType -in 5, 6, 11, 12) {
        $objectAce = Read-MtAnssiAdObjectAceGuid -Bytes $Bytes -Offset $Offset `
            -End ($Offset + $size) -Index $Index
        $objectType = $objectAce.ObjectType
        $inheritedObjectType = $objectAce.InheritedObjectType
        $sidOffset = $objectAce.SidOffset
    }

    $sid = $null
    if ($type -ne 'Other') {
        if ($sidOffset + 8 -gt $Offset + $size) {
            throw "The SID of entry $Index does not fit in the entry."
        }
        $sidEnd = $sidOffset + 8 + 4 * [int]$Bytes[$sidOffset + 1]
        if ($sidEnd -gt $Offset + $size) {
            throw "The SID of entry $Index does not fit in the entry."
        }
        $sid = Get-MtAnssiAdSidAt -Bytes $Bytes -Offset $sidOffset
    }

    [PSCustomObject]@{
        Index               = $Index
        Type                = $type
        AceType             = [int]$aceType
        Mask                = [BitConverter]::ToUInt32($Bytes, $Offset + 4)
        ObjectType          = $objectType
        InheritedObjectType = $inheritedObjectType
        Inherits            = ($aceFlags -band 0x06) -eq 0x02
        ReachesChildren     = [bool]($aceFlags -band 0x02)
        InheritOnly         = [bool]($aceFlags -band 0x08)
        IsInherited         = [bool]($aceFlags -band 0x10)
        Conditional         = $conditional
        Sid                 = $sid
    }
}

function ConvertFrom-MtAnssiAdEntraKerberosKeyword {
    <#
    .SYNOPSIS
    Reads the SID of the Microsoft Entra Kerberos server computer account from the keywords of its
    service connection point.

    .DESCRIPTION
    Microsoft Entra Kerberos stores metadata about its server objects in the keywords attribute of
    the serviceConnectionPoint CN=900274c4-b7d2-43c8-90ee-00a9f650e335,CN=AzureAD,CN=System.
    Microsoft does not document the format. The text is JSON with a ComputerAccountSid field (the
    format that PingCastle reads), so it is parsed as JSON and every other form is refused.

    Returns the SID, or $null when it cannot be told: no value, a value that is not a JSON object,
    no ComputerAccountSid, a value that is not a SID of the domain with a RID (a SID of another
    domain is refused), or several different SIDs in the values.

    .PARAMETER Keyword
    The values of the keywords attribute.

    .PARAMETER DomainSid
    The SID of the scanned domain, such as S-1-5-21-1-2-3.

    .EXAMPLE
    ConvertFrom-MtAnssiAdEntraKerberosKeyword -Keyword $values -DomainSid 'S-1-5-21-1-2-3'

    Returns S-1-5-21-1-2-3-1105 for a value holding that ComputerAccountSid.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [string[]] $Keyword,

        [Parameter(Mandatory)]
        [string] $DomainSid
    )

    $pattern = '^' + [regex]::Escape($DomainSid) + '-[1-9]\d{0,9}$'
    $found = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($text in $Keyword) {
        try {
            $parsed = ConvertFrom-Json -InputObject $text -NoEnumerate -ErrorAction Stop
        } catch {
            Write-Verbose 'A keywords value of the Entra Kerberos connection point is not JSON.'
            continue
        }
        if ($parsed -isnot [System.Management.Automation.PSCustomObject]) { continue }
        $sid = $parsed.PSObject.Properties['ComputerAccountSid']
        if ($null -eq $sid -or $sid.Value -isnot [string]) { continue }
        if ($sid.Value -cmatch $pattern) { $null = $found.Add($sid.Value) }
    }

    if ($found.Count -ne 1) { return $null }
    return @($found)[0]
}

function ConvertFrom-MtAnssiAdFileTime {
    <#
    .SYNOPSIS
    Converts the value of a date attribute that LDAP returns as a FILETIME.

    .DESCRIPTION
    Attributes such as pwdLastSet and lastLogonTimestamp hold the number of 100 nanosecond
    intervals since 1601-01-01 UTC. Returns Read, $true when the attribute held one value that is
    a valid date or 0, and Date, the UTC date, or $null for 0 (the date was never set) and for a
    value that was not read: an absent value, one that is not a number, negative, beyond the last
    date that .NET can show, or one of several.

    .PARAMETER Value
    The values that the directory returned for the attribute, as text.

    .EXAMPLE
    ConvertFrom-MtAnssiAdFileTime -Value '0'

    Returns Read $true and Date $null: the password was never set.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Value
    )

    $unread = [pscustomobject]@{ Read = $false; Date = $null }
    if ($null -eq $Value -or @($Value).Count -ne 1) { return $unread }
    $ticks = [long]0
    $isNumber = [long]::TryParse([string]$Value[0], [System.Globalization.NumberStyles]::Integer,
        [System.Globalization.CultureInfo]::InvariantCulture, [ref]$ticks)
    if (-not $isNumber -or $ticks -lt 0) { return $unread }
    if ($ticks -eq 0) { return [pscustomobject]@{ Read = $true; Date = $null } }
    # [datetime]::MaxValue in FILETIME ticks; anything above cannot be shown.
    if ($ticks -gt 2650467743999999999) { return $unread }
    return [pscustomobject]@{ Read = $true; Date = [datetime]::FromFileTimeUtc($ticks) }
}

function ConvertFrom-MtAnssiAdGpLink {
    <#
    .SYNOPSIS
    Splits a gPLink value into its group policy links.

    .DESCRIPTION
     A gPLink value is a sequence of [LDAP://<GPO distinguished name>;<options>] entries.
    Returns Link, one object per entry with the GPO distinguished name and the Disabled (option
    bit 0x1) and Enforced (option bit 0x2) flags (Microsoft Learn, Group Policy scope), and
    Unparsed, the text that is not a link entry, without the spaces around it: empty when
    everything was read. A caller counts the container as not assessed otherwise. A name may
    hold ';' and ']': an entry ends at the first ';', digits and ']' in a row. Spaces after a
    comma that separates two components are removed, as the directory writes names without them.
    An option number of any length is read.

    .PARAMETER Value
    The gPLink value.

    .EXAMPLE
    ConvertFrom-MtAnssiAdGpLink -Value '[LDAP://cn={1},cn=policies,cn=system,DC=x;2]'

    Returns the link to cn={1},cn=policies,cn=system,DC=x, enforced and enabled.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()]
        [AllowEmptyString()]
        [string] $Value
    )

    $pattern = '\[LDAP://((?:(?!\[LDAP://).)+?);(\d+)\]'
    $link = foreach ($match in [regex]::Matches([string]$Value, $pattern, 'IgnoreCase')) {
        # The options are a decimal number of any length. Its two lowest bits depend only on
        # the last two digits, because 100 is divisible by 4.
        $digits = $match.Groups[2].Value
        $options = [int]$digits.Substring([Math]::Max(0, $digits.Length - 2))
        [PSCustomObject]@{
            Gpo      = $match.Groups[1].Value -replace '(?<=[^\\](?:\\\\)*,)\s+', ''
            Disabled = [bool]($options -band 1)
            Enforced = [bool]($options -band 2)
        }
    }
    return [PSCustomObject]@{
        Link     = @($link)
        Unparsed = [regex]::Replace([string]$Value, $pattern, '', 'IgnoreCase').Trim()
    }
}

function ConvertTo-MtAnssiAdUserAccountControl {
    <#
    .SYNOPSIS
    Converts a collected userAccountControl value to a number, or nothing when it was not read.

    .DESCRIPTION
    Every user and computer account has exactly one account type flag in userAccountControl, such
    as WORKSTATION_TRUST_ACCOUNT or SERVER_TRUST_ACCOUNT, so a real value is never 0. The collector
    converts a value it could not read to 0, so 0 means the value is unknown. This returns the
    value as a number, or nothing when it is missing, 0, negative or not a single number. A caller
    must then treat the account as not assessed instead of reading its flags as cleared.

    .PARAMETER Value
    The UserAccountControl value of a collected account.

    .EXAMPLE
    ConvertTo-MtAnssiAdUserAccountControl -Value $computer.UserAccountControl

    Returns 532480 for a typical writable domain controller, and nothing for 0 or $null.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [AllowNull()]
        [object] $Value
    )

    $number = 0
    if (-not [int]::TryParse([string]$Value, [ref]$number) -or $number -le 0) {
        return $null
    }
    return $number
}

function ConvertFrom-MtAnssiAdKrbtgtRow {
    <#
    .SYNOPSIS
    Gives the rows of the pack's search for krbtgt_ accounts the form of Maester's users.

    .DESCRIPTION
    Returns one object per row with DistinguishedName, SamAccountName, Enabled, Created and
    PasswordLastSet (UTC), as Get-MtAnssiAdRodcKrbtgt reads them. A value that was not read is
    $null; so is the date of a password that was never set. A row whose objectClass shows
    something other than a user, or a computer, is left out. A row whose objectClass was not read
    is kept: it could be a user.

    .PARAMETER Row
    The rows of Search-MtAnssiAdLdap with objectClass, sAMAccountName, userAccountControl,
    whenCreated and pwdLastSet.

    .EXAMPLE
    ConvertFrom-MtAnssiAdKrbtgtRow -Row $rows

    Returns the users among the rows.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Row
    )

    $styles = [System.Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal'
    $invariant = [System.Globalization.CultureInfo]::InvariantCulture
    foreach ($item in $Row) {
        $class = @($item.Attribute['objectClass'] | Where-Object { $_ })
        if ($class.Count -gt 0 -and ($class -notcontains 'user' -or $class -contains 'computer')) {
            continue
        }

        $flags = ConvertTo-MtAnssiAdUserAccountControl `
            -Value @($item.Attribute['userAccountControl'])[0]
        $created = [datetime]::MinValue
        $isDate = [datetime]::TryParseExact(
            ([string]@($item.Attribute['whenCreated'])[0] -replace '\..*$'), 'yyyyMMddHHmmss',
            $invariant, $styles, [ref]$created)
        $ticks = 0L
        $null = [long]::TryParse([string]@($item.Attribute['pwdLastSet'])[0], [ref]$ticks)
        [pscustomobject]@{
            DistinguishedName = [string]$item.DistinguishedName
            SamAccountName    = [string]@($item.Attribute['sAMAccountName'])[0]
            Enabled           = if ($null -ne $flags) { ($flags -band 2) -eq 0 }
            Created           = if ($isDate) { $created }
            PasswordLastSet   = if ($ticks -gt 0) { [datetime]::FromFileTimeUtc($ticks) }
        }
    }
}

function ConvertTo-MtAnssiAdOneLine {
    <#
    .SYNOPSIS
    Puts a text, such as an error message, on one line of limited length.

    .DESCRIPTION
    Replaces every run of white space, line breaks included, with one space, trims the ends and
    cuts the text at MaxLength characters, followed by '...' when it was longer. The result is
    not escaped for markdown.

    .PARAMETER Text
    The text.

    .PARAMETER MaxLength
    The most characters kept.

    .EXAMPLE
    ConvertTo-MtAnssiAdOneLine -Text $_.Exception.Message -MaxLength 200

    Returns the message on one line.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $Text,

        [Parameter(Mandatory)]
        [int] $MaxLength
    )

    $line = ($Text -replace '\s+', ' ').Trim()
    if ($line.Length -gt $MaxLength) { $line = $line.Substring(0, $MaxLength) + '...' }
    return $line
}

function ConvertFrom-MtAnssiAdSecurityRow {
    <#
    .SYNOPSIS
    Reads the owner and the DACL entries of an object that the pack's search returned.

    .DESCRIPTION
    Takes one row of Search-MtAnssiAdLdap read with the SD flags control and nTSecurityDescriptor
    as a binary attribute, and returns DistinguishedName, Name, ObjectClass, OwnerSid, Ace (the
    DACL entries of Get-MtAnssiAdSecurityDescriptorAce), Attribute (the row's values) and Problem.

    An object whose descriptor cannot be judged is never taken for one without a dangerous
    entry: Ace stays $null and Problem says why, when the server returned no descriptor (the
    identity may lack the right to read it) or the descriptor does not parse cleanly (an offset
    or a size outside the bytes, no DACL, an entry that cannot be read); OwnerSid is then $null
    too. The error is kept on one line. An empty DACL gives an empty Ace list, not $null.

    An owner that was not returned (owner offset 0) leaves the object not assessed too: Ace
    $null and a Problem, since an owner can always rewrite the DACL. With OwnerOnly, the DACL is
    not read (the search asked for the owner alone). In full mode, an object whose objectClass
    was not returned is not assessed either. One of a class the pack does not know keeps its Ace
    and has a Problem when an entry cannot be judged (Get-MtAnssiAdClassProblem): it is partly
    assessed. A caller therefore judges the objects whose Ace is not $null, and counts those with
    a Problem as not assessed; an object can be in both.

    .PARAMETER Row
    One object returned by Search-MtAnssiAdLdap.

    .PARAMETER OwnerOnly
    Read the owner alone.

    .EXAMPLE
    ConvertFrom-MtAnssiAdSecurityRow -Row $row

    Returns the owner and the DACL entries of the object, or the reason they cannot be judged.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $Row,

        [switch] $OwnerOnly
    )

    $result = [pscustomobject]@{
        DistinguishedName = [string]$Row.DistinguishedName
        Name              = [string]@($Row.Attribute['name'])[0]
        ObjectClass       = [string[]]@($Row.Attribute['objectClass'] | Where-Object { $_ })
        OwnerSid          = $null
        Ace               = $null
        Attribute         = $Row.Attribute
        Problem           = $null
    }
    if (-not $result.Name) {
        $result.Name = Get-MtAnssiAdRdnValue -DistinguishedName $result.DistinguishedName
    }
    $descriptor = @($Row.Attribute['nTSecurityDescriptor'])[0]
    if ($null -eq $descriptor) {
        $result.Problem = 'The security descriptor was not returned: the identity may lack the ' +
        'right to read it.'
        return $result
    }

    try {
        $result.OwnerSid = Get-MtAnssiAdSecurityDescriptorOwnerSid -Descriptor $descriptor
        if (-not $OwnerOnly) {
            $result.Ace = @(Get-MtAnssiAdSecurityDescriptorAce -Descriptor $descriptor)
        }
    } catch {
        $result.OwnerSid = $null
        $message = ConvertTo-MtAnssiAdOneLine -Text $_.Exception.Message -MaxLength 200
        $result.Problem = "The security descriptor cannot be read: $message"
        return $result
    }
    if (-not $result.OwnerSid) {
        $result.Ace = $null
        $result.Problem = 'The security descriptor names no owner.'
    } elseif (-not $OwnerOnly) {
        $result.Problem = Get-MtAnssiAdClassProblem -ObjectClass $result.ObjectClass `
            -Ace $result.Ace
        if ($result.ObjectClass.Count -eq 0) { $result.Ace = $null }
    }
    return $result
}

function ConvertFrom-MtAnssiAdSidByte {
    <#
    .SYNOPSIS
    Converts the binary form of a SID, as the directory stores objectSid, to its string form.

    .DESCRIPTION
    A binary SID (MS-DTYP 2.4.2.2) holds the revision (1), the number of sub-authorities (at most
    15), the identifier authority (6 bytes, most significant first) and the sub-authorities
    (4 bytes each, least significant first). The pack decodes it itself because the .NET class
    SecurityIdentifier throws on every platform but Windows.

    Returns $null when the bytes are not such a SID: no bytes, another revision, more than 15
    sub-authorities, or a length that does not match the number of sub-authorities.

    .PARAMETER Byte
    The binary SID.

    .EXAMPLE
    ConvertFrom-MtAnssiAdSidByte -Byte $row.Attribute['objectSid'][0]

    Returns, for example, S-1-5-32-554.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [byte[]] $Byte
    )

    if ($null -eq $Byte -or $Byte.Length -lt 8 -or $Byte[0] -ne 1) { return $null }
    $count = [int]$Byte[1]
    if ($count -gt 15 -or $Byte.Length -ne 8 + 4 * $count) { return $null }

    $authority = [uint64]0
    foreach ($index in 2..7) { $authority = $authority * 256 + $Byte[$index] }
    $parts = [System.Collections.Generic.List[string]]::new()
    $parts.Add("S-1-$authority")
    for ($index = 0; $index -lt $count; $index++) {
        $parts.Add([string][BitConverter]::ToUInt32($Byte, 8 + 4 * $index))
    }
    return $parts -join '-'
}

function ConvertFrom-MtAnssiAdSidValue {
    <#
    .SYNOPSIS
    Returns the text of a SID value from Maester's collected data, whatever form it has.

    .DESCRIPTION
    Maester returns a SID as a SecurityIdentifier on Windows, as an object with a Value property
    elsewhere, and as the raw bytes when it could not decode them (ConvertFrom-MtAnssiAdSidByte
    reads those). Text is returned as it is. Returns $null for no value, bytes that are not a
    SID, or an empty Value.

    .PARAMETER Value
    The SID value, for example the Sid property of a collected trust.

    .EXAMPLE
    ConvertFrom-MtAnssiAdSidValue -Value $trust.Sid

    Returns, for example, S-1-5-21-1-2-3.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [object] $Value
    )

    if ($Value -is [byte[]]) { return ConvertFrom-MtAnssiAdSidByte -Byte $Value }
    if ($null -ne $Value -and $null -ne $Value.PSObject.Properties['Value']) {
        $Value = $Value.Value
    }
    $text = [string]$Value
    if ($text) { return $text }
    return $null
}

function ConvertTo-MtAnssiAdEncryptionTypeText {
    <#
    .SYNOPSIS
    Describes a msDS-SupportedEncryptionTypes value in words.

    .DESCRIPTION
    Lists the Kerberos encryption types and features whose bit is set, followed by the value in
    hexadecimal, for example 'RC4, AES128, AES256 (0x1C)'. The bits are those of MS-KILE 2.2.7:
    the encryption types, and the feature flags FAST, compound identity, claims and resource SID
    compression, which are not encryption types. Bits it does not know are named 'other bits'.
    An empty value or 0 gives 'Not set'; text that is not a number is given back as such.

    .PARAMETER Value
    The value of msDS-SupportedEncryptionTypes, as a number or as text.

    .EXAMPLE
    ConvertTo-MtAnssiAdEncryptionTypeText -Value 28

    Returns 'RC4, AES128, AES256 (0x1C)'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [object] $Value
    )

    $text = [string]$Value
    $number = 0
    if ([string]::IsNullOrEmpty($text)) { return 'Not set' }
    if (-not [int]::TryParse($text, [ref]$number)) { return "Not a number: $text" }
    if ($number -eq 0) { return 'Not set' }

    $types = @(
        @{ Bit = 1; Name = 'DES-CBC-CRC' }
        @{ Bit = 2; Name = 'DES-CBC-MD5' }
        @{ Bit = 4; Name = 'RC4' }
        @{ Bit = 8; Name = 'AES128' }
        @{ Bit = 16; Name = 'AES256' }
        @{ Bit = 32; Name = 'AES session keys' }
        @{ Bit = 0x40; Name = 'AES128-SHA256' }
        @{ Bit = 0x80; Name = 'AES256-SHA384' }
        @{ Bit = 0x10000; Name = 'FAST supported' }
        @{ Bit = 0x20000; Name = 'compound identity supported' }
        @{ Bit = 0x40000; Name = 'claims supported' }
        @{ Bit = 0x80000; Name = 'resource SID compression disabled' }
    )
    $parts = [System.Collections.Generic.List[string]]::new()
    foreach ($type in $types) {
        if (($number -band $type.Bit) -ne 0) { $parts.Add($type.Name) }
    }
    if (($number -band (-bnot 0xF00FF)) -ne 0) { $parts.Add('other bits') }

    return '{0} (0x{1:X})' -f ($parts -join ', '), $number
}

function ConvertTo-MtAnssiAdFunctionalLevel {
    <#
    .SYNOPSIS
    Converts a collected forest or domain mode to its functional level number.

    .DESCRIPTION
    The collector stores the mode as a name for the levels it knows (Windows2000Forest to
    Windows2016Forest, Windows2025Forest, or the Domain equivalents) and as the plain number for
    other newer levels. This returns the number for a known name, the number itself for a newer
    level, and nothing when the mode is missing or not recognized.

    Levels: 0 Windows 2000, 1 Windows Server 2003 interim, 2 Windows Server 2003,
    3 Windows Server 2008, 4 Windows Server 2008 R2, 5 Windows Server 2012,
    6 Windows Server 2012 R2, 7 Windows Server 2016, 10 Windows Server 2025.

    .PARAMETER Mode
    The ForestMode or DomainMode value of the collected state.

    .EXAMPLE
    ConvertTo-MtAnssiAdFunctionalLevel -Mode 'Windows2008R2Forest'

    Returns 4.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [AllowNull()]
        [object] $Mode
    )

    $levelByName = @{
        Windows2000        = 0
        Windows2003Interim = 1
        Windows2003        = 2
        Windows2008        = 3
        Windows2008R2      = 4
        Windows2012        = 5
        Windows2012R2      = 6
        Windows2016        = 7
        Windows2025        = 10
    }
    $text = ([string]$Mode) -replace '(Forest|Domain)$', ''
    if ($levelByName.ContainsKey($text)) {
        return $levelByName[$text]
    }

    $number = 0
    if ([int]::TryParse($text, [ref]$number) -and $number -ge 0) {
        return $number
    }

    Write-Verbose "Functional level not recognized: $Mode"
    return $null
}

function ConvertTo-MtAnssiAdGroupMemberTable {
    <#
    .SYNOPSIS
    Turns the group rows of the pack's search into a table of their members.

    .DESCRIPTION
    Returns a hashtable, whose keys ignore case, from the distinguished name of each group to
    the array of its member values. A group whose member attribute was not returned, because it
    has no member, gets an empty array. Empty values are left out. The values are read in a
    plain loop: a member list can hold hundreds of thousands of values.

    .PARAMETER Row
    The rows returned by Search-MtAnssiAdLdap for (objectClass=group) with member.

    .EXAMPLE
    ConvertTo-MtAnssiAdGroupMemberTable -Row $groups

    Returns @{ 'CN=Domain Admins,...' = @('CN=alice,...') }.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Row
    )

    $member = @{}
    foreach ($item in $Row) {
        $values = [System.Collections.Generic.List[string]]::new()
        foreach ($value in $item.Attribute['member']) {
            if ($value) { $values.Add([string]$value) }
        }
        $member[[string]$item.DistinguishedName] = $values.ToArray()
    }
    return $member
}

function ConvertTo-MtAnssiAdGroupSecurity {
    <#
    .SYNOPSIS
    Completes the permissions of a known group that hides its class from the identity that read.

    .DESCRIPTION
    Which rights an entry gives depends on the class of the object, so the pack judges no object
    without one. For an object that is known to be a group by other means, reads the descriptor
    again as that of a group. An object with a class, or without a descriptor, is returned as it
    is. Use the result to look for rights only: the object that was read keeps its Problem, so
    that the check does not pass.

    .PARAMETER Object
    The objects, as Read-MtAnssiAdPermission returns them.

    .EXAMPLE
    ConvertTo-MtAnssiAdGroupSecurity -Object $read.Object

    Returns the objects with the entries of their DACL in Ace.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [object[]] $Object
    )

    foreach ($item in $Object) {
        if (@($item.ObjectClass).Count -gt 0 -or -not $item.OwnerSid) { $item; continue }
        $attribute = $item.Attribute.Clone()
        $attribute['objectClass'] = @('top', 'group')
        ConvertFrom-MtAnssiAdSecurityRow -Row ([pscustomobject]@{
                DistinguishedName = $item.DistinguishedName; Attribute = $attribute })
    }
}

function ConvertTo-MtAnssiAdLdapUser {
    <#
    .SYNOPSIS
    Converts the attribute values of one user account read over LDAP to a row with typed values.

    .DESCRIPTION
    Returns DistinguishedName, Name (sAMAccountName), UserAccountControl and PrimaryGroupId. The
    two numbers are integers. A value that was not returned, is empty, is not a whole 32-bit
    number, or has several values where the attribute holds one, is $null, never 0: the caller
    must count the account as not assessed rather than read a value the directory did not give.

    Attribute names are matched whatever their case.

    .PARAMETER DistinguishedName
    The distinguished name of the entry.

    .PARAMETER Attribute
    A dictionary of attribute name to the values returned, as text.

    .EXAMPLE
    ConvertTo-MtAnssiAdLdapUser -DistinguishedName $dn -Attribute @{ primaryGroupID = @('513') }

    Returns a row whose PrimaryGroupId is 513 and whose UserAccountControl and Name are $null.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()]
        [AllowEmptyString()]
        [string] $DistinguishedName,

        [AllowNull()]
        [System.Collections.IDictionary] $Attribute
    )

    # A PowerShell hashtable matches its keys whatever their case.
    $single = @{}
    if ($null -ne $Attribute) {
        foreach ($key in $Attribute.Keys) {
            $values = @($Attribute[$key])
            $single[[string]$key] = if ($values.Count -eq 1) { [string]$values[0] } else { $null }
        }
    }

    $number = @{}
    foreach ($name in 'userAccountControl', 'primaryGroupID') {
        $parsed = 0
        $isNumber = [int]::TryParse([string]$single[$name],
            [System.Globalization.NumberStyles]::Integer,
            [System.Globalization.CultureInfo]::InvariantCulture, [ref]$parsed)
        $number[$name] = if ($isNumber) { $parsed } else { $null }
    }

    return [pscustomobject]@{
        DistinguishedName  = $DistinguishedName
        Name               = $single['sAMAccountName']
        UserAccountControl = $number['userAccountControl']
        PrimaryGroupId     = $number['primaryGroupID']
    }
}

function ConvertTo-MtAnssiAdManagedAccount {
    <#
    .SYNOPSIS
    Converts a managed service account read over LDAP to the object the checks judge.

    .DESCRIPTION
    Returns DistinguishedName, Name (sAMAccountName, else the distinguished name), Type (gMSA, MSA,
    dMSA, or Unknown when the account returned no object class that names one), Enabled, which is
    $null when userAccountControl was not read as one number, PasswordRead, PasswordLastSet and
    LastLogonDate. PasswordRead is $false when pwdLastSet was not read; a value of 0 is read and
    gives no date, as for Maester's accounts whose password was never set.

    .PARAMETER Row
    An entry of Search-MtAnssiAdLdap, read with objectClass, sAMAccountName, userAccountControl,
    pwdLastSet and lastLogonTimestamp.

    .EXAMPLE
    ConvertTo-MtAnssiAdManagedAccount -Row $row

    Returns the account with its type, enabled state and dates.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $Row
    )

    $attribute = $Row.Attribute
    $type = Get-MtAnssiAdMaesterManagedType `
        -Computer ([pscustomobject]@{ ObjectClass = @($attribute['objectClass']) }) `
        -DistinguishedName '' -Listed @{}
    if (-not $type) { $type = 'Unknown' }

    $flags = [int]0
    $enabled = $null
    $control = @($attribute['userAccountControl'])
    if ($control.Count -eq 1 -and [int]::TryParse([string]$control[0],
            [System.Globalization.NumberStyles]::Integer,
            [System.Globalization.CultureInfo]::InvariantCulture, [ref]$flags) -and $flags -ge 0) {
        $enabled = ($flags -band 2) -eq 0
    }

    $password = ConvertFrom-MtAnssiAdFileTime -Value $attribute['pwdLastSet']
    $logon = ConvertFrom-MtAnssiAdFileTime -Value $attribute['lastLogonTimestamp']
    $name = @($attribute['sAMAccountName'])
    return [pscustomobject]@{
        DistinguishedName = $Row.DistinguishedName
        Name              = if ($name.Count -eq 1 -and $name[0]) { [string]$name[0] } else {
            $Row.DistinguishedName }
        Type              = $type
        Enabled           = $enabled
        PasswordRead      = $password.Read
        PasswordLastSet   = $password.Date
        LastLogonDate     = $logon.Date
    }
}

function ConvertTo-MtAnssiAdMarkdownTable {
    <#
    .SYNOPSIS
    Builds a markdown table of findings for an ANSSI Active Directory test result.

    .DESCRIPTION
    The first column, Domain, is added to every table: it holds the domain of each finding, read
    from its DistinguishedName, so a scan of several domains (global catalog) stays readable. A
    finding without a DistinguishedName gets DefaultDomain, then the scanned domain, then a dash.

    Every header and every cell is escaped with Get-MtSafeMarkdown, because the values come from
    the directory (names, distinguished names, descriptions) and must not be rendered as markdown.
    A table is capped at MaxRow rows so a directory with thousands of findings does not produce a
    report of several megabytes.

    .PARAMETER InputObject
    The findings, one table row each. Null or empty gives a table with only the header.

    .PARAMETER Column
    An ordered dictionary of column header to script block. Each script block receives the finding
    as $_ and returns the cell value. Several values are joined with a comma.

    .PARAMETER DomainSource
    A script block that receives the finding as $_ and returns the distinguished name the Domain
    column is read from. Use it when the finding wraps the object, for example
    { $_.Item.DistinguishedName }. By default the DistinguishedName of the finding is used.

    .PARAMETER DomainText
    A script block that receives the finding as $_ and returns the text of its Domain column, for
    an object that is in no domain. When it returns nothing, the distinguished name is read.

    .PARAMETER DefaultDomain
    The domain shown for a finding that has no DistinguishedName. When omitted, the scanned
    domain is used.

    .PARAMETER MaxRow
    The maximum number of rows shown. When there are more findings a line says how many are shown.

    .EXAMPLE
    ConvertTo-MtAnssiAdMarkdownTable -InputObject $users -Column ([ordered]@{ Name = { $_.Name } })

    Returns a one-column markdown table with the name of each user.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $InputObject,

        [Parameter(Mandatory)]
        [System.Collections.IDictionary] $Column,

        [scriptblock] $DomainSource = { $_.DistinguishedName },

        [scriptblock] $DomainText = { },

        [string] $DefaultDomain,

        [ValidateRange(1, 10000)]
        [int] $MaxRow = 100
    )

    Write-Verbose "Building a table of $($InputObject.Count) finding(s), showing at most $MaxRow."

    $headers = @('Domain') + @($Column.Keys | ForEach-Object { Get-MtSafeMarkdown ([string]$_) })
    $separators = @('---') * $headers.Count
    $table = "| $($headers -join ' | ') |`n| $($separators -join ' | ') |`n"

    $fallbackDomain = $DefaultDomain
    $fallbackLoaded = -not [string]::IsNullOrEmpty($DefaultDomain)

    foreach ($item in ($InputObject | Select-Object -First $MaxRow)) {
        $dn = @($item | ForEach-Object -Process $DomainSource)[0]
        $text = @($item | ForEach-Object -Process $DomainText)[0]
        $domain = @($text, (Get-MtAnssiAdDnDomain -DistinguishedName ([string]$dn))) |
            Where-Object { $_ } | Select-Object -First 1
        if ([string]::IsNullOrEmpty($domain) -and -not $fallbackLoaded) {
            $fallbackDomain = Get-MtAnssiAdScannedDomain
            $fallbackLoaded = $true
        }
        $domain = @($domain, $fallbackDomain, '-') | Where-Object { $_ } | Select-Object -First 1

        $cells = @(Get-MtSafeMarkdown $domain)
        foreach ($name in $Column.Keys) {
            $value = @($item | ForEach-Object -Process $Column[$name]) -join ', '
            $cells += Get-MtSafeMarkdown $value
        }
        $table += "| $($cells -join ' | ') |`n"
    }

    if ($InputObject.Count -gt $MaxRow) {
        $table += "`nShowing the first $MaxRow of $($InputObject.Count).`n"
    }

    return $table
}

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

function ConvertTo-MtAnssiAdSilo {
    <#
    .SYNOPSIS
    Turns the authentication policy silos the pack read into objects to judge accounts with.

    .DESCRIPTION
    Returns one object per silo with DistinguishedName, Name, Enforced ('TRUE', 'FALSE', or
    $null when msDS-AuthNPolicySiloEnforced was not returned) and Member (a set of the
    distinguished names in msDS-AuthNPolicySiloMembers, without regard to case, or $null when
    the attribute was not returned: Active Directory leaves out an attribute the identity cannot
    read, so an empty list cannot be told from an unreadable one).

    .PARAMETER Row
    The rows returned by Search-MtAnssiAdLdap for (objectClass=msDS-AuthNPolicySilo).

    .EXAMPLE
    ConvertTo-MtAnssiAdSilo -Row $rows

    Returns the silos.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Row
    )

    foreach ($item in $Row) {
        $enforced = [string]@($item.Attribute['msDS-AuthNPolicySiloEnforced'])[0]
        $member = $null
        if ($item.Attribute.ContainsKey('msDS-AuthNPolicySiloMembers')) {
            $member = [System.Collections.Generic.HashSet[string]]::new(
                [string[]]@($item.Attribute['msDS-AuthNPolicySiloMembers']),
                [System.StringComparer]::OrdinalIgnoreCase)
        }
        [pscustomobject]@{
            DistinguishedName = [string]$item.DistinguishedName
            Name              = [string]@($item.Attribute['name'])[0]
            Enforced          = if ($enforced) { $enforced.ToUpperInvariant() } else { $null }
            Member            = $member
        }
    }
}

function ConvertTo-MtAnssiAdTrustAttributeText {
    <#
    .SYNOPSIS
    Describes a trustAttributes value in words.

    .DESCRIPTION
    Lists the Active Directory trust attribute flags whose bit is set, followed by the value in
    hexadecimal, for example 'FOREST_TRANSITIVE, TREAT_AS_EXTERNAL (0x48)'. The bits are those
    of MS-ADTS 6.1.6.7.9. Bits it does not know are named 'other bits'. Zero gives 'None (0x0)';
    an empty value gives 'Not set'; text that is not a number is given back as such.

    .PARAMETER Value
    The value of trustAttributes, as a number or as text.

    .EXAMPLE
    ConvertTo-MtAnssiAdTrustAttributeText -Value 0x48

    Returns 'FOREST_TRANSITIVE, TREAT_AS_EXTERNAL (0x48)'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [object] $Value
    )

    $text = ([string]$Value).Trim()
    if ([string]::IsNullOrEmpty($text)) { return 'Not set' }
    $number = 0
    $style = [System.Globalization.NumberStyles]::Integer
    $parseText = $text
    if ($text -match '^0x([0-9a-fA-F]+)$') {
        $style = [System.Globalization.NumberStyles]::AllowHexSpecifier
        $parseText = $Matches[1]
    }
    if (-not [int]::TryParse($parseText, $style,
            [System.Globalization.CultureInfo]::InvariantCulture, [ref]$number)) {
        return "Not a number: $text"
    }
    if ($number -eq 0) { return 'None (0x0)' }

    $flags = @(
        @{ Bit = 0x1; Name = 'NON_TRANSITIVE' }
        @{ Bit = 0x2; Name = 'UPLEVEL_ONLY' }
        @{ Bit = 0x4; Name = 'QUARANTINED_DOMAIN' }
        @{ Bit = 0x8; Name = 'FOREST_TRANSITIVE' }
        @{ Bit = 0x10; Name = 'CROSS_ORGANIZATION' }
        @{ Bit = 0x20; Name = 'WITHIN_FOREST' }
        @{ Bit = 0x40; Name = 'TREAT_AS_EXTERNAL' }
        @{ Bit = 0x80; Name = 'USES_RC4_ENCRYPTION' }
        @{ Bit = 0x200; Name = 'CROSS_ORGANIZATION_NO_TGT_DELEGATION' }
        @{ Bit = 0x400; Name = 'PIM_TRUST' }
        @{ Bit = 0x800; Name = 'CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION' }
        @{ Bit = 0x1000; Name = 'DISABLE_AUTH_TARGET_VALIDATION' }
    )
    $parts = [System.Collections.Generic.List[string]]::new()
    foreach ($flag in $flags) {
        if (($number -band $flag.Bit) -ne 0) { $parts.Add($flag.Name) }
    }
    if (($number -band (-bnot 0x1EFF)) -ne 0) { $parts.Add('other bits') }

    return '{0} (0x{1:X})' -f ($parts -join ', '), $number
}
