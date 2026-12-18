function Add-MtAnssiAdDirectoryEntry {
    <#
    .SYNOPSIS
    Adds one entry to the index of Get-MtAnssiAdDirectoryIndex.

    .DESCRIPTION
    Files the entry under its distinguished name and its SID, and for a user or computer under
    the SID of its primary group, or in UnknownPrimaryGroup when the primary group was not read. A
    group without a SID is also filed in NoSidGroup.

    .PARAMETER Index
    The index of Get-MtAnssiAdDirectoryIndex.

    .PARAMETER Entry
    The entry of New-MtAnssiAdDirectoryEntry.

    .PARAMETER DomainSid
    The SID of the domain.

    .EXAMPLE
    Add-MtAnssiAdDirectoryEntry -Index $index -Entry $entry -DomainSid $sid

    Changes the index; returns nothing.
    #>
    [CmdletBinding()]
    [OutputType([void])]
    param(
        [Parameter(Mandatory)]
        [hashtable] $Index,

        [Parameter(Mandatory)]
        [object] $Entry,

        [Parameter(Mandatory)]
        [string] $DomainSid
    )

    $Index.ByDn[[string]$Entry.Item.DistinguishedName] = $Entry
    if ($Entry.Sid) { $Index.BySid[$Entry.Sid] = $Entry }
    if ($Entry.Kind -eq 'Group') {
        if (-not $Entry.Sid) { $Index.NoSidGroup.Add($Entry) }
        return
    }

    $groupId = 0
    if (-not [int]::TryParse([string]$Entry.PrimaryGroupId, [ref]$groupId)) {
        $Index.UnknownPrimaryGroup.Add($Entry)
        return
    }
    $groupSid = "$DomainSid-$groupId"
    if (-not $Index.ByPrimaryGroup.ContainsKey($groupSid)) {
        $Index.ByPrimaryGroup[$groupSid] = [System.Collections.Generic.List[object]]::new()
    }
    $Index.ByPrimaryGroup[$groupSid].Add($Entry)
}

function Get-MtAnssiAdRdnValue {
    <#
    .SYNOPSIS
    Returns the name of an object from its distinguished name.

    .DESCRIPTION
    Takes the value of the first component and removes the escapes of RFC 4514: a backslash
    before a character, or before the two hexadecimal digits of a byte. Consecutive bytes are
    decoded together as UTF-8, since one character can take several; a byte that is not valid
    UTF-8 becomes U+FFFD. Use it when the name
    attribute was not returned: the directory always returns the distinguished name.

    .PARAMETER DistinguishedName
    The distinguished name of the object.

    .EXAMPLE
    Get-MtAnssiAdRdnValue -DistinguishedName 'CN=Doe\, John,OU=Staff,DC=x'

    Returns 'Doe, John'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $DistinguishedName
    )

    $first = [regex]::Split($DistinguishedName, '(?<=(?:^|[^\\])(?:\\\\)*),')[0]
    return ($first -replace '^[^=]*=', '') -replace '((?:\\[0-9a-f]{2})+)|\\(.)', {
        if (-not $_.Groups[1].Success) { return $_.Groups[2].Value }
        $bytes = [Convert]::FromHexString($_.Groups[1].Value.Replace('\', ''))
        [System.Text.Encoding]::UTF8.GetString($bytes)
    }
}

function Add-MtAnssiAdPackReadGroup {
    <#
    .SYNOPSIS
    Completes the index with the groups and group SIDs that only the pack could read.

    .DESCRIPTION
    Maester and the pack can read as different identities. A group that the member map holds but
    that Maester did not return gets an entry, so that a walk goes through it, and a group that
    Maester returned without its SID gets the one that the pack reads. An entry stays without a
    SID, and in NoSidGroup, when neither could read it. Searches only when there is such a group,
    and throws when the search fails.

    .PARAMETER Privileged
    The result of Get-MtAnssiAdPrivilegedAccount. Its Index is changed.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .EXAMPLE
    Add-MtAnssiAdPackReadGroup -Privileged $privileged -Evidence $adState.ProtocolEvidence

    Adds the entries to $privileged.Index.
    #>
    [CmdletBinding()]
    [OutputType([void])]
    param(
        [Parameter(Mandatory)]
        [object] $Privileged,

        [Parameter(Mandatory)] [AllowNull()]
        [object] $Evidence
    )

    $index = $Privileged.Index
    $unseen = @($Privileged.MemberMap.Keys | Where-Object { -not $index.ByDn.ContainsKey($_) })
    foreach ($dn in $unseen) {
        $name = Get-MtAnssiAdRdnValue -DistinguishedName $dn
        $index.ByDn[$dn] = [pscustomobject]@{
            Kind = 'Group'; Sid = ''; PrimaryGroupId = $null
            Item = [pscustomobject]@{
                DistinguishedName = $dn; Name = $name; Sid = $null
                SamAccountName = ''; IsCriticalSystemObject = $null
            }
        }
        $index.NoSidGroup.Add($index.ByDn[$dn])
    }
    $open = @($Privileged.MemberMap.Keys | Where-Object { -not $index.ByDn[$_].Sid })
    if ($open.Count -eq 0) { return }

    foreach ($row in Search-MtAnssiAdLdapByDn -Evidence $Evidence -DistinguishedName $open `
            -Attribute 'sAMAccountName', 'isCriticalSystemObject' -BinaryAttribute 'objectSid') {
        $entry = $index.ByDn[$row.DistinguishedName]
        if ($row.DistinguishedName -in $unseen) {
            $entry.Item.SamAccountName = [string]@($row.Attribute['sAMAccountName'])[0]
            $entry.Item.IsCriticalSystemObject =
            [string]@($row.Attribute['isCriticalSystemObject'])[0] -eq 'TRUE'
        }
        $sid = ConvertFrom-MtAnssiAdSidValue -Value @($row.Attribute['objectSid'])[0]
        if (-not $sid) { continue }
        $entry.Sid = $sid
        $index.BySid[$sid] = $entry
    }
}

function New-MtAnssiAdDirectoryEntry {
    <#
    .SYNOPSIS
    Builds the index entry of one user, computer or group.

    .DESCRIPTION
    Returns Kind, Item, Sid (the Value of the collected SID as text, empty when Maester could not
    read or decode it) and PrimaryGroupId: from PrimaryGroup for a user, from the collected
    object for a computer, $null for a group or when it was not read.

    .PARAMETER Kind
    User, Computer or Group.

    .PARAMETER Item
    The object as Maester collects it.

    .PARAMETER PrimaryGroup
    A hashtable from the distinguished name of each user to its primaryGroupID.

    .EXAMPLE
    New-MtAnssiAdDirectoryEntry -Kind User -Item $user -PrimaryGroup $map.PrimaryGroup

    Returns the entry.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
        'PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Builds an object in memory and changes no system state.')]
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('User', 'Computer', 'Group')]
        [string] $Kind,

        [Parameter(Mandatory)]
        [object] $Item,

        [Parameter(Mandatory)]
        [hashtable] $PrimaryGroup
    )

    $primaryGroupId = $null
    if ($Kind -eq 'User') {
        $primaryGroupId = $PrimaryGroup[[string]$Item.DistinguishedName]
    } elseif ($Kind -eq 'Computer') {
        $primaryGroupId = $Item.PrimaryGroupId
    }
    return [pscustomobject]@{
        Kind           = $Kind
        Item           = $Item
        Sid            = [string]$Item.Sid.Value
        PrimaryGroupId = $primaryGroupId
    }
}

function Get-MtAnssiAdDirectoryIndex {
    <#
    .SYNOPSIS
    Indexes the users, computers and groups by distinguished name, SID and primary group.

    .DESCRIPTION
    Each object becomes an entry with Kind (User, Computer or Group), Item (the object as Maester
    collects it), Sid (text, empty when it was not read) and PrimaryGroupId. A user takes its
    primary group from PrimaryGroup (the pack reads it; Maester does not collect it); a computer
    takes it from Maester's data.

    Returns ByDn and BySid (hashtables whose keys ignore case), ByPrimaryGroup (from the SID of a
    group of the domain to the entries whose primary group it is) and UnknownPrimaryGroup (the
    user and computer entries whose primary group was not read: any of them could be a member
    of a privileged group through it) and NoSidGroup (the group entries whose SID was not read).

    .PARAMETER User
    The user accounts, as collected for the Users category.

    .PARAMETER Computer
    The computer accounts, as collected for the Computers category.

    .PARAMETER Group
    The groups, as collected for the Groups category.

    .PARAMETER PrimaryGroup
    A hashtable from the distinguished name of each user to its primaryGroupID.

    .PARAMETER DomainSid
    The SID of the domain, which a primaryGroupID completes into the SID of the group.

    .EXAMPLE
    Get-MtAnssiAdDirectoryIndex -User $users -Computer $computers -Group $groups `
        -PrimaryGroup $map.PrimaryGroup -DomainSid $sid

    Returns the index.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $User,

        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Computer,

        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Group,

        [Parameter(Mandatory)]
        [hashtable] $PrimaryGroup,

        [Parameter(Mandatory)]
        [string] $DomainSid
    )

    $index = @{
        ByDn                = @{}
        BySid               = @{}
        ByPrimaryGroup      = @{}
        UnknownPrimaryGroup = [System.Collections.Generic.List[object]]::new()
        NoSidGroup          = [System.Collections.Generic.List[object]]::new()
    }
    foreach ($set in @(@('User', $User), @('Computer', $Computer), @('Group', $Group))) {
        foreach ($item in $set[1]) {
            if ($null -eq $item) { continue }
            $entry = New-MtAnssiAdDirectoryEntry -Kind $set[0] -Item $item `
                -PrimaryGroup $PrimaryGroup
            Add-MtAnssiAdDirectoryEntry -Index $index -Entry $entry -DomainSid $DomainSid
        }
    }
    return $index
}

function Get-MtAnssiAdDnDomain {
    <#
    .SYNOPSIS
    Returns the DNS name of the domain that holds an object, read from its distinguished name.

    .DESCRIPTION
    Takes the DC= components at the end of the distinguished name, which are the naming context of
    the object, and joins them with dots. A DC= component earlier in the name belongs to an object
    (a DNS zone, for example) and is ignored, and so is a comma escaped with a backslash (RFC 4514:
    a comma after an even number of backslashes, such as \\, still separates two components). The
    DomainDnsZones and ForestDnsZones partitions are named by a first label that is not part of the
    domain name, so that label is dropped. Returns an empty string when the name has no DC=
    component.

    .PARAMETER DistinguishedName
    The distinguished name of the object.

    .EXAMPLE
    Get-MtAnssiAdDnDomain -DistinguishedName 'CN=Bob,OU=Staff,DC=north,DC=contoso,DC=com'

    Returns north.contoso.com.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [AllowEmptyString()]
        [string] $DistinguishedName
    )

    $separator = '(?<=(?:^|[^\\])(?:\\\\)*),'
    $match = [regex]::Match($DistinguishedName, "(?i)(?:^|$separator)((?:DC=[^,]+,)*DC=[^,]+)$")
    $labels = @($match.Groups[1].Value -split ',' | Where-Object { $_ } |
            ForEach-Object { $_ -replace '(?i)^DC=', '' })

    if ($labels.Count -gt 1 -and $labels[0] -match '(?i)^(Domain|Forest)DnsZones$') {
        $labels = @($labels | Select-Object -Skip 1)
    }

    return $labels -join '.'
}

function Get-MtAnssiAdDnRelative {
    <#
    .SYNOPSIS
    Returns a distinguished name without the suffix of the domain that holds the object.

    .DESCRIPTION
    A result table that has a Domain column does not need the DC= components of the domain in
    every distinguished name. The suffix is removed only when it is the domain of the name as
    Get-MtAnssiAdDnDomain reads it, so the name of a DNS partition (DC=DomainDnsZones) stays. A name
    that is the domain itself, or has no DC= component, is returned unchanged.

    .PARAMETER DistinguishedName
    The distinguished name of the object.

    .EXAMPLE
    Get-MtAnssiAdDnRelative -DistinguishedName 'CN=Users,DC=north,DC=corp,DC=com'

    Returns CN=Users.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [AllowEmptyString()]
        [string] $DistinguishedName
    )

    $domain = Get-MtAnssiAdDnDomain -DistinguishedName $DistinguishedName
    $suffix = ',' + (($domain -split '\.' | ForEach-Object { "DC=$_" }) -join ',')
    if ($DistinguishedName.EndsWith($suffix, [StringComparison]::OrdinalIgnoreCase)) {
        return $DistinguishedName.Substring(0, $DistinguishedName.Length - $suffix.Length)
    }

    return $DistinguishedName
}

function Test-MtAnssiAdDnBelow {
    <#
    .SYNOPSIS
    Tells whether an object is below a container, from its distinguished name.

    .DESCRIPTION
    The name must end with a comma and the name of the container, and that comma must separate
    two components: in CN=a\,CN=System,DC=x the first comma belongs to the name 'a,CN=System', so
    the object is not below CN=System (RFC 4514; a comma after an even number of backslashes
    still separates). The container itself is not below itself. Case is ignored.

    .PARAMETER DistinguishedName
    The distinguished name of the object.

    .PARAMETER ContainerDn
    The whole distinguished name of the container.

    .EXAMPLE
    Test-MtAnssiAdDnBelow -DistinguishedName 'CN=a,CN=System,DC=x' -ContainerDn 'CN=System,DC=x'

    Returns $true.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $DistinguishedName,

        [Parameter(Mandatory)]
        [string] $ContainerDn
    )

    $pattern = '(?<=[^\\](?:\\\\)*),' + [regex]::Escape($ContainerDn) + '$'
    return $DistinguishedName -match $pattern
}

function Test-MtAnssiAdDnInDomain {
    <#
    .SYNOPSIS
    Tells whether an object is in a domain, from its distinguished name.

    .DESCRIPTION
    The name of a child domain ends with the name of its parent, so the end of a distinguished
    name is not enough: the object is in the domain when the component just before the domain's
    name is not a DC= component, or when it is the domain root itself. A DC= component further
    down, such as a DNS zone below CN=System, belongs to an object. Names are compared without
    regard to case; a comma separates two components unless a backslash escapes it (RFC 4514).

    .PARAMETER DistinguishedName
    The distinguished name of the object.

    .PARAMETER DomainDn
    The distinguished name of the domain root.

    .EXAMPLE
    Test-MtAnssiAdDnInDomain -DistinguishedName 'CN=a,DC=child,DC=x' -DomainDn 'DC=x'

    Returns $false: the object is in the child domain.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $DistinguishedName,

        [Parameter(Mandatory)]
        [string] $DomainDn
    )

    if ($DistinguishedName -eq $DomainDn) { return $true }
    if (-not (Test-MtAnssiAdDnBelow -DistinguishedName $DistinguishedName `
                -ContainerDn $DomainDn)) { return $false }
    $length = $DistinguishedName.Length - $DomainDn.Length - 1
    $before = $DistinguishedName.Substring(0, $length)
    return [regex]::Split($before, '(?<=(?:^|[^\\])(?:\\\\)*),')[-1] -notlike 'DC=*'
}

function Get-MtAnssiAdParentContainer {
    <#
    .SYNOPSIS
    Lists the containers above directory objects, up to the domain root.

    .DESCRIPTION
    Returns, once each and in the order first met, the distinguished names of the containers and
    organizational units above each object, the nearest first, stopping below the domain root.
    The domain root has no container in the domain and gives nothing. The domain root and the
    objects of other domains, child domains included (Test-MtAnssiAdDnInDomain), are left out.
    Commas escaped with a backslash inside a name are kept; after an escaped backslash (RFC
    4514), a comma separates.

    .PARAMETER DistinguishedName
    The objects.

    .PARAMETER DomainDn
    The distinguished name of the domain root.

    .EXAMPLE
    Get-MtAnssiAdParentContainer -DistinguishedName 'CN=a,OU=b,OU=c,DC=x' -DomainDn 'DC=x'

    Returns OU=b,OU=c,DC=x and OU=c,DC=x.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [string[]] $DistinguishedName,

        [Parameter(Mandatory)]
        [string] $DomainDn
    )

    $seen = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    $inside = $DistinguishedName.Where({
            $_ -ne $DomainDn -and
            (Test-MtAnssiAdDnInDomain -DistinguishedName $_ -DomainDn $DomainDn)
        })
    foreach ($name in $inside) {
        $parts = [regex]::Split($name, '(?<=(?:^|[^\\])(?:\\\\)*),')
        for ($index = 1; $index -lt $parts.Count; $index++) {
            $parent = $parts[$index..($parts.Count - 1)] -join ','
            if ($parent -eq $DomainDn) { break }
            if ($seen.Add($parent)) {
                $parent
            }
        }
    }
}

function Join-MtAnssiAdName {
    <#
    .SYNOPSIS
    Joins up to three names for a sentence and says when there are others.

    .DESCRIPTION
    Names are separated by a semicolon, since a distinguished name holds commas, and end with a
    full stop. They are not escaped.

    .PARAMETER Name
    The names.

    .EXAMPLE
    Join-MtAnssiAdName -Name 'a', 'b', 'c', 'd'

    Returns 'a; b; c; and others.'
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [string[]] $Name
    )

    $more = if ($Name.Count -gt 3) { '; and others' } else { '' }
    return "$(@($Name | Select-Object -First 3) -join '; ')$more."
}

function Test-MtAnssiAdBitLockerName {
    <#
    .SYNOPSIS
    Tells whether an object is named and placed like the BitLocker recovery data of a computer.

    .DESCRIPTION
    BitLocker stores it directly below the computer, under a name of 63 characters: the date, time
    and time zone of its creation followed by the recovery GUID in braces (Microsoft, "Backing Up
    BitLocker and TPM Recovery Information to AD DS"), such as
    2005-09-30T17:08:23-08:00{063EA4E1-220C-4293-BA01-4754620A96E7}. The plus sign of a time zone
    is escaped in a distinguished name, as \+ or \2B.

    .PARAMETER DistinguishedName
    The distinguished name of the object.

    .PARAMETER ComputerDn
    The distinguished names of the computers read.

    .EXAMPLE
    Test-MtAnssiAdBitLockerName -DistinguishedName $dn -ComputerDn $set

    Returns $true or $false.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [string] $DistinguishedName,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Collections.Generic.HashSet[string]] $ComputerDn
    )

    $stamp = '[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(-|\\?\+|\\2B)[0-9]{2}:[0-9]{2}'
    $guid = '\{[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\}'
    return $DistinguishedName -match "^CN=$stamp$guid,(?<parent>.+)$" -and
    $ComputerDn.Contains($Matches['parent'])
}

function Test-MtAnssiAdInvalidName {
    <#
    .SYNOPSIS
    Tells whether a failed search ended because its base is not a valid distinguished name.

    .DESCRIPTION
    A distinguished name that comes from a text attribute, such as a gPLink, can be malformed. A
    directory then answers invalidDNSyntax (LDAP result 34), or the client library refuses the
    name with the same code. The message of Search-MtAnssiAdLdap ends with the result code.
    Returns $false for any other error.

    .PARAMETER ErrorRecord
    The error a search threw ($_ in a catch block).

    .EXAMPLE
    if (Test-MtAnssiAdInvalidName -ErrorRecord $_) { $problem = 'Malformed name' }

    Treats the name as one that cannot be read.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [System.Management.Automation.ErrorRecord] $ErrorRecord
    )

    $code = [System.DirectoryServices.Protocols.ResultCode]::InvalidDNSyntax
    $exception = $ErrorRecord.Exception
    while ($null -ne $exception) {
        if ($exception -is [System.DirectoryServices.Protocols.DirectoryOperationException] -and
            $exception.Response.ResultCode -eq $code) { return $true }
        if ($exception -is [System.DirectoryServices.Protocols.LdapException] -and
            $exception.ErrorCode -eq [int]$code) { return $true }
        $exception = $exception.InnerException
    }
    return [bool]($ErrorRecord.Exception.Message -match 'ended with InvalidDNSyntax\.$')
}
