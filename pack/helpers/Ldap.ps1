function Get-MtAnssiAdLdapEndpoint {
    <#
    .SYNOPSIS
    Returns where and how the pack reads the directory: the domain controller and TLS mode of
    Maester's own connection.

    .DESCRIPTION
    Reads the ProtocolEvidence that Get-MtADDomainState returns and keeps the same domain
    controller (ResolvedServer), the same TLS mode and the same search base (DefaultNamingContext).
    Ldaps gives port 636 with SSL; StartTls gives port 389 followed by StartTLS. Any other TLS mode
    is refused: the pack never reads the directory over plain LDAP.

    The certificate check is skipped only when Maester skipped it (SkipCertificateCheck is the
    boolean $true).

    Throws when the evidence is missing or incomplete; the caller reports the users as not
    assessed.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .EXAMPLE
    Get-MtAnssiAdLdapEndpoint -Evidence $adState.ProtocolEvidence

    Returns Server, Port, TlsMode, SearchBase and SkipCertificateCheck.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $Evidence
    )

    if ($null -eq $Evidence) {
        throw 'Maester returned no details of its directory connection (ProtocolEvidence).'
    }
    $server = [string]$Evidence.ResolvedServer
    if ([string]::IsNullOrWhiteSpace($server)) {
        throw 'The details of the directory connection name no domain controller (ResolvedServer).'
    }
    $searchBase = [string]$Evidence.DefaultNamingContext
    if ([string]::IsNullOrWhiteSpace($searchBase)) {
        throw 'The details of the directory connection hold no search base (DefaultNamingContext).'
    }

    $tlsMode = [string]$Evidence.TlsMode
    $port = switch ($tlsMode) {
        'Ldaps' { 636; $tlsMode = 'Ldaps' }
        'StartTls' { 389; $tlsMode = 'StartTls' }
        default {
            throw "The TLS mode of the directory connection is '$tlsMode', not Ldaps or StartTls."
        }
    }

    return [pscustomobject]@{
        Server               = $server
        Port                 = $port
        TlsMode              = $tlsMode
        SearchBase           = $searchBase
        SkipCertificateCheck = $Evidence.SkipCertificateCheck -is [bool] -and
            $Evidence.SkipCertificateCheck
    }
}

function Open-MtAnssiAdLdapConnection {
    <#
    .SYNOPSIS
    Opens a read-only LDAP connection to the domain controller of Maester's connection, as the
    identity that runs Maester.

    .DESCRIPTION
    Connects to the endpoint from Get-MtAnssiAdLdapEndpoint with the same TLS mode as Maester's
    connection: port 636 with SSL for Ldaps, port 389 then StartTLS for StartTls. It binds with
    AuthType Negotiate and no credential, so the directory sees the identity running Maester (on
    Windows the logged-on account, elsewhere the default Kerberos ticket). It uses LDAP version 3,
    does not chase referrals, and stops a request after two minutes.

    When Maester skipped the certificate check, the check is skipped here too. Where the platform
    cannot skip it, the certificate is checked as usual and the bind fails if it is not trusted.

    The caller must dispose of the connection. On any failure the connection is disposed and the
    error is thrown.

    .PARAMETER Endpoint
    The endpoint returned by Get-MtAnssiAdLdapEndpoint.

    .EXAMPLE
    $connection = Open-MtAnssiAdLdapConnection -Endpoint $endpoint

    Returns a bound System.DirectoryServices.Protocols.LdapConnection.
    #>
    [CmdletBinding()]
    [OutputType([System.DirectoryServices.Protocols.LdapConnection])]
    param(
        [Parameter(Mandatory)]
        [pscustomobject] $Endpoint
    )

    $identifier = New-Object -TypeName System.DirectoryServices.Protocols.LdapDirectoryIdentifier `
        -ArgumentList @($Endpoint.Server, $Endpoint.Port, $false, $false)
    $connection = New-Object -TypeName System.DirectoryServices.Protocols.LdapConnection `
        -ArgumentList $identifier
    try {
        $connection.AuthType = [System.DirectoryServices.Protocols.AuthType]::Negotiate
        $connection.Timeout = [timespan]::FromMinutes(2)
        $options = $connection.SessionOptions
        $options.ProtocolVersion = 3
        $options.ReferralChasing = [System.DirectoryServices.Protocols.ReferralChasingOptions]::None
        if ($Endpoint.SkipCertificateCheck) {
            try {
                $options.VerifyServerCertificate = { $true }
            } catch {
                Write-Verbose ("The certificate check cannot be skipped on this platform: " +
                    "$($_.Exception.Message) The bind checks the certificate.")
            }
        }
        if ($Endpoint.TlsMode -eq 'Ldaps') {
            $options.SecureSocketLayer = $true
        } else {
            $controls = New-Object `
                -TypeName System.DirectoryServices.Protocols.DirectoryControlCollection
            $options.StartTransportLayerSecurity($controls)
        }
        Write-Verbose "Binding to $($Endpoint.Server):$($Endpoint.Port) ($($Endpoint.TlsMode))."
        $connection.Bind()
        return $connection
    } catch {
        $connection.Dispose()
        throw
    }
}

function Send-MtAnssiAdLdapRequest {
    <#
    .SYNOPSIS
    Sends one LDAP request and returns the response, or throws when it did not succeed.

    .DESCRIPTION
    A search that ends with any result other than Success, such as SizeLimitExceeded or
    InsufficientAccessRights, may have returned part of the entries. The caller must never work
    on part of the data, so this function throws instead of returning such a response.

    .PARAMETER Connection
    The bound connection from Open-MtAnssiAdLdapConnection.

    .PARAMETER Request
    The request to send, a System.DirectoryServices.Protocols.SearchRequest.

    .EXAMPLE
    $response = Send-MtAnssiAdLdapRequest -Connection $connection -Request $request

    Returns the response of a search that succeeded.
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter(Mandatory)]
        [object] $Connection,

        [Parameter(Mandatory)]
        [object] $Request
    )

    $response = $Connection.SendRequest($Request)
    if ($response.ResultCode -ne [System.DirectoryServices.Protocols.ResultCode]::Success) {
        throw "The search under $($Request.DistinguishedName) ended with $($response.ResultCode)."
    }
    return $response
}

function Get-MtAnssiAdSearchRequest {
    <#
    .SYNOPSIS
    Builds one page request of a paged LDAP search for Search-MtAnssiAdLdap.

    .DESCRIPTION
    Returns a System.DirectoryServices.Protocols.SearchRequest for the base, filter, scope and
    attributes, with a paging control of 1000 entries carrying the cookie of the previous page.
    When SecurityDescriptorFlags is given, it also carries the LDAP_SERVER_SD_FLAGS control
    (1.2.840.113556.1.4.801, MS-ADTS 3.1.1.3.4.1.11) with those flags: 1 owner, 2 group, 4 DACL.
    Without the control the server returns all four parts, the SACL included, which needs
    ACCESS_SYSTEM_SECURITY to read.

    .PARAMETER SearchBase
    Where to search.

    .PARAMETER Filter
    The LDAP filter.

    .PARAMETER Scope
    Base, OneLevel or Subtree.

    .PARAMETER Name
    The attributes to read.

    .PARAMETER Cookie
    The paging cookie of the previous page; empty for the first page.

    .PARAMETER SecurityDescriptorFlags
    The parts of nTSecurityDescriptor to read; 0 sends no SD flags control.

    .EXAMPLE
    Get-MtAnssiAdSearchRequest -SearchBase $base -Filter '(objectClass=*)' -Scope Base `
        -Name 'nTSecurityDescriptor' -Cookie @() -SecurityDescriptorFlags 7

    Returns the request for the owner, group and DACL of the base object.
    #>
    [CmdletBinding(PositionalBinding = $false)]
    [OutputType([System.DirectoryServices.Protocols.SearchRequest])]
    param(
        [Parameter(Mandatory)]
        [string] $SearchBase,

        [Parameter(Mandatory)]
        [string] $Filter,

        [Parameter(Mandatory)]
        [string] $Scope,

        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [string[]] $Name,

        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [byte[]] $Cookie,

        [int] $SecurityDescriptorFlags = 0
    )

    $request = New-Object -TypeName System.DirectoryServices.Protocols.SearchRequest `
        -ArgumentList @($SearchBase, $Filter,
        [System.DirectoryServices.Protocols.SearchScope]$Scope, $Name)
    $paging = New-Object -TypeName System.DirectoryServices.Protocols.PageResultRequestControl `
        -ArgumentList 1000
    $paging.Cookie = $Cookie
    [void]$request.Controls.Add($paging)
    if ($SecurityDescriptorFlags -gt 0) {
        $mask = [System.DirectoryServices.Protocols.SecurityMasks]$SecurityDescriptorFlags
        $sdFlags = New-Object `
            -TypeName System.DirectoryServices.Protocols.SecurityDescriptorFlagControl `
            -ArgumentList $mask
        [void]$request.Controls.Add($sdFlags)
    }
    return $request
}

function ConvertTo-MtAnssiAdLdapFilterValue {
    <#
    .SYNOPSIS
    Escapes a value to compare in an LDAP search filter.

    .DESCRIPTION
    A filter gives special meaning to the backslash, the asterisk, the parentheses and the NUL
    character (RFC 4515, section 3). Each one is written as a backslash and its two hex digits,
    so a value read from the directory, such as a distinguished name with a comma escaped as \,
    or a name in parentheses, is compared as it is and cannot change the filter around it.

    .PARAMETER Value
    The value to compare, for example a distinguished name.

    .EXAMPLE
    "(memberOf=$(ConvertTo-MtAnssiAdLdapFilterValue -Value 'CN=Ops (EU),DC=contoso,DC=com'))"

    Returns (memberOf=CN=Ops \28EU\29,DC=contoso,DC=com).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $Value
    )

    $escaped = [System.Text.StringBuilder]::new()
    foreach ($character in $Value.ToCharArray()) {
        if ($character -in [char]'\', [char]'*', [char]'(', [char]')', [char]0) {
            [void]$escaped.AppendFormat('\{0:x2}', [int]$character)
        } else {
            [void]$escaped.Append($character)
        }
    }
    return $escaped.ToString()
}

function ConvertTo-MtAnssiAdSidFilter {
    <#
    .SYNOPSIS
    Writes a SID as the escaped bytes that an LDAP filter on objectSid compares.

    .DESCRIPTION
    The directory compares objectSid as bytes, so a filter gives the binary SID (MS-DTYP 2.4.2.2)
    with every byte escaped as \xx (RFC 4515): (objectSid=\01\02\00...). Every byte is escaped,
    so the value cannot change the filter around it.

    Throws when the text is not a SID in decimal form: S-1, an authority below 2^48, and at most
    15 sub-authorities below 2^32.

    .PARAMETER Sid
    The SID in its string form, for example S-1-5-32-554.

    .EXAMPLE
    "(objectSid=$(ConvertTo-MtAnssiAdSidFilter -Sid 'S-1-5-7'))"

    Returns (objectSid=\01\01\00\00\00\00\00\05\07\00\00\00).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $Sid
    )

    $invalid = "'$Sid' is not a SID in the form S-1-<authority>-<sub-authority>..."
    if ($Sid -notmatch '^S-1-(\d{1,15})((?:-\d{1,10}){0,15})$') { throw $invalid }
    $authority = [uint64]$Matches[1]
    $parts = @($Matches[2] -split '-' | Where-Object { $_ } | ForEach-Object { [uint64]$_ })
    $tooLarge = @($parts | Where-Object { $_ -gt [uint32]::MaxValue })
    if ($authority -gt 0xFFFFFFFFFFFF -or $tooLarge.Count -gt 0) { throw $invalid }

    $bytes = [System.Collections.Generic.List[byte]]::new()
    $bytes.Add(1)
    $bytes.Add([byte]$parts.Count)
    foreach ($shift in 40, 32, 24, 16, 8, 0) {
        $bytes.Add([byte](($authority -shr $shift) -band 0xFF))
    }
    foreach ($part in $parts) { $bytes.AddRange([BitConverter]::GetBytes([uint32]$part)) }
    return -join @(foreach ($value in $bytes) { '\{0:x2}' -f $value })
}

function Select-MtAnssiAdLdapRange {
    <#
    .SYNOPSIS
    Finds the one ranged attribute of an entry that holds values, for range retrieval.

    .DESCRIPTION
    A domain controller answers a range request with the attribute name and a range option, such
    as member;range=1500-2999 ([MS-ADTS] 3.1.1.3.1.3.3). A response may also name the attribute
    with another range that holds no value. Names of that attribute with a range option and no
    value are ignored. Returns the name of the only ranged attribute that holds values, or $null
    when there is none, more than one, or the entry is missing, so that the caller never reads
    part of the values.

    .PARAMETER Entry
    The SearchResultEntry of the object, or $null when the response held no entry.

    .PARAMETER Name
    The attribute name without its range, for example member.

    .EXAMPLE
    Select-MtAnssiAdLdapRange -Entry $entry -Name member

    Returns 'member;range=1500-2999', for example.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [object] $Entry,

        [Parameter(Mandatory)]
        [string] $Name
    )

    if ($null -eq $Entry) { return $null }
    $populated = [System.Collections.Generic.List[string]]::new()
    foreach ($attributeName in $Entry.Attributes.AttributeNames) {
        $text = [string]$attributeName
        $isRange = $text -like "$Name;range=*" -and $text -match ';range=\d+-(\d+|\*)$'
        if ($isRange -and @($Entry.Attributes[$text].GetValues([string])).Count -gt 0) {
            $populated.Add($text)
        }
    }
    if ($populated.Count -ne 1) { return $null }
    return $populated[0]
}

function Get-MtAnssiAdNextRangeStart {
    <#
    .SYNOPSIS
    Checks the range that a directory returned and says where the next one starts.

    .DESCRIPTION
    A domain controller names a part of a long attribute with the range it holds, for example
    member;range=0-1499, and the last part with an asterisk (MS-ADTS 3.1.1.3.1.3.3). Returns the
    index of the first value still to read, or 0 when this is the last part or the whole
    attribute. Returns $null when there is no name, or the range does not start where it was
    asked to, or ends before it starts: values would then be missing or read again.

    .PARAMETER Name
    The attribute name with its range, or without one, or empty.

    .PARAMETER Start
    The index that the range must start with.

    .EXAMPLE
    Get-MtAnssiAdNextRangeStart -Name 'member;range=0-1499' -Start 0

    Returns 1500.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Name,
        [Parameter(Mandatory)] [int] $Start
    )

    if (-not $Name) { return $null }
    if ($Name -notmatch ';range=(\d+)-(\d+|\*)$') { return 0 }
    $first, $last = $Matches[1], $Matches[2]
    if ([int]$first -ne $Start) { return $null }
    if ($last -eq '*') { return 0 }
    if ([int]$last -lt $Start) { return $null }
    return [int]$last + 1
}

function Get-MtAnssiAdLdapRangedValue {
    <#
    .SYNOPSIS
    Reads the rest of a multi-valued attribute that the directory returned in ranges.

    .DESCRIPTION
    A domain controller returns at most a set number of values of an attribute such as member
    (1500 by default) and names the attribute with the range it holds, for example
    member;range=0-1499. The next values are read with a base search on the object that asks
    for member;range=1500-*, until a range ends with *. Returns the values from Start to the
    end, as text, or as byte arrays when ValueType is [byte[]], so that every range of a binary
    attribute keeps the type of the first one. A range name without values next to the one with
    values is ignored (Select-MtAnssiAdLdapRange). Throws when a range cannot be read or no
    range with values is returned, so a caller never works on part of them.

    .PARAMETER Connection
    The bound connection from Open-MtAnssiAdLdapConnection.

    .PARAMETER DistinguishedName
    The object that holds the attribute.

    .PARAMETER Name
    The attribute name without its range, for example member.

    .PARAMETER Start
    The index of the first value still to read.

    .PARAMETER ValueType
    [string] (the default) to read the values as text, or [byte[]] to read them as bytes.

    .EXAMPLE
    Get-MtAnssiAdLdapRangedValue -Connection $connection -DistinguishedName $dn -Name member `
        -Start 1500

    Returns the members of the group from the 1501st on.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [object] $Connection,

        [Parameter(Mandatory)]
        [string] $DistinguishedName,

        [Parameter(Mandatory)]
        [string] $Name,

        [Parameter(Mandatory)]
        [int] $Start,

        [ValidateScript({ $_ -eq [string] -or $_ -eq [byte[]] })]
        [type] $ValueType = [string]
    )

    $values = [System.Collections.Generic.List[object]]::new()
    $done = $false
    while (-not $done) {
        $scope = [System.DirectoryServices.Protocols.SearchScope]::Base
        $request = New-Object -TypeName System.DirectoryServices.Protocols.SearchRequest `
            -ArgumentList @($DistinguishedName, '(objectClass=*)', $scope,
            [string[]]@("$Name;range=$Start-*"))
        $response = Send-MtAnssiAdLdapRequest -Connection $Connection -Request $request
        $entry = @($response.Entries)[0]
        $ranged = Select-MtAnssiAdLdapRange -Entry $entry -Name $Name
        if (-not $ranged) {
            throw "The directory did not return the values of $Name from $Start on " +
                "$DistinguishedName."
        }
        $null = $ranged -match ';range=\d+-(\d+|\*)$'
        foreach ($value in $entry.Attributes[$ranged].GetValues($ValueType)) {
            $values.Add($value)
        }
        $done = $Matches[1] -eq '*'
        if (-not $done) { $Start = [int]$Matches[1] + 1 }
    }
    return $values.ToArray()
}

function ConvertFrom-MtAnssiAdLdapEntry {
    <#
    .SYNOPSIS
    Turns one LDAP search entry into a table of its attribute values.

    .DESCRIPTION
    Returns a hashtable, whose keys ignore case, from each attribute name to the array of its
    values. An attribute listed in BinaryAttribute keeps its values as byte arrays; any other
    attribute gives text. An attribute that the directory returned in ranges, such as
    member;range=0-1499, is read to its end with Get-MtAnssiAdLdapRangedValue and stored under
    its plain name. An attribute that the directory did not return has no key.

    When a value list is too long, the directory returns the attribute twice: once under its
    plain name with no values, and once with a range option and the values ([MS-ADTS]
    3.1.1.3.1.3.3), in no set order. The ranged one always wins, so the result does not depend
    on the order of the two. A range asked by name can come with an empty range next to the
    populated one; a range without values is ignored, and gives no key when it is the only one.

    .PARAMETER Entry
    A System.DirectoryServices.Protocols.SearchResultEntry.

    .PARAMETER BinaryAttribute
    The names of the attributes to return as bytes, such as objectSid.

    .PARAMETER Connection
    The bound connection, used to read the rest of a ranged attribute.

    .EXAMPLE
    ConvertFrom-MtAnssiAdLdapEntry -Entry $entry -BinaryAttribute objectSid -Connection $connection

    Returns @{ sAMAccountName = @('alice'); objectSid = @(<bytes>) } for a user entry.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)]
        [object] $Entry,

        [AllowEmptyCollection()]
        [string[]] $BinaryAttribute = @(),

        [Parameter(Mandatory)]
        [object] $Connection
    )

    $values = @{}
    foreach ($attributeName in $Entry.Attributes.AttributeNames) {
        $name = ([string]$attributeName -split ';')[0]
        $isRanged = [string]$attributeName -match ';range=\d+-(\d+|\*)$'
        if (-not $isRanged -and $values.ContainsKey($name)) { continue }
        $type = if ($BinaryAttribute -contains $name) { [byte[]] } else { [string] }
        $read = @($Entry.Attributes[[string]$attributeName].GetValues($type))
        if ($isRanged -and $read.Count -eq 0) { continue }
        if ([string]$attributeName -match ';range=\d+-(\d+)$') {
            $next = [int]$Matches[1] + 1
            $read += @(Get-MtAnssiAdLdapRangedValue -Connection $Connection `
                    -DistinguishedName $Entry.DistinguishedName -Name $name -Start $next `
                    -ValueType $type)
        }
        $values[$name] = $read
    }
    return $values
}

function Get-MtAnssiAdLdapPagedRow {
    <#
    .SYNOPSIS
    Reads every page of one LDAP search on a bound connection.

    .DESCRIPTION
    Runs the paged search (Get-MtAnssiAdSearchRequest, Send-MtAnssiAdLdapRequest) from the
    first page to the last, following the paging cookie. Each entry becomes an object with
    its DistinguishedName and an Attribute table from ConvertFrom-MtAnssiAdLdapEntry, which
    reads ranged attributes to their end. Throws when a request fails or a page does not end
    with Success, so the caller never works on part of the data.

    .PARAMETER Connection
    The bound connection, from Get-MtAnssiAdSharedLdapConnection.

    .PARAMETER SearchBase
    Where to search.

    .PARAMETER Filter
    The LDAP filter, such as (objectClass=group).

    .PARAMETER Scope
    Base, OneLevel or Subtree (the default).

    .PARAMETER Name
    The attribute names to read.

    .PARAMETER BinaryAttribute
    The attributes of Name to read as bytes, such as objectSid.

    .PARAMETER SecurityDescriptorFlags
    Parts of nTSecurityDescriptor via BinaryAttribute: 1 owner, 2 group, 4 DACL. SACL (8)
    refused.

    .EXAMPLE
    $rows = Get-MtAnssiAdLdapPagedRow -Connection $connection -SearchBase $base `
        -Filter '(objectClass=group)' -Name 'member'

    Returns every entry of the search.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject[]])]
    param(
        [Parameter(Mandatory)] [object] $Connection,
        [Parameter(Mandatory)] [string] $SearchBase,
        [Parameter(Mandatory)] [string] $Filter,
        [ValidateSet('Base', 'OneLevel', 'Subtree')]
        [string] $Scope = 'Subtree',
        [Parameter(Mandatory)] [AllowEmptyCollection()] [string[]] $Name,
        [AllowEmptyCollection()] [string[]] $BinaryAttribute = @(),
        [ValidateRange(0, 7)]
        [int] $SecurityDescriptorFlags = 0
    )

    $rows = [System.Collections.Generic.List[object]]::new()
    $cookie = [byte[]]@()
    do {
        $request = Get-MtAnssiAdSearchRequest -SearchBase $SearchBase -Filter $Filter `
            -Scope $Scope -Name $Name -Cookie $cookie `
            -SecurityDescriptorFlags $SecurityDescriptorFlags
        $response = Send-MtAnssiAdLdapRequest -Connection $Connection -Request $request
        foreach ($entry in $response.Entries) {
            $rows.Add([pscustomobject]@{
                    DistinguishedName = [string]$entry.DistinguishedName
                    Attribute         = ConvertFrom-MtAnssiAdLdapEntry -Entry $entry `
                        -BinaryAttribute $BinaryAttribute -Connection $Connection
                })
        }
        $cookie = [byte[]]@()
        foreach ($control in $response.Controls) {
            $isPaging = $control -is `
                [System.DirectoryServices.Protocols.PageResultResponseControl]
            if ($isPaging -and $null -ne $control.Cookie) {
                $cookie = [byte[]]$control.Cookie
            }
        }
    } while ($cookie.Length -gt 0)
    return $rows.ToArray()
}

function Search-MtAnssiAdLdap {
    <#
    .SYNOPSIS
    Searches the directory over the pack's own LDAP connection (Maester's DC and TLS mode).

    .DESCRIPTION
    Takes the shared connection of Get-MtAnssiAdSharedLdapConnection, as the identity running
    Maester, and runs one paged search (Get-MtAnssiAdSearchRequest). Each entry becomes an object
    with its DistinguishedName and an Attribute table from ConvertFrom-MtAnssiAdLdapEntry, which
    reads ranged attributes to their end. The shared connection is reused across a run and not
    disposed here; after a transport failure it is dropped and the search retried once on a fresh
    connection. It throws when the details are not usable, the bind or a request fails, or a page
    or range does not end with Success, so no caller works on part of the data.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .PARAMETER Filter
    The LDAP filter, such as (objectClass=group).

    .PARAMETER Attribute
    The attributes to read as text.

    .PARAMETER BinaryAttribute
    The attributes to read as bytes, such as objectSid.

    .PARAMETER SearchBase
    Where to search. Defaults to the domain naming context of Maester's connection.

    .PARAMETER Scope
    Base, OneLevel or Subtree (the default).

    .PARAMETER SecurityDescriptorFlags
    Parts of nTSecurityDescriptor via BinaryAttribute: 1 owner, 2 group, 4 DACL. SACL (8) refused.

    .EXAMPLE
    Search-MtAnssiAdLdap -Evidence $adState.ProtocolEvidence -Filter '(objectClass=group)' `
        -Attribute member
    #>
    [CmdletBinding(PositionalBinding = $false)]
    [OutputType([pscustomobject[]])]
    param(
        [Parameter(Mandatory)] [AllowNull()] [object] $Evidence,
        [Parameter(Mandatory)] [string] $Filter,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [string[]] $Attribute,
        [AllowEmptyCollection()]
        [string[]] $BinaryAttribute = @(),
        [string] $SearchBase,
        [ValidateSet('Base', 'OneLevel', 'Subtree')]
        [string] $Scope = 'Subtree',
        [ValidateRange(1, 7)]
        [int] $SecurityDescriptorFlags = 0
    )

    $endpoint = Get-MtAnssiAdLdapEndpoint -Evidence $Evidence
    if (-not $SearchBase) { $SearchBase = $endpoint.SearchBase }
    $names = [string[]]@(@($Attribute) + @($BinaryAttribute))
    $attempt = 0
    while ($true) {
        try {
            $connection = Get-MtAnssiAdSharedLdapConnection -Endpoint $endpoint `
                -Evidence $Evidence
            $rows = @(Get-MtAnssiAdLdapPagedRow -Connection $connection `
                    -SearchBase $SearchBase -Filter $Filter -Scope $Scope -Name $names `
                    -BinaryAttribute $BinaryAttribute `
                    -SecurityDescriptorFlags $SecurityDescriptorFlags)
            break
        } catch {
            if (Test-MtAnssiAdLdapTransportError -ErrorRecord $_) {
                Close-MtAnssiAdSharedLdapConnection
                if ($attempt -eq 0) {
                    $attempt++
                    continue
                }
            }
            throw
        }
    }
    Write-Verbose "Read $($rows.Count) entries under $SearchBase from $($endpoint.Server)."
    return $rows
}

function Search-MtAnssiAdLdapByDn {
    <#
    .SYNOPSIS
    Reads attributes of a list of objects, given by distinguished name, with the pack's search.

    .DESCRIPTION
    Runs Search-MtAnssiAdLdap with a filter that matches the objects by distinguished name,
    (|(distinguishedName=...)(...)), the values escaped for the filter, in batches so that a
    filter stays short. Returns the rows of every batch; an object that the identity cannot read
    or that does not exist has no row. Throws when a search throws, so a caller never works on
    part of the objects.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .PARAMETER DistinguishedName
    The objects to read.

    .PARAMETER Attribute
    The attributes to read as text.

    .PARAMETER BinaryAttribute
    The attributes to read as bytes.

    .PARAMETER FilterAttribute
    The attribute to compare with the names: distinguishedName by default. With memberOf, the
    search returns the direct members of the groups named.

    .PARAMETER BatchSize
    The number of objects per search, 100 by default.

    .EXAMPLE
    Search-MtAnssiAdLdapByDn -Evidence $adState.ProtocolEvidence -DistinguishedName $dns `
        -Attribute 'msDS-ResultantPSO'

    Returns one row per object read.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)] [AllowNull()]
        [object] $Evidence,

        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [string[]] $DistinguishedName,

        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [string[]] $Attribute,

        [AllowEmptyCollection()]
        [string[]] $BinaryAttribute = @(),

        [ValidateSet('distinguishedName', 'memberOf')]
        [string] $FilterAttribute = 'distinguishedName',

        [ValidateRange(1, 500)]
        [int] $BatchSize = 100
    )

    $rows = [System.Collections.Generic.List[object]]::new()
    for ($start = 0; $start -lt $DistinguishedName.Count; $start += $BatchSize) {
        $end = [Math]::Min($start + $BatchSize, $DistinguishedName.Count) - 1
        $terms = foreach ($dn in $DistinguishedName[$start..$end]) {
            "($FilterAttribute=$(ConvertTo-MtAnssiAdLdapFilterValue -Value $dn))"
        }
        $found = Search-MtAnssiAdLdap -Evidence $Evidence -Filter "(|$($terms -join ''))" `
            -Attribute $Attribute -BinaryAttribute $BinaryAttribute
        foreach ($row in $found) { $rows.Add($row) }
    }
    return $rows.ToArray()
}
