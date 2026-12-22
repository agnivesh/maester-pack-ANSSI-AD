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

function Get-MtAnssiAdAccountType {
    <#
    .SYNOPSIS
    Says whether an entry is a user or a computer, also when it hides its class.

    .DESCRIPTION
    Returns Computer or User from objectClass, and Other for an object of another class. When the
    class was not returned, the account type decides: sAMAccountType (0x30000000 user,
    0x30000001 machine, 0x30000002 trust), else the account type flags of userAccountControl.
    The directory keeps the two in step. A trust account is a user, as its class is. Returns
    Unknown when neither was read.

    .PARAMETER Attribute
    The attribute table of a row of Search-MtAnssiAdLdap, read with objectClass, sAMAccountType
    and userAccountControl.

    .EXAMPLE
    Get-MtAnssiAdAccountType -Attribute @{ sAMAccountType = @('805306368') }

    Returns 'User'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [System.Collections.IDictionary] $Attribute
    )

    $class = @($Attribute['objectClass'] | Where-Object { $_ })
    if ($class -contains 'computer') { return 'Computer' }
    if ($class -contains 'user') { return 'User' }
    if ($class.Count -gt 0) { return 'Other' }

    $byAccountType = @{ '805306368' = 'User'; '805306369' = 'Computer'; '805306370' = 'User' }
    $type = $byAccountType[[string]@($Attribute['sAMAccountType'])[0]]
    if ($type) { return $type }

    $flags = ConvertTo-MtAnssiAdUserAccountControl -Value @($Attribute['userAccountControl'])[0]
    # WORKSTATION_TRUST or SERVER_TRUST; then NORMAL_ACCOUNT or INTERDOMAIN_TRUST.
    if (($flags -band 0x3000) -ne 0) { return 'Computer' }
    if (($flags -band 0xA00) -ne 0) { return 'User' }
    return 'Unknown'
}

function Get-MtAnssiAdComputerAccountType {
    <#
    .SYNOPSIS
    Returns MSA when a computer entry is a managed service account, else Computer.

    .DESCRIPTION
    Maester's Computers entries carry no ObjectClass, and its ServiceAccounts category lists
    only group managed service accounts, so a standalone managed service account (a subclass
    of computer) arrives as a computer with no class to judge by. The pack's own search for
    managed service accounts (Read-MtAnssiAdManagedServiceAccount) finds it by class: when
    the entry's distinguished name is in ManagedDn it is an MSA. Else its ObjectClass, when
    returned, decides. An entry matched by neither is reported as a computer: the search
    finds managed accounts a reader can see by class or by what only they carry, and ordinary
    computers are not in it.

    .PARAMETER Item
    A collected computer account object.

    .PARAMETER ManagedDn
    The distinguished names of the managed service accounts the pack's own search found.

    .EXAMPLE
    Get-MtAnssiAdComputerAccountType -Item $computer -ManagedDn $foundDn
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [object] $Item,

        [AllowEmptyCollection()]
        [string[]] $ManagedDn = @()
    )

    if ($null -eq $Item) { return 'Computer' }
    $dn = [string]$Item.DistinguishedName
    if ($dn -and $dn -in $ManagedDn) { return 'MSA' }
    $prop = $Item.PSObject.Properties['ObjectClass']
    if ($null -eq $prop -or $null -eq $prop.Value) { return 'Computer' }
    $msaClasses = @(
        'msDS-ManagedServiceAccount'
        'msDS-GroupManagedServiceAccount'
        'msDS-DelegatedManagedServiceAccount'
    )
    foreach ($cls in @($prop.Value)) {
        if ($cls -in $msaClasses) { return 'MSA' }
    }
    return 'Computer'
}

function Get-MtAnssiAdDormantAccount {
    <#
    .SYNOPSIS
    Finds the dormant accounts among user or computer accounts.

    .DESCRIPTION
    Goes through the accounts once and skips the disabled ones. An enabled account is dormant when
    its password was last set before PasswordCutoff, or never, and its last activity is before
    ActivityCutoff. The last activity is the last logon, or the creation date for an account that
    never logged on.

    An account whose enabled state is unknown, or a null entry, is not assessed: it is counted in
    both UnassessedCount and UnknownEnabledCount, so that the caller does not take it for a
    disabled account. An enabled account without activity dates is counted in EnabledCount and
    UnassessedCount, but not UnknownEnabledCount.

    A plain loop is used on purpose: directories can hold hundreds of thousands of accounts and
    a script block per account is several times slower.

    .PARAMETER Account
    The accounts, as collected for the Users or Computers category.

    .PARAMETER Type
    The text stored in the Type of each dormant account, for example User or Computer.

    .PARAMETER PasswordCutoff
    Accounts whose password was set after this date are not dormant.

    .PARAMETER ActivityCutoff
    Accounts that were active after this date are not dormant.

    .EXAMPLE
    Get-MtAnssiAdDormantAccount -Account $users -Type User -PasswordCutoff $a -ActivityCutoff $b

    Returns the number of enabled accounts, the number of accounts with an unknown enabled state,
    the total number of accounts that could not be assessed and the dormant accounts.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Account,

        [Parameter(Mandatory)]
        [string] $Type,

        [Parameter(Mandatory)]
        [datetime] $PasswordCutoff,

        [Parameter(Mandatory)]
        [datetime] $ActivityCutoff
    )

    Write-Verbose "Looking for dormant $Type accounts."

    $enabledCount = 0
    $unknownEnabledCount = 0
    $unassessedCount = 0
    $dormant = [System.Collections.Generic.List[object]]::new()

    foreach ($item in $Account) {
        if ($null -eq $item.Enabled) { $unassessedCount++; $unknownEnabledCount++; continue }
        if ($item.Enabled -ne $true) { continue }
        $enabledCount++
        $lastActivity = $item.LastLogonDate ?? $item.Created
        if ($null -eq $lastActivity) { $unassessedCount++; continue }

        $passwordOld = $null -eq $item.PasswordLastSet -or $item.PasswordLastSet -lt $PasswordCutoff
        $inactive = $lastActivity -lt $ActivityCutoff

        if ($passwordOld -and $inactive) {
            $dormant.Add([PSCustomObject]@{
                    Type              = $Type
                    SamAccountName    = $item.SamAccountName
                    DistinguishedName = $item.DistinguishedName
                    PasswordLastSet   = $item.PasswordLastSet
                    LastLogonDate     = $item.LastLogonDate
                    Created           = $item.Created
                })
        }
    }

    return [PSCustomObject]@{
        EnabledCount        = $enabledCount
        UnknownEnabledCount = $unknownEnabledCount
        UnassessedCount     = $unassessedCount
        Dormant             = $dormant.ToArray()
    }
}

function Get-MtAnssiAdMaesterManagedType {
    <#
    .SYNOPSIS
    Says what kind of managed service account Maester's data shows a computer to be.

    .DESCRIPTION
    A computer whose distinguished name is a key of Listed is a gMSA (Maester's ServiceAccounts
    category), even when its object classes were not returned. Else its object classes decide,
    in any case. Returns gMSA, dMSA or MSA, or an empty text when Maester's data does not show
    the computer to be a managed service account.

    .PARAMETER Computer
    The entry of the Computers category, or $null.

    .PARAMETER DistinguishedName
    The distinguished name of the account.

    .PARAMETER Listed
    A hashtable whose keys are the distinguished names of the ServiceAccounts category.

    .EXAMPLE
    Get-MtAnssiAdMaesterManagedType -Computer $entry -DistinguishedName $dn -Listed $listed

    Returns 'gMSA' when $dn is a key of $listed.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()] [object] $Computer,
        [AllowEmptyString()] [string] $DistinguishedName,
        [Parameter(Mandatory)] [hashtable] $Listed
    )

    if ($DistinguishedName -and $Listed.ContainsKey($DistinguishedName)) { return 'gMSA' }
    $types = [ordered]@{
        'msDS-GroupManagedServiceAccount'     = 'gMSA'
        'msDS-DelegatedManagedServiceAccount' = 'dMSA'
        'msDS-ManagedServiceAccount'          = 'MSA'
    }
    foreach ($class in $types.Keys) {
        if ($Computer.ObjectClass -contains $class) { return $types[$class] }
    }
    return ''
}

function Get-MtAnssiAdManagedAccountGap {
    <#
    .SYNOPSIS
    Says what keeps the managed service accounts check from passing, and what its result must say.

    .DESCRIPTION
    An enabled account whose enabled state or password date was not read cannot be judged: it is
    in Unread and in Gap. So are a failed search of the pack (standalone and delegated accounts
    were not looked for) and List Object mode. Gap is empty when nothing prevents a pass.

    Note holds the sentences for every result: which accounts only Maester and which only the
    pack's search identified (Format-MtAnssiAdSourceGap; only gMSAs and accounts that hide their
    class can be compared, because Maester gives no class for the others), how the pack read,
    the note on List Object mode and the limit on containers that cannot be listed.

    .PARAMETER Account
    The result of Get-MtAnssiAdManagedServiceAccount.

    .PARAMETER Read
    The result of Read-MtAnssiAdManagedServiceAccount.

    .PARAMETER ListObject
    The result of Get-MtAnssiAdListObjectGap.

    .EXAMPLE
    Get-MtAnssiAdManagedAccountGap -Account $accounts -Read $read -ListObject $listObject

    Returns Unread, Gap and Note.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [AllowNull()]
        [object[]] $Account,

        [Parameter(Mandatory)]
        [object] $Read,

        [Parameter(Mandatory)]
        [object] $ListObject
    )

    $unread = @($Account | Where-Object {
            $null -eq $_.Enabled -or ($_.Enabled -eq $true -and -not $_.PasswordRead) })
    $gap = ''
    if ($unread.Count -gt 0) {
        $gap = "$($unread.Count) of $($Account.Count) managed service accounts could not be " +
        "assessed ($(Format-MtAnssiAdObjectName -InputObject $unread)): their " +
        'userAccountControl or pwdLastSet was not returned. '
    }
    $note = ''
    if ($Read.Reason) {
        $gap += "The pack's own search failed, so the standalone and delegated managed service " +
        "accounts that Maester does not identify were not looked for. $($Read.Reason) "
    } else {
        $note = Format-MtAnssiAdSourceGap -Kind 'managed service accounts' `
            -OnlyPack @($Account | Where-Object { $_.Source -eq 'Pack' -and
                    $_.Type -in 'gMSA', 'Unknown' } | ForEach-Object { $_.Name }) `
            -OnlyMaester @($Account | Where-Object { $_.Source -eq 'Maester' } |
                ForEach-Object { $_.Name })
    }
    $parts = @($note, $Read.Note, $ListObject.Note, (Get-MtAnssiAdListContentsLimit)) -ne ''
    return [pscustomobject]@{
        Unread = $unread
        Gap    = ($gap + $ListObject.Gap).Trim()
        Note   = $parts -join ' '
    }
}

function Merge-MtAnssiAdManagedAccount {
    <#
    .SYNOPSIS
    Joins what Maester and the pack's own search returned for one managed service account.

    .DESCRIPTION
    The pack's search gives the account's own values, read directly. Maester gives the computer
    entry (the values of the Computers category) and the entry of the ServiceAccounts category.
    Each value comes from the search when it was read there, else from the computer entry, else
    from the service account entry. Maester's password date of $null means the password was
    never set, so it counts as read when the computer entry exists; the service account entry
    holds no password date.

    Returns DistinguishedName, Name, Type, Enabled, PasswordRead, PasswordLastSet, LastLogonDate
    and Source: Maester when only Maester identified the account as managed, Pack when only the
    search did, Both otherwise.

    .PARAMETER Computer
    The entry of the Computers category, or $null.

    .PARAMETER Searched
    The result of ConvertTo-MtAnssiAdManagedAccount, or $null.

    .PARAMETER Service
    The entry of the ServiceAccounts category, or $null.

    .PARAMETER MaesterType
    What Maester's data says the account is (gMSA, MSA, dMSA), or empty when it does not tell.

    .EXAMPLE
    Merge-MtAnssiAdManagedAccount -Computer $entry -Searched $row -Service $null -MaesterType ''

    Returns the account with the search's values and Source Pack.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [object] $Computer,
        [AllowNull()] [object] $Searched,
        [AllowNull()] [object] $Service,
        [AllowEmptyString()] [string] $MaesterType
    )

    $own = @($Searched, $Computer, $Service).Where({ $null -ne $_ }, 'First')[0]
    $type = @($Searched.Type, $MaesterType).Where({ $_ -and $_ -ne 'Unknown' }, 'First')[0]
    if (-not $type) { $type = 'Unknown' }
    $source = 'Both'
    if (-not $Searched) { $source = 'Maester' } elseif (-not $MaesterType) { $source = 'Pack' }

    $enabled = @($Searched.Enabled, $Computer.Enabled, $Service.Enabled).Where(
        { $null -ne $_ }, 'First')[0]
    $passwordRead = [bool]($Searched.PasswordRead -or $Computer)
    $passwordDate = if ($Searched.PasswordRead) { $Searched.PasswordLastSet } else {
        $Computer.PasswordLastSet }
    $logon = @($Searched.LastLogonDate, $Computer.LastLogonDate).Where({ $_ }, 'First')[0]
    $name = [string]@($Computer.Name, $Searched.Name, $own.DistinguishedName).Where(
        { $_ }, 'First')[0]
    return [pscustomobject]@{
        DistinguishedName = $own.DistinguishedName
        Name              = $name
        Type              = $type
        Enabled           = $enabled
        PasswordRead      = $passwordRead
        PasswordLastSet   = $passwordDate
        LastLogonDate     = $logon
        Source            = $source
    }
}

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

function Get-MtAnssiAdServiceAccountAesSupport {
    <#
    .SYNOPSIS
    Tells for each user account with a service principal name whether it declares AES.

    .DESCRIPTION
    Takes the rows of the pack's search for user accounts with a servicePrincipalName and
    returns one object per account with Name, DistinguishedName, Enabled (from
    userAccountControl; $null when it was not read, is 0 or negative, as
    ConvertTo-MtAnssiAdUserAccountControl rules), ServicePrincipalName (all names), Types (the
    value of msDS-SupportedEncryptionTypes) and SupportsAes: $true when AES128 (0x8) or AES256
    (0x10) is set, $false when neither is set or the attribute is not set, $null when the value
    is not a number.

    The krbtgt account of the domain and those of the read-only domain controllers are left out:
    they are the accounts of the key distribution center, not service accounts. An account is
    that of a read-only domain controller when its name is krbtgt_ followed by a number and
    msDS-SecondaryKrbTgtNumber, which only the system can write, has a value. Any other account
    whose name starts with krbtgt_ is judged, also when that attribute could not be read.

    .PARAMETER Row
    The rows returned by Search-MtAnssiAdLdap with sAMAccountName, servicePrincipalName,
    msDS-SupportedEncryptionTypes, userAccountControl and msDS-SecondaryKrbTgtNumber.

    .EXAMPLE
    Get-MtAnssiAdServiceAccountAesSupport -Row $rows

    Returns one object per service account.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Row
    )

    foreach ($item in $Row) {
        $name = [string]@($item.Attribute['sAMAccountName'])[0]
        $number = @($item.Attribute['msDS-SecondaryKrbTgtNumber'])[0]
        $isRodcKrbtgt = $number -and $name -match '^krbtgt_[0-9]+\z'
        if ($name -eq 'krbtgt' -or $isRodcKrbtgt) { continue }

        $types = @($item.Attribute['msDS-SupportedEncryptionTypes'])[0]
        $value = 0
        $supportsAes = $null
        if ([string]::IsNullOrEmpty($types) -or [int]::TryParse($types, [ref]$value)) {
            $supportsAes = ($value -band 0x18) -ne 0
        }
        $flags = ConvertTo-MtAnssiAdUserAccountControl `
            -Value @($item.Attribute['userAccountControl'])[0]
        $enabled = $null
        if ($null -ne $flags) { $enabled = ($flags -band 0x2) -eq 0 }

        [pscustomobject]@{
            Name                 = $name
            DistinguishedName    = $item.DistinguishedName
            Enabled              = $enabled
            ServicePrincipalName = @($item.Attribute['servicePrincipalName'])
            Types                = $types
            SupportsAes          = $supportsAes
        }
    }
}

function Get-MtAnssiAdStaleComputer {
    <#
    .SYNOPSIS
    Finds the computer accounts with an old date attribute, by default only the enabled ones.

    .DESCRIPTION
    Goes through the computer accounts once and, unless IncludeDisabled is set, skips the disabled
    ones. A checked computer is stale when the chosen date attribute is before Cutoff. A computer
    without a value is stale only when NullIsStale is set.

    A computer that cannot be assessed is counted in UnknownCount and is never stale: without
    IncludeDisabled, its Enabled state is $null, because the directory did not return it; or it is
    checked, has no value and NullIsStale is not set. The caller must not pass a test while
    UnknownCount is not 0.

    .PARAMETER Computer
    The computer accounts, as collected for the Computers category.

    .PARAMETER Attribute
    The date attribute of the computer account to check, PasswordLastSet or LastLogonDate.

    .PARAMETER Cutoff
    Computers whose date is before this date are stale.

    .PARAMETER NullIsStale
    Treat a computer without a value as stale.

    .PARAMETER IncludeDisabled
    Check every computer, whatever its Enabled state, disabled or not returned.

    .EXAMPLE
    Get-MtAnssiAdStaleComputer -Computer $servers -Attribute PasswordLastSet -Cutoff $date

    Returns the number of enabled computers in EnabledCount, the number of computers that could not
    be assessed in UnknownCount and, in Stale, one object per stale computer with its Computer
    account and its Date.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Computer,

        [Parameter(Mandatory)]
        [ValidateSet('PasswordLastSet', 'LastLogonDate')]
        [string] $Attribute,

        [Parameter(Mandatory)]
        [datetime] $Cutoff,

        [switch] $NullIsStale,

        [switch] $IncludeDisabled
    )

    $enabledCount = 0
    $unknownCount = 0
    $stale = [System.Collections.Generic.List[object]]::new()

    foreach ($item in $Computer) {
        if ($item.Enabled -eq $true) {
            $enabledCount++
        } elseif (-not $IncludeDisabled) {
            if ($null -eq $item.Enabled) { $unknownCount++ }
            continue
        }

        $date = $item.$Attribute
        if ($null -ne $date) {
            $isStale = $date -lt $Cutoff
        } elseif ($NullIsStale) {
            $isStale = $true
        } else {
            $unknownCount++
            $isStale = $false
        }

        if ($isStale) {
            $stale.Add([PSCustomObject]@{
                    Computer = $item
                    Date     = $date
                })
        }
    }

    return [PSCustomObject]@{
        EnabledCount = $enabledCount
        UnknownCount = $unknownCount
        Stale        = $stale.ToArray()
    }
}

function Get-MtAnssiAdUnconstrainedAccount {
    <#
    .SYNOPSIS
    Finds the accounts trusted for unconstrained delegation, except writable domain controllers.

    .DESCRIPTION
    A user or computer account, enabled or disabled, is returned with Assessed true when it has
    the TRUSTED_FOR_DELEGATION flag. An account whose delegation state was not read is returned
    with Assessed false: the caller reports it as not assessed. The accounts known not to be
    trusted for delegation are left out. The enabled state is returned as read, $null when it was
    not read: it does not decide whether an account is returned.

    Only writable domain controllers are left out: unconstrained delegation is their default. A
    computer is one when its userAccountControl has SERVER_TRUST_ACCOUNT (0x2000) without
    PARTIAL_SECRETS_ACCOUNT, and a writable domain controller entry points to it. A read-only
    domain controller does not have the flag by default (its typical userAccountControl is
    0x5001000), and a computer that only claims to be a domain controller, by its primary group or
    an entry alone, is reported. A computer whose userAccountControl was not read is never left
    out.

    The accounts are read in plain loops: directories can hold hundreds of thousands of accounts
    and a script block per account is several times slower.

    .PARAMETER User
    The user accounts, as collected for the Users category.

    .PARAMETER Computer
    The computer accounts, as collected for the Computers category.

    .PARAMETER DomainController
    The domain controller entries, as collected for the DomainControllers category.

    .EXAMPLE
    Get-MtAnssiAdUnconstrainedAccount -User $users -Computer $computers -DomainController $entries

    Returns one object with Type, Name, DistinguishedName, Enabled, OperatingSystem, LastLogonDate
    and Assessed for each account.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $User,

        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Computer,

        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $DomainController
    )

    # The controllers hold the very account objects of $Computer: compare the objects, not names.
    $controllerAccounts = [System.Collections.Generic.HashSet[object]]::new(
        [System.Collections.Generic.ReferenceEqualityComparer]::Instance)
    foreach ($controller in @(Get-MtAnssiAdDomainController -Computer $Computer `
                -DomainController $DomainController)) {
        # SERVER_TRUST_ACCOUNT (0x2000) set and PARTIAL_SECRETS_ACCOUNT (0x04000000) cleared.
        $flags = ConvertTo-MtAnssiAdUserAccountControl `
            -Value $controller.Computer.UserAccountControl
        $serverTrustOnly = ($flags -band 0x04002000) -eq 0x2000
        if ("$($controller.EntryType):$serverTrustOnly" -eq 'Writable:True') {
            $null = $controllerAccounts.Add($controller.Computer)
        }
    }

    # Key: TrustedForDelegation, empty when it was not read. A key that is not listed (not
    # trusted) leaves the account out.
    $assessedByTrust = @{ 'True' = $true; '' = $false }

    $found = [System.Collections.Generic.List[object]]::new()
    $accountsByType = [ordered]@{ User = $User; Computer = $Computer }
    foreach ($type in $accountsByType.Keys) {
        foreach ($item in $accountsByType[$type]) {
            $trust = [string]$item.TrustedForDelegation
            if ($null -eq $item -or -not $assessedByTrust.ContainsKey($trust) -or
                $controllerAccounts.Contains($item)) {
                continue
            }
            $found.Add([PSCustomObject]@{
                    Type              = $type
                    Name              = $item.SamAccountName
                    DistinguishedName = $item.DistinguishedName
                    Enabled           = $item.Enabled
                    OperatingSystem   = $item.OperatingSystem
                    LastLogonDate     = $item.LastLogonDate
                    Assessed          = $assessedByTrust[$trust]
                })
        }
    }

    Write-Verbose "Accounts possibly trusted for unconstrained delegation: $($found.Count)"
    return $found.ToArray()
}

function Read-MtAnssiAdManagedServiceAccount {
    <#
    .SYNOPSIS
    Finds the managed service accounts of the domain with the pack's own search.

    .DESCRIPTION
    Maester gives no object class for computers, and its ServiceAccounts category lists only the
    group managed service accounts, so the pack searches itself, as the identity running
    Maester: the group (gMSA), standalone (MSA) and delegated (dMSA) managed service accounts,
    by their class and by what only they carry, so that an account that hides its class from the
    reader is found too: msDS-ManagedPasswordInterval (gMSA and dMSA must have it) and
    msDS-HostServiceAccountBL (an MSA installed on a host has it). A standalone account that
    was never installed and hides its class, and an account that hides all of these, are not
    found. A dMSA is hidden from ordinary readers by its default security descriptor.

    Returns Account, one object for each entry (ConvertTo-MtAnssiAdManagedAccount; Type is
    Unknown when the class was not returned), Note, how many entries were read and as whom, and
    Reason, the sentence to skip with when the connection details are missing or the search
    fails. Account is empty when the domain has none.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .EXAMPLE
    Read-MtAnssiAdManagedServiceAccount -State $adState

    Returns Account, Note and Reason.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowNull()]
        [object] $State
    )

    $classes = 'msDS-GroupManagedServiceAccount', 'msDS-ManagedServiceAccount',
    'msDS-DelegatedManagedServiceAccount'
    $filter = '(|' + (($classes | ForEach-Object { "(objectClass=$_)" }) -join '') +
    '(msDS-ManagedPasswordInterval=*)(msDS-HostServiceAccountBL=*))'
    $read = Read-MtAnssiAdObject -State $State -Subject 'managed service accounts' `
        -SearchBase ([string]$State.RootDSE.DefaultNamingContext) -Filter $filter `
        -Class $classes -Attribute 'objectClass', 'sAMAccountName', 'userAccountControl',
    'pwdLastSet', 'lastLogonTimestamp'
    $result = [pscustomobject]@{ Account = @(); Note = $read.Note; Reason = $read.Reason }
    if ($read.Reason) { return $result }

    # An entry returned without a class matched by what only these accounts carry.
    $result.Account = @(@($read.Row) + @($read.Hidden) |
            ForEach-Object { ConvertTo-MtAnssiAdManagedAccount -Row $_ })
    $result.Note = Format-MtAnssiAdReadNote -Context (Get-MtAnssiAdReadContext -State $State) `
        -Subject "The managed service accounts ($($result.Account.Count))"
    return $result
}

function Select-MtAnssiAdAccountFlag {
    <#
    .SYNOPSIS
    Splits privileged accounts by a userAccountControl flag: set, clear, or not read.

    .DESCRIPTION
    Reads the userAccountControl of each account as Maester collects it, through
    ConvertTo-MtAnssiAdUserAccountControl (a missing, 0 or negative value is not read). Returns
    Finding (the accounts that have the flag, or lack it when Absent is set) and Unassessed (the
    number of accounts whose userAccountControl was not read).

    .PARAMETER Account
    The privileged accounts, as returned by Get-MtAnssiAdPrivilegedAccount.

    .PARAMETER Flag
    The flag to look for, such as 0x10000 (DONT_EXPIRE_PASSWORD).

    .PARAMETER Absent
    Return accounts that lack the flag instead of those that have it.

    .EXAMPLE
    Select-MtAnssiAdAccountFlag -Account $privileged.Account -Flag 0x10000

    Returns the accounts with a password that never expires, and the number not assessed.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Account,

        [Parameter(Mandatory)]
        [int] $Flag,

        [switch] $Absent
    )

    $finding = [System.Collections.Generic.List[object]]::new()
    $unassessed = 0
    foreach ($item in $Account) {
        $value = ConvertTo-MtAnssiAdUserAccountControl -Value $item.Item.UserAccountControl
        if ($null -eq $value) {
            $unassessed++
        } elseif ($Absent) {
            if (($value -band $Flag) -eq 0) { $finding.Add($item) }
        } elseif (($value -band $Flag) -ne 0) {
            $finding.Add($item)
        }
    }
    return [pscustomobject]@{ Finding = $finding.ToArray(); Unassessed = $unassessed }
}

function Select-MtAnssiAdUnmanagedComputer {
    <#
    .SYNOPSIS
    Leaves the managed service accounts out of the computers that may be servers.

    .DESCRIPTION
    A standalone managed service account is a computer by class and has no operating system, so
    it looks like a server that hides its own. Maester does not return the class of computers,
    so this runs the pack's own search for managed service accounts
    (Read-MtAnssiAdManagedServiceAccount) once, and returns the computers that it did not find.
    When the search fails the computers are returned unchanged, and Note says so with the reason.

    .PARAMETER Stale
    The computers, as in Stale of Get-MtAnssiAdStaleComputer, with Computer and Date.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .EXAMPLE
    Select-MtAnssiAdUnmanagedComputer -Stale $possible -State $adState

    Returns Stale, the computers that are no managed service account, and Note.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [object[]] $Stale,

        [Parameter(Mandatory)] [AllowNull()]
        [object] $State
    )

    $result = [pscustomobject]@{ Stale = $Stale; Note = '' }
    if ($Stale.Count -eq 0) { return $result }
    $read = Read-MtAnssiAdManagedServiceAccount -State $State
    if ($read.Reason) {
        $result.Note = " The pack's own search for standalone managed service accounts failed, " +
        "so they are listed with these computers. $($read.Reason)"
        return $result
    }
    $managed = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@($read.Account.DistinguishedName | Where-Object { $_ }),
        [System.StringComparer]::OrdinalIgnoreCase)
    $result.Stale = @($Stale | Where-Object {
            -not $managed.Contains([string]$_.Computer.DistinguishedName) })
    return $result
}

function Get-MtAnssiAdRodcKrbtgtDn {
    <#
    .SYNOPSIS
    Returns the distinguished names of confirmed RODC krbtgt_<number> accounts.

    .DESCRIPTION
    An account whose SamAccountName matches ^krbtgt_[0-9]+\z is a genuine RODC KDC account only
    when msDS-SecondaryKrbTgtNumber has a value. Checks the item property first and queries LDAP
    for any remaining candidates. When the attribute cannot be read, the account is not excluded.

    .PARAMETER Account
    The user accounts to inspect.

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .EXAMPLE
    Get-MtAnssiAdRodcKrbtgtDn -Account $users -Evidence $adState.ProtocolEvidence
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [AllowEmptyCollection()]
        [object[]] $Account = @(),

        [AllowNull()]
        [object] $Evidence
    )

    $rodcDns = @{}
    $candidates = [System.Collections.Generic.List[string]]::new()
    foreach ($entry in @($Account |
            Where-Object { ([string]$_.Item.SamAccountName) -match '^krbtgt_[0-9]+\z' })) {
        $hasProp = $null -ne $entry.Item.PSObject.Properties['msDS-SecondaryKrbTgtNumber']
        if ($hasProp -and -not [string]::IsNullOrWhiteSpace(
                [string]$entry.Item.'msDS-SecondaryKrbTgtNumber')) {
            $rodcDns[[string]$entry.Item.DistinguishedName] = $true
            continue
        }
        $candidates.Add([string]$entry.Item.DistinguishedName)
    }
    $queryDns = @($candidates | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($queryDns.Count -eq 0) { return $rodcDns }

    try {
        $rows = Search-MtAnssiAdLdapByDn -Evidence $Evidence -DistinguishedName $queryDns `
            -Attribute 'msDS-SecondaryKrbTgtNumber'
        foreach ($row in @($rows | Where-Object {
                    -not [string]::IsNullOrWhiteSpace(
                        [string]@($_.Attribute['msDS-SecondaryKrbTgtNumber'])[0]) })) {
            $rodcDns[$row.DistinguishedName] = $true
        }
    } catch {
        Write-Verbose "Could not verify msDS-SecondaryKrbTgtNumber: $($_.Exception.Message)"
    }
    return $rodcDns
}
