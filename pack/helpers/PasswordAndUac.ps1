function Get-MtAnssiAdComputerUacMap {
    <#
    .SYNOPSIS
    Indexes computer accounts by normalized distinguishedName and objectSid keys.

    .PARAMETER Computer
    The computer accounts, as collected for the Computers category.

    .EXAMPLE
    Get-MtAnssiAdComputerUacMap -Computer $adState.Computers
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Computer
    )

    $map = @{}
    foreach ($comp in $Computer) {
        if ($null -eq $comp) { continue }
        foreach ($key in @(Get-MtAnssiAdAccountIdentityKey -Item $comp)) {
            $map[$key.ToLowerInvariant()] = $comp
        }
    }
    return $map
}

function Get-MtAnssiAdDesKeyOnlyFlag {
    <#
    .SYNOPSIS
    Resolves whether USE_DES_KEY_ONLY (0x200000) is set on a collected account.

    .DESCRIPTION
    Returns $true when USE_DES_KEY_ONLY is set, $false when it is clear, and $null when the flag
    was not returned. User accounts are read from UseDESKeyOnly; computers and service accounts
    are read from UseDESKeyOnly if present, otherwise from userAccountControl (0x200000).

    .PARAMETER Item
    The collected account object, or $null.

    .PARAMETER Type
    The account type: User, Computer, or MSA.

    .PARAMETER FallbackUac
    Optional fallback UserAccountControl value from a matching Computer entry.

    .EXAMPLE
    Get-MtAnssiAdDesKeyOnlyFlag -Item $user -Type 'User'
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()]
        [object] $Item,

        [Parameter(Mandatory)]
        [string] $Type,

        [AllowNull()]
        [object] $FallbackUac
    )

    if ($null -eq $Item) { return $null }
    if ($Type -eq 'User') { return $Item.UseDESKeyOnly }
    if ($null -ne $Item.PSObject.Properties['UseDESKeyOnly'] -and
        $null -ne $Item.UseDESKeyOnly) {
        return [bool]$Item.UseDESKeyOnly
    }
    $uac = ConvertTo-MtAnssiAdUserAccountControl -Value $Item.UserAccountControl
    if ($null -eq $uac) {
        $uac = ConvertTo-MtAnssiAdUserAccountControl -Value $FallbackUac
    }
    if ($null -eq $uac) { return $null }
    return ($uac -band 0x200000) -ne 0
}

function Get-MtAnssiAdDesKeyOnlyRow {
    <#
    .SYNOPSIS
    Builds a result row for Get-MtAnssiAdDesKeyOnlyAccount with optional Computer fallbacks.

    .PARAMETER Item
    The collected account object, or $null.

    .PARAMETER Type
    The account type: User, Computer, or MSA.

    .PARAMETER FallbackItem
    Optional matching Computer entry used when an MSA lacks reporting fields.

    .PARAMETER Assessed
    Whether USE_DES_KEY_ONLY could be assessed for the account.

    .EXAMPLE
    Get-MtAnssiAdDesKeyOnlyRow -Item $msa -Type 'MSA' -FallbackItem $comp -Assessed $true
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [AllowNull()]
        [object] $Item,

        [Parameter(Mandatory)]
        [string] $Type,

        [AllowNull()]
        [object] $FallbackItem,

        [Parameter(Mandatory)]
        [bool] $Assessed
    )

    if ($null -eq $Item) {
        return [PSCustomObject]@{
            Type = $Type; Name = $null; DistinguishedName = $null; Enabled = $null
            PasswordLastSet = $null; LastLogonDate = $null; Assessed = $Assessed
        }
    }
    $enabled = $Item.Enabled
    $pwdLastSet = $Item.PasswordLastSet
    $lastLogon = $Item.LastLogonDate
    if ($Type -eq 'MSA' -and $null -ne $FallbackItem) {
        if ($null -eq $enabled) { $enabled = $FallbackItem.Enabled }
        if ($null -eq $pwdLastSet) { $pwdLastSet = $FallbackItem.PasswordLastSet }
        if ($null -eq $lastLogon) { $lastLogon = $FallbackItem.LastLogonDate }
    }
    return [PSCustomObject]@{
        Type              = $Type
        Name              = $Item.SamAccountName
        DistinguishedName = $Item.DistinguishedName
        Enabled           = $enabled
        PasswordLastSet   = $pwdLastSet
        LastLogonDate     = $lastLogon
        Assessed          = $Assessed
    }
}

function Get-MtAnssiAdUnseenFallbackUac {
    <#
    .SYNOPSIS
    Checks whether an account was already seen and returns any fallback Computer entry and UAC.

    .PARAMETER Item
    A collected account object.

    .PARAMETER Seen
    A case-insensitive HashSet tracking seen identity keys.

    .PARAMETER ComputerUac
    A hashtable mapping normalized identity keys to Computer account objects.

    .EXAMPLE
    Get-MtAnssiAdUnseenFallbackUac -Item $msa -Seen $seen -ComputerUac $computerUac
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [AllowNull()]
        [object] $Item,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Collections.Generic.HashSet[string]] $Seen,

        [Parameter(Mandatory)]
        [hashtable] $ComputerUac
    )

    $keys = @(Get-MtAnssiAdAccountIdentityKey -Item $Item)
    foreach ($key in $keys) {
        if ($Seen.Contains($key)) {
            return [PSCustomObject]@{
                IsDuplicate  = $true
                FallbackUac  = $null
                FallbackItem = $null
            }
        }
    }
    $fallbackItem = $null
    $fallbackUac = $null
    foreach ($key in $keys) {
        $null = $Seen.Add($key)
        $entry = $ComputerUac[$key.ToLowerInvariant()]
        if ($null -eq $fallbackItem -and $null -ne $entry) {
            $fallbackItem = $entry
            $fallbackUac = $entry.UserAccountControl
        }
    }
    return [PSCustomObject]@{
        IsDuplicate  = $false
        FallbackUac  = $fallbackUac
        FallbackItem = $fallbackItem
    }
}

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

function Get-MtAnssiAdPasswordPolicyWeakness {
    <#
    .SYNOPSIS
    Lists what makes a password policy weak for a privileged account, by ANSSI's rule.

    .DESCRIPTION
    ANSSI recommends, for privileged accounts, a minimum length of 8 characters or more and a
    forced change at most every 3 years. Returns the weaknesses as text: 'minimum length N'
    below 8, 'passwords never expire' for a maximum age of 0 (Maester gives 0 for the value
    "never"), 'maximum age N days' above 3 years (1095 days). Returns an object whose Weakness
    holds them (empty when the policy is strong), or $null when the length or the age was not
    read: the policy cannot then be judged.

    .PARAMETER MinLength
    The minimum password length of the policy.

    .PARAMETER MaxAge
    The maximum password age of the policy, as a time span.

    .EXAMPLE
    Get-MtAnssiAdPasswordPolicyWeakness -MinLength 7 -MaxAge ([timespan]::FromDays(42))

    Returns an object whose Weakness is 'minimum length 7'.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [object] $MinLength,
        [AllowNull()] [object] $MaxAge
    )

    $length = 0
    if (-not [int]::TryParse([string]$MinLength, [ref]$length) -or $MaxAge -isnot [timespan]) {
        return $null
    }
    $weakness = [System.Collections.Generic.List[string]]::new()
    if ($length -lt 8) { $weakness.Add("minimum length $length") }
    if ($MaxAge -le [timespan]::Zero) {
        $weakness.Add('passwords never expire')
    } elseif ($MaxAge.TotalDays -gt 1095) {
        $weakness.Add("maximum age $([int]$MaxAge.TotalDays) days")
    }
    return [pscustomobject]@{ Weakness = [string[]]$weakness.ToArray() }
}

function Get-MtAnssiAdPreauthDisabledAccount {
    <#
    .SYNOPSIS
    Finds the user and computer accounts that do not require Kerberos preauthentication.

    .DESCRIPTION
    An account, enabled or disabled, is returned with Assessed true when it has the
    DONT_REQ_PREAUTH flag (0x400000): a user by its DoesNotRequirePreAuth value, a computer by its
    userAccountControl value. An account whose flag was not read, and a null entry, is returned
    with Assessed false: the caller reports it as not assessed. The enabled state is returned as
    read, and is $null when it was not read; it does not decide whether an account is returned.

    The accounts are read in plain loops: directories can hold hundreds of thousands of accounts
    and a script block per account is several times slower.

    .PARAMETER User
    The user accounts, as collected for the Users category.

    .PARAMETER Computer
    The computer accounts, as collected for the Computers category.

    .EXAMPLE
    Get-MtAnssiAdPreauthDisabledAccount -User $adState.Users -Computer $adState.Computers

    Returns one object per account found, with Type, Name, DistinguishedName, Enabled,
    PasswordLastSet, LastLogonDate and Assessed.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $User,

        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Computer
    )

    $dontRequirePreauth = 0x400000
    $found = [System.Collections.Generic.List[object]]::new()
    $accountsByType = [ordered]@{ User = $User; Computer = $Computer }
    foreach ($type in $accountsByType.Keys) {
        foreach ($item in $accountsByType[$type]) {
            # $null when the flag was not read.
            $preauthOff = $null
            if ($null -ne $item -and $type -eq 'User') {
                $preauthOff = $item.DoesNotRequirePreAuth
            }
            elseif ($null -ne $item) {
                $flags = ConvertTo-MtAnssiAdUserAccountControl -Value $item.UserAccountControl
                if ($null -ne $flags) { $preauthOff = ($flags -band $dontRequirePreauth) -ne 0 }
            }
            if ($preauthOff -eq $false) { continue }
            $found.Add([PSCustomObject]@{
                    Type              = $type
                    Name              = $item.SamAccountName
                    DistinguishedName = $item.DistinguishedName
                    Enabled           = $item.Enabled
                    PasswordLastSet   = $item.PasswordLastSet
                    LastLogonDate     = $item.LastLogonDate
                    Assessed          = $preauthOff -eq $true
                })
        }
    }

    Write-Verbose "Accounts possibly without Kerberos preauthentication: $($found.Count)"
    return $found.ToArray()
}

function Get-MtAnssiAdUnreadAccountControlCount {
    <#
    .SYNOPSIS
    Counts the accounts whose userAccountControl value was not read.

    .DESCRIPTION
    An account counts when ConvertTo-MtAnssiAdUserAccountControl returns nothing for its value: the
    value is missing, 0 or not a number. Its flags can be neither confirmed nor ruled out, so a test
    reports it as not assessed. Null entries are not accounts and are not counted. The accounts are
    read in one plain loop: directories can hold hundreds of thousands of computers.

    .PARAMETER Account
    The user or computer accounts, as collected.

    .EXAMPLE
    Get-MtAnssiAdUnreadAccountControlCount -Account $adState.Computers

    Returns 0 when every computer account has a userAccountControl value.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Account
    )

    $count = 0
    foreach ($item in $Account) {
        if ($null -ne $item -and
            $null -eq (ConvertTo-MtAnssiAdUserAccountControl -Value $item.UserAccountControl)) {
            $count++
        }
    }
    return $count
}

function Test-MtAnssiAdPsoReadable {
    <#
    .SYNOPSIS
    Tells whether the pack's own search returned proof that its identity can read PSOs.

    .DESCRIPTION
    The rows are those of the fine-grained password policies (PSO, class msDS-PasswordSettings)
    and of their container (class msDS-PasswordSettingsContainer). An object can be listed without
    its attributes being readable, so each row must hold a value that the defaults give only to
    those who can read PSOs: msDS-MinimumPasswordLength for a PSO, whenCreated for the container,
    which has the same default permissions. Returns $false when there is no row or when one of
    them lacks its value.

    .PARAMETER Row
    The rows, with objectClass, whenCreated and msDS-MinimumPasswordLength.

    .EXAMPLE
    Test-MtAnssiAdPsoReadable -Row $rows

    Returns $true or $false.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Row
    )

    $readable = $false
    foreach ($item in $Row) {
        $name = 'whenCreated'
        if (@($item.Attribute['objectClass']) -contains 'msDS-PasswordSettings') {
            $name = 'msDS-MinimumPasswordLength'
        }
        if (-not @($item.Attribute[$name])[0]) { return $false }
        $readable = $true
    }
    return $readable
}

function Read-MtAnssiAdResultantPolicy {
    <#
    .SYNOPSIS
    Reads the resultant PSO of accounts, and whether the identity can read PSOs at all.

    .DESCRIPTION
    Reads msDS-ResultantPSO of the accounts by distinguished name. An account returned without it
    has no PSO, or a PSO the identity cannot see. By default only Domain Admins can read the PSOs
    (class msDS-PasswordSettings) and their container (class msDS-PasswordSettingsContainer),
    which have the same default permissions in the schema. PsoReadable is therefore true only when
    the pack's own search for both returns their values (Test-MtAnssiAdPsoReadable). The PSOs that
    Maester collected prove nothing here: Maester can read with a credential that the pack does
    not have. Returns Reason (the sentence to skip with when a read fails), Row and PsoReadable.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .PARAMETER Account
    The privileged user accounts.

    .EXAMPLE
    Read-MtAnssiAdResultantPolicy -State $adState -Account $accounts

    Returns Reason, Row and PsoReadable.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $State,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Account
    )

    $result = [pscustomobject]@{ Reason = $null; Row = @(); PsoReadable = $false }
    $context = Get-MtAnssiAdReadContext -State $State
    try {
        $result.Row = @(Search-MtAnssiAdLdapByDn -Evidence $State.ProtocolEvidence `
                -Attribute 'msDS-ResultantPSO' `
                -DistinguishedName @($Account | ForEach-Object { [string]$_.DistinguishedName }))
        $filter = '(|(objectClass=msDS-PasswordSettingsContainer)' +
        '(objectClass=msDS-PasswordSettings))'
        $result.PsoReadable = Test-MtAnssiAdPsoReadable -Row @(
            Search-MtAnssiAdLdap -Evidence $State.ProtocolEvidence -Filter $filter `
                -Attribute 'objectClass', 'whenCreated', 'msDS-MinimumPasswordLength')
    } catch {
        $result.Reason = Format-MtAnssiAdReadFailure -ErrorRecord $_ `
            -Subject 'The resultant password policies of the privileged accounts' `
            -SafeIdentity $context.SafeIdentity
        return $result
    }
    return $result
}

function Resolve-MtAnssiAdResultantPolicy {
    <#
    .SYNOPSIS
    Returns the password policy of one account from its msDS-ResultantPSO.

    .DESCRIPTION
    Returns the PSO named by msDS-ResultantPSO when Maester collected it, the domain policy
    when the account has no resultant PSO, and $null when the read did not return the account
    or its PSO is not among the collected PSOs (the identity may not read the PSOs).

    .PARAMETER Row
    The row the pack read for the account, or $null.

    .PARAMETER PsoByDn
    A hashtable from the distinguished name of each collected PSO to the PSO.

    .PARAMETER DomainPolicy
    The domain password policy, with Name, MinPwdLength and MaxPwdAge, or $null when the identity
    cannot read PSOs: an account without a resultant PSO is then unknown.

    .EXAMPLE
    Resolve-MtAnssiAdResultantPolicy -Row $row -PsoByDn $psoByDn -DomainPolicy $domainPolicy

    Returns the policy, or $null.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [object] $Row,
        [Parameter(Mandatory)] [hashtable] $PsoByDn,
        [AllowNull()] [object] $DomainPolicy
    )

    if ($null -eq $Row) { return $null }
    $psoDn = [string]@($Row.Attribute['msDS-ResultantPSO'])[0]
    if (-not $psoDn) { return $DomainPolicy }
    return $PsoByDn[$psoDn]
}

function Select-MtAnssiAdStalePassword {
    <#
    .SYNOPSIS
    Splits accounts by the age of their password: older than the limit, newer, or not read.

    .DESCRIPTION
    Returns Finding (the accounts whose PasswordLastSet, as Maester collects it, is older than
    the limit) and Unassessed (the number of accounts without a date: Maester gives none when it
    could not read pwdLastSet or when pwdLastSet is 0, the password must then be changed at
    next logon, so its age is unknown).

    .PARAMETER Account
    The privileged accounts, as returned by Get-MtAnssiAdPrivilegedAccount.

    .PARAMETER Before
    The limit: a password set before this date (UTC) is too old.

    .EXAMPLE
    Select-MtAnssiAdStalePassword -Account $accounts -Before ([datetime]::UtcNow.AddYears(-3))

    Returns the accounts whose password is older than 3 years, and the number not assessed.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Account,

        [Parameter(Mandatory)]
        [datetime] $Before
    )

    $finding = [System.Collections.Generic.List[object]]::new()
    $unassessed = 0
    foreach ($item in $Account) {
        $set = $item.Item.PasswordLastSet
        if ($set -isnot [datetime]) {
            $unassessed++
        } elseif ($set.ToUniversalTime() -lt $Before) {
            $finding.Add($item)
        }
    }
    return [pscustomobject]@{ Finding = $finding.ToArray(); Unassessed = $unassessed }
}
