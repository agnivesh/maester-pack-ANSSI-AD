# Test fixtures for the checks of permissions: Maester's state with the privileged accounts, and a
# small directory that the pack's searches read. Dot-source it in BeforeAll after
# Initialize-AnssiPackTest.ps1.

. "$PSScriptRoot/Initialize-AnssiPrivilegedFixture.ps1"
. "$PSScriptRoot/AnssiDescriptorFixture.ps1"
. "$PSScriptRoot/AnssiDefaultDescriptor.ps1"

$script:root = 'DC=contoso,DC=com'
$script:configuration = "CN=Configuration,$script:root"
$script:stranger = "$script:domainSid-1500"
$script:otherDomain = 'S-1-5-21-7-8-9'
# The SID of the forest root domain: that of the domain itself, or another after Use-ChildState.
$script:rootSid = $script:domainSid

# Makes the domain a child of root.com until the next call of Use-PermissionAd: the SID of the
# root is known by its trust, and the default members of Administrators include Enterprise Admins
# of the root, which Maester does not collect.
function Use-ChildState { $script:rootSid = $script:otherDomain }

# The privileged accounts of a child domain, from those given to Use-PermissionAd.
function ConvertTo-ChildPrivileged {
    param([hashtable] $Privileged)
    $given = $Privileged.Clone()
    $group = if ($given.Group) { $given.Group } else { Get-FixtureGroup }
    $given.Group = @($group | Where-Object { $_.Name -notin 'Schema Admins', 'Enterprise Admins' })
    $given.Member = if ($given.Member) { $given.Member.Clone() } else {
        @{ 'Domain Admins' = @('alice') } }
    $given.Member['Administrators'] = @('Domain Admins',
        'CN=Enterprise Admins,CN=Users,DC=root,DC=com')
    $given
}

# An object of the directory. Its DACL is the documented default of its class (or Default, another
# key of $defaultSddl), then the entries of Ace.
function Get-DirectoryObject {
    param(
        [string] $Dn, [AllowNull()] [string[]] $Class, [string] $Default, [object[]] $Ace = @(),
        [string] $Owner = "$script:domainSid-512", [hashtable] $Attribute = @{},
        [string] $RootSid = $script:rootSid, [switch] $NoDescriptor
    )
    $value = $Attribute.Clone()
    $value['name'] = @((($Dn -split '(?<!\\),')[0] -replace '^[^=]*=', '') -replace '\\(.)', '$1')
    if ($Class) { $value['objectClass'] = @('top') + $Class }
    if (-not $NoDescriptor) {
        $sddl = $script:defaultSddl[$(if ($Default) { $Default } else { @($Class)[-1] })]
        $entries = @(if ($sddl) { ConvertFrom-FixtureSddl -Sddl $sddl -RootSid $RootSid }) + $Ace
        $bytes = ConvertTo-BinaryDescriptor -Owner $Owner -Ace $entries
        $value['nTSecurityDescriptor'] = @(, $bytes)
    }
    [PSCustomObject]@{ DistinguishedName = $Dn; Attribute = $value }
}

# An allow entry for an account outside the privileged set: full control unless told otherwise.
function Get-StrangerAce {
    param([string] $Sid = $script:stranger, [int] $Mask = 0xF01FF, [string] $ObjectType)
    $entry = @{ Type = 0; Flags = 0; Mask = $Mask; Sid = $Sid }
    if ($ObjectType) { $entry.Type = 5; $entry.ObjectType = $ObjectType }
    $entry
}

# Tells whether an LDAP filter of the pack finds an object: every object, a name, or a class. An
# object that hides its class is not found by its class.
function Test-DirectoryFilter {
    param([object] $Item, [string] $Filter)
    if ($Filter -eq '(objectClass=*)') { return $true }
    if ($Filter -eq "(cn=$($Item.Attribute['name'][0]))") { return $true }
    foreach ($class in $Item.Attribute['objectClass']) {
        if ($class -and $Filter -like "*(objectClass=$class)*") { return $true }
    }
    return $false
}

# Answers a search from $script:directory, by base, scope and filter. A base that no object is at
# or below answers noSuchObject, as a directory does.
function Search-Directory {
    param([string] $Base, [string] $Scope, [string] $Filter)
    if ($Base -match '\{\+\}') { throw "The search under $Base ended with InvalidDNSyntax." }
    $inside = @($script:directory | Where-Object {
            ",$($_.DistinguishedName)".EndsWith(",$Base", 'OrdinalIgnoreCase') })
    if ($inside.Count -eq 0) { throw "The search under $Base ended with NoSuchObject." }
    $depth = ($Base -split '(?<!\\),').Count
    foreach ($item in $inside) {
        $below = ($item.DistinguishedName -split '(?<!\\),').Count - $depth
        $wanted = @{ Base = 0; OneLevel = 1 }[$Scope]
        $isInScope = $null -eq $wanted -or $wanted -eq $below
        if ($isInScope -and (Test-DirectoryFilter -Item $item -Filter $Filter)) { $item }
    }
}

# Mocks the state and the searches, which answer from Object. Privileged is given to
# Use-PrivilegedAd, State adds properties to the state.
function Use-PermissionAd {
    param([object[]] $Object = @(), [hashtable] $Privileged = @{}, [hashtable] $State = @{},
        [hashtable] $Own = @{})
    $extra = @{
        RootDSE = [PSCustomObject]@{
            DefaultNamingContext       = $script:root
            RootDomainNamingContext    = $script:root
            ConfigurationNamingContext = $script:configuration
            SchemaNamingContext        = "CN=Schema,$script:configuration"
            NamingContexts             = @($script:root, $script:configuration)
        }
        Trusts  = @()
        Configuration = [PSCustomObject]@{ DsHeuristics = '000' }
    }
    $isChild = $script:rootSid -ne $script:domainSid
    if ($isChild) {
        $Privileged = ConvertTo-ChildPrivileged -Privileged $Privileged
        $extra.Trusts = @([PSCustomObject]@{
                TrustPartner = 'root.com'; TrustAttributes = 0x20; Sid = $script:rootSid })
    }
    foreach ($key in $State.Keys) { $extra[$key] = $State[$key] }
    $script:directory = @($Object | Where-Object { $_ })
    Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith {
        Search-Directory -Base $SearchBase -Scope $Scope -Filter $Filter
    }
    Use-PrivilegedAd @Privileged -Extra $extra
    # What the pack reads of objects by name: their own memberOf, and what Own gives.
    $script:own = @{}
    foreach ($name in $Privileged.MemberOf.Keys) {
        $script:own[(Get-FixtureDn $name)] = @{
            memberOf = @($Privileged.MemberOf[$name] | ForEach-Object { Get-FixtureDn $_ }) }
    }
    foreach ($name in $Own.Keys) { $script:own[(Get-FixtureDn $name)] = $Own[$name] }
    Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
        $Filter -like '(|(distinguishedName=*'
    } -MockWith {
        foreach ($dn in $script:own.Keys) {
            if ($Filter -like "*(distinguishedName=$dn)*") {
                [PSCustomObject]@{ DistinguishedName = $dn; Attribute = $script:own[$dn] }
            }
        }
    }
    if ($isChild) { $script:fixtureState.Domain.Forest = 'root.com' }
    $script:rootSid = $script:domainSid
}

# What Add-MtTestResultDetail must have been told: once, with these words.
function Assert-Detail {
    param([string] $Result, [string] $Skipped, [string] $Severity, [string] $Without)
    $script:want = @{
        Result = $Result; Skipped = $Skipped; Severity = $Severity; Without = $Without
    }
    Should -Invoke Add-MtTestResultDetail -ModuleName Maester -Times 1 -Exactly -ParameterFilter {
        $Result -match $script:want.Result -and
        $SkippedCustomReason -match $script:want.Skipped -and
        (-not $script:want.Severity -or $Severity -eq $script:want.Severity) -and
        (-not $script:want.Without -or
        "$Result$SkippedCustomReason" -notmatch $script:want.Without)
    }
}

# A domain controller: its computer account as Maester collects it, and its entry in the sites.
function Get-FixtureController {
    param([string] $Name, [string] $Rid, [switch] $ReadOnly, [string] $ManagedBy,
        [string] $Site = 'Paris')
    $dn = "CN=$Name,OU=Domain Controllers,$script:root"
    [PSCustomObject]@{
        Computer = Get-FixtureObject -Name $Name -Rid $Rid -Extra @{
            DistinguishedName  = $dn; SamAccountName = "$Name$"; ManagedBy = $ManagedBy
            PrimaryGroupId     = if ($ReadOnly) { 521 } else { 516 }
            UserAccountControl = if ($ReadOnly) { 0x5001000 } else { 0x82000 }
        }
        Entry    = [PSCustomObject]@{
            Name              = $Name; ServerReference = $dn; IsReadOnly = [bool]$ReadOnly
            DistinguishedName = "CN=NTDS Settings,CN=$Name,CN=Servers,CN=$Site,CN=Sites," +
            $script:configuration
        }
    }
}
