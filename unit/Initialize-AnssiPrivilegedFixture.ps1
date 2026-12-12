# Test fixtures for the checks that use the privileged accounts: Maester's state for the domain
# S-1-5-21-1-2-3 and the pack's reads of the group members and of the user primary groups.
# Dot-source it in BeforeAll after Initialize-AnssiPackTest.ps1.

$script:domainSid = 'S-1-5-21-1-2-3'
$script:evidence = [PSCustomObject]@{
    ResolvedServer       = 'dc1.contoso.com'
    TlsMode              = 'Ldaps'
    SkipCertificateCheck = $false
    DefaultNamingContext = 'DC=contoso,DC=com'
}

function Get-FixtureDn {
    param([string] $Name)
    if ($Name -like 'CN=*') { return $Name }
    "CN=$Name,CN=Users,DC=contoso,DC=com"
}

# A user, computer or group as Maester collects it. Extra adds or replaces properties.
function Get-FixtureObject {
    param(
        [string] $Name,
        [string] $Rid,
        [System.Collections.IDictionary] $Extra = @{}
    )
    $sid = if ($Rid -like 'S-*') { $Rid } else { "$script:domainSid-$Rid" }
    $object = [ordered]@{
        DistinguishedName    = Get-FixtureDn $Name
        Name                 = $Name
        SamAccountName       = $Name
        Enabled              = $true
        Sid                  = [PSCustomObject]@{ Value = $sid }
        UserAccountControl   = 512
        PrimaryGroupId       = $null
        PasswordLastSet      = [datetime]::UtcNow.AddDays(-30)
        LastLogonDate        = [datetime]::UtcNow.AddDays(-1)
        ServicePrincipalName = [string[]]@()
        AdminCount           = 1
        GroupCategory        = 'Security'
        GroupScope           = 'Global'
    }
    foreach ($key in $Extra.Keys) { $object[$key] = $Extra[$key] }
    [PSCustomObject]$object
}

# The privileged groups that every forest root domain holds, and those named in Also.
function Get-FixtureGroup {
    param([string[]] $Also = @())
    $always = [ordered]@{
        'Administrators' = 'S-1-5-32-544'; 'Account Operators' = 'S-1-5-32-548'
        'Server Operators' = 'S-1-5-32-549'; 'Print Operators' = 'S-1-5-32-550'
        'Backup Operators' = 'S-1-5-32-551'; 'Domain Admins' = '512'
        'Domain Controllers' = '516'; 'Schema Admins' = '518'; 'Enterprise Admins' = '519'
    }
    $other = @{ 'Protected Users' = '525' }
    foreach ($name in $always.Keys) { Get-FixtureObject -Name $name -Rid $always[$name] }
    foreach ($name in $Also | Where-Object { -not $always.Contains($_) }) {
        Get-FixtureObject -Name $name -Rid $other[$name]
    }
}

# Mocks Get-MtADDomainState and the pack's reads of members and primary groups.
# Member maps a group name to member names or distinguished names; PrimaryGroup maps a user
# name to its primaryGroupID. MemberOf maps a member name to the names of the groups its memberOf
# attribute gives, whether or not those groups list it. Extra adds properties (other
# categories) to the state.
function Use-PrivilegedAd {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
        'PSReviewUnusedParameter', '',
        Justification = 'The mocks use the parameters through GetNewClosure.')]
    param(
        [object[]] $User = @(Get-FixtureObject -Name 'alice' -Rid '1100'),
        [object[]] $Computer = @(Get-FixtureObject -Name 'PC1' -Rid '1200' -Extra @{
                PrimaryGroupId = 515; UserAccountControl = 4096 }),
        [object[]] $Group = @(Get-FixtureGroup),
        [hashtable] $Member = @{ 'Domain Admins' = @('alice') },
        [hashtable] $PrimaryGroup = @{},
        [hashtable] $MemberOf = @{},
        [System.Collections.IDictionary] $Extra = @{}
    )
    # A group named in Member with the value $null is returned without its member attribute.
    $rows = foreach ($item in $Group) {
        $attribute = @{}
        if (-not ($Member.ContainsKey($item.Name) -and $null -eq $Member[$item.Name])) {
            $attribute['member'] = @(foreach ($name in $Member[$item.Name]) { Get-FixtureDn $name })
        }
        [PSCustomObject]@{ DistinguishedName = $item.DistinguishedName; Attribute = $attribute }
    }
    $userRows = foreach ($item in $User) {
        $groupId = 513
        if ($PrimaryGroup.ContainsKey($item.Name)) { $groupId = $PrimaryGroup[$item.Name] }
        [PSCustomObject]@{
            DistinguishedName = $item.DistinguishedName; Name = $item.Name
            UserAccountControl = 512; PrimaryGroupId = $groupId
        }
    }
    $state = [ordered]@{
        Domain           = [PSCustomObject]@{
            DomainSID = [PSCustomObject]@{ Value = $script:domainSid }; DnsRoot = 'contoso.com'
            Forest = 'contoso.com'
        }
        Users            = $User
        Computers        = $Computer
        Groups           = $Group
        ProtocolEvidence = $script:evidence
    }
    foreach ($key in $Extra.Keys) { $state[$key] = $Extra[$key] }
    $script:fixtureState = [PSCustomObject]$state
    $value = $script:fixtureState
    Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $value }.GetNewClosure())
    Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
        $Filter -eq '(objectClass=group)'
    } -MockWith ({ $rows }.GetNewClosure())
    $memberRows = foreach ($name in $MemberOf.Keys) {
        $attribute = @{ memberOf = @($MemberOf[$name] | ForEach-Object { Get-FixtureDn $_ }) }
        [PSCustomObject]@{ DistinguishedName = Get-FixtureDn $name; Attribute = $attribute }
    }
    Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
        $Filter -like '(|(memberOf=*'
    } -MockWith ({ $memberRows }.GetNewClosure())
    Mock Search-MtAnssiAdLdapUser -ModuleName Maester -MockWith ({ $userRows }.GetNewClosure())
}

# Resets the run cache and the identity before each test.
function Initialize-PrivilegedTest {
    InModuleScope Maester { $script:MtAnssiAdMemberCache = $null }
    Mock Add-MtTestResultDetail -ModuleName Maester { }
    Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = $null } }
    Mock Get-MtAnssiAdCurrentIdentity -ModuleName Maester -MockWith { 'CONTOSO\scanner' }
}
