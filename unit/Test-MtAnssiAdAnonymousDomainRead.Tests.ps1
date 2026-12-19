BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/AnssiDescriptorFixture.ps1"

    Import-AnssiPackFile -Path "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.111.ps1"

    function Test-MtAnssiAdAnonymousDomainRead {
        InModuleScope Maester { Test-MtAnssiAdAnonymousDomainRead }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }

    # An entry of Anonymous Logon that applies to the object and is inherited below it.
    function Get-AnonymousAce {
        param([int] $Type = 0, [int64] $Mask = 0x10, [int] $Flags = 2, [string] $Sid = 'S-1-5-7')
        @{ Type = $Type; Sid = $Sid; Flags = $Flags; Mask = $Mask }
    }

    function Use-Domain {
        param([hashtable[]] $Ace = @(), [hashtable] $State = @{}, [switch] $NoDescriptor,
            [switch] $NoObject)
        # What a new domain grants on its root to other principals.
        $default = @(@{ Type = 0; Sid = 'S-1-1-0'; Flags = 0; Mask = 0x10 }
            @{ Type = 0; Sid = 'S-1-5-11'; Flags = 0; Mask = 0x20094 })
        $attribute = @{ name = @('contoso'); objectClass = @('top', 'domain', 'domainDNS') }
        if (-not $NoDescriptor) {
            $attribute['nTSecurityDescriptor'] = @(,
                (ConvertTo-BinaryDescriptor -Ace ($default + $Ace)))
        }
        $row = @(if (-not $NoObject) {
                [PSCustomObject]@{
                    DistinguishedName = 'DC=contoso,DC=com'; Attribute = $attribute }
            })
        $data = [ordered]@{
            RootDSE          = [PSCustomObject]@{ DefaultNamingContext = 'DC=contoso,DC=com' }
            Configuration    = [PSCustomObject]@{ DsHeuristics = $null }
            ProtocolEvidence = [PSCustomObject]@{
                ResolvedServer = 'dc1.contoso.com'; TlsMode = 'Ldaps'
                DefaultNamingContext = 'DC=contoso,DC=com' }
        }
        foreach ($key in $State.Keys) { $data[$key] = $State[$key] }
        $adState = [PSCustomObject]$data
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $adState }.GetNewClosure())
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith ({ $row }.GetNewClosure())
    }
}

Describe 'Test-MtAnssiAdAnonymousDomainRead' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = $null } }
        Mock Get-MtAnssiAdCurrentIdentity -ModuleName Maester -MockWith { 'CONTOSO\scanner' }
    }

    It 'passes when only Everyone and Authenticated Users may read, as in a new domain' {
        Use-Domain

        Test-MtAnssiAdAnonymousDomainRead | Should -BeTrue
        Should -Invoke @script:detail -ParameterFilter {
            $Result -match 'no right to read.*scanner'
        }
        Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly -ParameterFilter {
            $SearchBase -eq 'DC=contoso,DC=com' -and $Scope -eq 'Base'
        }
    }

    # Read permissions, list contents and read attributes, as GOAD sets them on its child domain.
    It 'fails for rights on the domain that are inherited below' {
        Use-Domain -Ace (Get-AnonymousAce -Mask 0x20014)

        Test-MtAnssiAdAnonymousDomainRead | Should -BeFalse
        Should -Invoke @script:detail -ParameterFilter {
            $Result -match 'Read attributes, List contents \| This object, Objects below \| No \|'
        }
    }

    It 'fails for <Name>' -ForEach @(
        @{ Name = 'list contents'; Mask = 0x4; Flags = 0; Like = 'List contents \| This object \|' }
        @{ Name = 'list object'; Mask = 0x80; Flags = 0; Like = 'List object \| This object \|' }
        @{ Name = 'an extended right'; Mask = 0x100; Flags = 0; Like = 'Extended rights' }
        @{ Name = 'a right for the objects below only'; Mask = 0x10; Flags = 10
            Like = 'Read attributes \| Objects below \|' }
        @{ Name = 'an inherited entry'; Mask = 0x10; Flags = 0x12; Like = '\| Yes \|' }
        @{ Name = 'full control'; Mask = 0xF01FF; Flags = 0
            Like = 'Read attributes, List contents' }
        @{ Name = 'generic read'; Mask = 2147483648; Flags = 0
            Like = 'List contents, List object' }
        @{ Name = 'generic all'; Mask = 0x10000000; Flags = 0; Like = 'Extended rights' }
    ) {
        Use-Domain -Ace (Get-AnonymousAce -Mask $Mask -Flags $Flags)

        Test-MtAnssiAdAnonymousDomainRead | Should -BeFalse
        Should -Invoke @script:detail -ParameterFilter { $Result -match $Like }
    }

    It 'passes when Anonymous Logon may <Name>' -ForEach @(
        @{ Name = 'read only the permissions'; Entry = @(@{ Mask = 0x20000 }) }
        @{ Name = 'read nothing, by a deny entry'; Entry = @(@{ Type = 1; Mask = 0x10 }) }
        @{ Name = 'not read what an earlier entry denies'
            Entry = @(@{ Type = 1; Mask = 0x14 }, @{ Mask = 0x14 }) }
    ) {
        Use-Domain -Ace @($Entry | ForEach-Object { $set = $_; Get-AnonymousAce @set })

        Test-MtAnssiAdAnonymousDomainRead | Should -BeTrue
    }

    It 'still fails when a deny entry <Name>' -ForEach @(
        @{ Name = 'comes after the right'; Entry = @(@{}, @{ Type = 1 }) }
        @{ Name = 'covers only the object, and the right also those below'
            Entry = @(@{ Type = 1; Flags = 0 }, @{}) }
        @{ Name = 'is for somebody else'; Entry = @(@{ Type = 1; Sid = 'S-1-1-0' }, @{}) }
        @{ Name = 'covers another right'; Entry = @(@{ Type = 1; Mask = 0x4 }, @{}) }
    ) {
        Use-Domain -Ace @($Entry | ForEach-Object { $set = $_; Get-AnonymousAce @set })

        Test-MtAnssiAdAnonymousDomainRead | Should -BeFalse
    }

    It 'says that <Name>' -ForEach @(
        @{ Name = 'anonymous LDAP is allowed'; Like = 'also answers anonymous LDAP'
            Configuration = [PSCustomObject]@{ DsHeuristics = '0000002' } }
        @{ Name = 'anonymous LDAP is blocked when the value is short'; Like = 'searches are blocked'
            Configuration = [PSCustomObject]@{ DsHeuristics = '002' } }
        @{ Name = 'it is not known, without the configuration'; Like = 'it is not known'
            Configuration = $null }
    ) {
        Use-Domain -Ace (Get-AnonymousAce) -State @{ Configuration = $Configuration }

        Test-MtAnssiAdAnonymousDomainRead | Should -BeFalse
        Should -Invoke @script:detail -ParameterFilter { $Result -match $Like }
    }

    It 'is skipped when <Name>' -ForEach @(
        @{ Name = 'the permissions were not returned'; Set = @{ NoDescriptor = $true }
            Like = 'were not assessed' }
        @{ Name = 'the domain object was not returned'; Set = @{ NoObject = $true }
            Like = 'were not assessed.*Not found' }
        @{ Name = 'the RootDSE was not returned'; Set = @{ State = @{ RootDSE = $null } }
            Like = 'RootDSE' }
        @{ Name = 'the RootDSE names no domain'; Like = 'does not name the domain'
            Set = @{ State = @{ RootDSE = [PSCustomObject]@{ DefaultNamingContext = '' } } } }
    ) {
        Use-Domain @Set

        Test-MtAnssiAdAnonymousDomainRead | Should -BeNullOrEmpty
        Should -Invoke @script:detail -ParameterFilter { $SkippedCustomReason -match $Like }
    }

    It 'is skipped with the error when the directory cannot be read' {
        Use-Domain
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'Down.' }

        Test-MtAnssiAdAnonymousDomainRead | Should -BeNullOrEmpty
        Should -Invoke @script:detail -ParameterFilter { $SkippedCustomReason -match 'Down' }
    }
}
