BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/AnssiDescriptorFixture.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.005.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdCriticalObjectAvailable {
        InModuleScope Maester { Test-MtAnssiAdCriticalObjectAvailable }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }

    # One object as the search returns it, with a readable descriptor unless told otherwise.
    function Get-ObjectRow {
        param([string] $Name, [switch] $NoDescriptor, [switch] $Broken)
        $attribute = @{ name = @($Name); objectClass = @('top', 'group') }
        $bytes = ConvertTo-BinaryDescriptor -Ace @(@{ Type = 0; Sid = 'S-1-5-11'; Flags = 0 })
        if ($Broken) { [BitConverter]::GetBytes([uint32]9000).CopyTo($bytes, 16) }
        if (-not $NoDescriptor) { $attribute['nTSecurityDescriptor'] = @(, $bytes) }
        [PSCustomObject]@{
            DistinguishedName = "CN=$Name,DC=contoso,DC=com"; Attribute = $attribute
        }
    }

    # Each search answers with the row named after its filter, or with nothing.
    function Use-Ad {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSUseDeclaredVarsMoreThanAssignments', '',
            Justification = 'The mocks use the values through GetNewClosure.')]
        param([hashtable] $Row = @{}, [string] $Root = 'DC=contoso,DC=com')
        $state = [PSCustomObject]@{
            Domain           = [PSCustomObject]@{
                DomainSID = [PSCustomObject]@{ Value = 'S-1-5-21-1-2-3' }
            }
            RootDSE          = [PSCustomObject]@{
                DefaultNamingContext = 'DC=contoso,DC=com'; RootDomainNamingContext = $Root
            }
            ProtocolEvidence = [PSCustomObject]@{
                ResolvedServer = 'dc1.contoso.com'; TlsMode = 'Ldaps'
                DefaultNamingContext = 'DC=contoso,DC=com'
            }
        }
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
        $all = @{
            AdminSDHolder = Get-ObjectRow 'AdminSDHolder'
            Administrator = Get-ObjectRow 'Administrator'
            krbtgt        = Get-ObjectRow 'krbtgt'
            DomainAdmins  = Get-ObjectRow 'Domain Admins'
            SchemaAdmins  = Get-ObjectRow 'Schema Admins'
            EntAdmins     = Get-ObjectRow 'Enterprise Admins'
        }
        foreach ($key in $Row.Keys) { $all[$key] = $Row[$key] }
        $a = $all.AdminSDHolder; $b = $all.Administrator; $c = $all.krbtgt
        $d = $all.DomainAdmins; $e = $all.SchemaAdmins; $f = $all.EntAdmins
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { }
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $Filter -like '*AdminSDHolder*' } -MockWith ({ $a }.GetNewClosure())
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $Filter -like '*\f4\01\00\00)' } -MockWith ({ $b }.GetNewClosure())
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $Filter -like '*\f6\01\00\00)' } -MockWith ({ $c }.GetNewClosure())
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $Filter -like '*\00\02\00\00)' } -MockWith ({ $d }.GetNewClosure())
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $Filter -like '*\06\02\00\00)' } -MockWith ({ $e }.GetNewClosure())
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $Filter -like '*\07\02\00\00)' } -MockWith ({ $f }.GetNewClosure())
    }
}

Describe 'Test-MtAnssiAdCriticalObjectAvailable' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = $null } }
        Mock Get-MtAnssiAdCurrentIdentity -ModuleName Maester -MockWith { 'CONTOSO\reader' }
    }

    Context 'verdict' {
        It 'passes when every critical object is found and its permissions read' {
            Use-Ad

            Test-MtAnssiAdCriticalObjectAvailable | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'were read by the pack as CONTOSO\\\\reader' -and
                $Result -notmatch 'not checked'
            }
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 6 -Exactly `
                -ParameterFilter { $SecurityDescriptorFlags -eq 7 }
        }

        It 'fails when <Name> is not found' -ForEach @(
            @{ Name = 'AdminSDHolder'; Key = 'AdminSDHolder' }
            @{ Name = 'krbtgt'; Key = 'krbtgt' }
            @{ Name = 'Enterprise Admins'; Key = 'EntAdmins' }
        ) {
            Use-Ad -Row @{ $Key = $null }

            Test-MtAnssiAdCriticalObjectAvailable | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                ($Result -replace '\\', '') -match "$Name.*\| Not found"
            }
        }

        It 'fails when the permissions of <Name> cannot be read' -ForEach @(
            @{ Name = 'not returned'; Row = 'NoDescriptor' }
            @{ Name = 'malformed'; Row = 'Broken' }
        ) {
            $splat = @{ $Row = $true }
            Use-Ad -Row @{ DomainAdmins = Get-ObjectRow 'Domain Admins' @splat }

            Test-MtAnssiAdCriticalObjectAvailable | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                ($Result -replace '\\', '') -match
                'Domain Admins \(RID 512\) \| .*security descriptor'
            }
        }

        It 'fails, not skips, when the search for <Name> answers noSuchObject' -ForEach @(
            @{ Name = 'AdminSDHolder'; Pattern = '*AdminSDHolder*' }
            @{ Name = 'krbtgt'; Pattern = '*\f6\01\00\00)' }
        ) {
            Use-Ad
            Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
                $Filter -like $Pattern
            } -MockWith { throw 'The search under CN=System,DC=x ended with NoSuchObject.' }

            Test-MtAnssiAdCriticalObjectAvailable | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                ($Result -replace '\\', '') -match "$Name.*\| Not found"
            }
        }

        It 'does not look for Schema Admins and Enterprise Admins in a child domain' {
            Use-Ad -Root 'DC=root,DC=com'

            Test-MtAnssiAdCriticalObjectAvailable | Should -Be $true

            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 4 -Exactly
            Should -Invoke @detail -ParameterFilter {
                $Result -match 'not checked.*run the pack against the forest root domain too' }
        }
    }

    Context 'test cannot run' {
        It 'is skipped with the error when a search fails' {
            Use-Ad
            Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
                $Filter -like '*\00\02\00\00)' } -MockWith { throw 'Server down.' }

            Test-MtAnssiAdCriticalObjectAvailable | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'Server down' -and
                $SkippedCustomReason -match 'CONTOSO\\\\reader'
            }
        }

        It 'is skipped when the SID of the domain was not read' {
            Use-Ad
            $state = [PSCustomObject]@{
                Domain           = [PSCustomObject]@{ DomainSID = $null }
                RootDSE          = @{}
                ProtocolEvidence = @{}
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdCriticalObjectAvailable | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -eq (
                    'The SID of the domain was not read: the accounts and groups to check are ' +
                    'found by it.')
            }
        }

        It 'is skipped when the RootDSE does not name the forest root domain' {
            Use-Ad -Root ''

            Test-MtAnssiAdCriticalObjectAvailable | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -eq (
                    'The RootDSE does not name the domain and the forest root domain: the ' +
                    'objects to check depend on both.')
            }
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 -Exactly
        }

        It 'is skipped when Maester is not connected' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { $null }

            Test-MtAnssiAdCriticalObjectAvailable | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter { $SkippedBecause -eq 'Custom' }
        }
    }
}
