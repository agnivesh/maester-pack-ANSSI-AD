BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.069.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdRodcOrphanKrbtgt {
        InModuleScope Maester { Test-MtAnssiAdRodcOrphanKrbtgt }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }
    $script:evidence = [PSCustomObject]@{
        ResolvedServer       = 'dc1.contoso.com'
        TlsMode              = 'Ldaps'
        SkipCertificateCheck = $false
        DefaultNamingContext = 'DC=contoso,DC=com'
    }

    # A user as Maester collects it.
    function Get-UserFixture {
        param([string] $Name = 'krbtgt_1234', [object] $Enabled = $false)
        [PSCustomObject]@{
            DistinguishedName = "CN=$Name,CN=Users,DC=contoso,DC=com"
            Name              = $Name
            SamAccountName    = $Name
            Enabled           = $Enabled
            Created           = [datetime]'2020-01-02'
            PasswordLastSet   = [datetime]'2021-03-04'
        }
    }

    # A computer that links a krbtgt account, as the pack's own search returns it.
    function Get-LinkRow {
        param([string] $Account = 'krbtgt_1234', [string] $Computer = 'RODC1')
        [PSCustomObject]@{
            DistinguishedName = "CN=$Computer,OU=Domain Controllers,DC=contoso,DC=com"
            Attribute         = @{
                'msDS-KrbTgtLink' = @("CN=$Account,CN=Users,DC=contoso,DC=com")
            }
        }
    }

    function Use-Ad {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', 'Link',
            Justification = 'The mock uses it through GetNewClosure; the analyzer misses that.')]
        param(
            [AllowNull()] [object[]] $User = @((Get-UserFixture -Name 'krbtgt'), (Get-UserFixture)),
            [AllowNull()] [object[]] $Link = @(Get-LinkRow)
        )
        $state = [PSCustomObject]@{ Users = $User; ProtocolEvidence = $script:evidence }
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith ({ $Link }.GetNewClosure())
    }
}

Describe 'Test-MtAnssiAdRodcOrphanKrbtgt' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = $null } }
        Mock Get-MtAnssiAdCurrentIdentity -ModuleName Maester -MockWith { 'CONTOSO\scanner' }
    }

    Context 'verdict' {
        It 'passes when every krbtgt_ account is linked to a computer' {
            Use-Ad

            Test-MtAnssiAdRodcOrphanKrbtgt | Should -Be $true
        }

        It 'passes without reading the links when the domain has no krbtgt_ account' {
            Use-Ad -User @(Get-UserFixture -Name 'krbtgt'; Get-UserFixture -Name 'alice')

            Test-MtAnssiAdRodcOrphanKrbtgt | Should -Be $true
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 -Exactly
        }

        It 'fails when a krbtgt_ account is not linked' {
            Use-Ad -Link @()

            Test-MtAnssiAdRodcOrphanKrbtgt | Should -Be $false
        }

        It 'fails when the computers link another account' {
            Use-Ad -Link @(Get-LinkRow -Account 'krbtgt_9999')

            Test-MtAnssiAdRodcOrphanKrbtgt | Should -Be $false
        }

        It 'matches the name and the link without regard to case' {
            $user = Get-UserFixture -Name 'KRBTGT_77'
            $row = Get-LinkRow -Account 'krbtgt_77'
            $row.Attribute['msDS-KrbTgtLink'] = @('cn=krbtgt_77,cn=users,dc=contoso,dc=com')
            Use-Ad -User @($user) -Link @($row)

            Test-MtAnssiAdRodcOrphanKrbtgt | Should -Be $true
        }

        It 'does not take <Name> for a krbtgt account of an RODC' -ForEach @(
            @{ Name = 'krbtgt_app' }, @{ Name = 'krbtgt_' }, @{ Name = 'krbtgt_12a' }
            @{ Name = 'krbtgt.12' }, @{ Name = 'krbtgt_1.2' }, @{ Name = 'krbtgt_.*' }
            @{ Name = 'krbtgt_[0-9]+' }, @{ Name = '^krbtgt_1$' }, @{ Name = 'krbtgt_(1)' }
            @{ Name = 'krbtgt_1|2' }, @{ Name = 'xkrbtgt_12' }, @{ Name = "krbtgt_12`n" }
        ) {
            Use-Ad -User @((Get-UserFixture), (Get-UserFixture -Name $Name))

            Test-MtAnssiAdRodcOrphanKrbtgt | Should -Be $true
        }

        It 'fails for an enabled orphan too' {
            Use-Ad -User @(Get-UserFixture -Enabled $true) -Link @()

            Test-MtAnssiAdRodcOrphanKrbtgt | Should -Be $false
        }

        It 'fails when a user whose name was not read exists beside an orphan' {
            $unread = Get-UserFixture -Name 'x'
            $unread.SamAccountName = ''
            Use-Ad -User @((Get-UserFixture), $unread) -Link @()

            Test-MtAnssiAdRodcOrphanKrbtgt | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 of 2 user accounts could not be assessed'
            }
        }
    }

    Context 'result text' {
        It 'counts the linked accounts and names the identity that read the links' {
            Use-Ad

            Test-MtAnssiAdRodcOrphanKrbtgt

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'All 1 krbtgt_ accounts are linked' -and
                $Result -match 'read by the pack as CONTOSO\\\\scanner from dc1\.contoso\.com'
            }
        }

        It 'lists only the orphans with their state and dates, escaped' {
            Use-Ad -User @(
                (Get-UserFixture -Name 'krbtgt_1234'), (Get-UserFixture -Name 'krbtgt_56'))

            Test-MtAnssiAdRodcOrphanKrbtgt

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 of 2 krbtgt_ accounts are not linked' -and
                $Result -match 'krbtgt\\_56' -and $Result -notmatch '\| krbtgt\\_1234' -and
                $Result -match '\| False \|' -and $Result -match '2020-01-02'
            }
        }
    }

    Context 'data requested' {
        It 'reads the users from Maester and the links with one search' {
            Use-Ad

            Test-MtAnssiAdRodcOrphanKrbtgt

            Should -Invoke Get-MtADDomainState -ModuleName Maester -ParameterFilter {
                ($Categories -join ',') -eq 'Users'
            }
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                $Filter -eq '(msDS-KrbTgtLink=*)' -and ($Attribute -join ',') -eq 'msDS-KrbTgtLink'
            }
        }
    }

    Context 'test cannot run' {
        It 'is skipped when there are no users' {
            Use-Ad -User @()

            Test-MtAnssiAdRodcOrphanKrbtgt | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter { $SkippedBecause -eq 'Custom' }
        }

        It 'is skipped when the users were not returned' {
            Use-Ad -User $null

            Test-MtAnssiAdRodcOrphanKrbtgt | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'Users not returned'
            }
        }

        It 'is skipped, not thrown, when Maester returns no state' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { $null }

            Test-MtAnssiAdRodcOrphanKrbtgt | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'Users not returned'
            }
        }

        It 'is skipped with the error when the links cannot be read' {
            Use-Ad
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'No access.' }

            Test-MtAnssiAdRodcOrphanKrbtgt | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'No access\.' -and
                $SkippedCustomReason -match 'CONTOSO\\\\scanner'
            }
        }

        It 'is skipped when no orphan is found but a user name was not read' {
            $unread = Get-UserFixture -Name 'x'
            $unread.SamAccountName = ''
            Use-Ad -User @((Get-UserFixture), $unread)

            Test-MtAnssiAdRodcOrphanKrbtgt | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match '1 of 2 user accounts could not be assessed' -and
                $SkippedCustomReason -match 'read by the pack as CONTOSO\\\\scanner'
            }
        }
    }
}
