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
        param(
            [string] $Account = 'krbtgt_1234', [string] $Computer = 'RODC1',
            [AllowNull()] [object] $Flag = '83890176'
        )
        [PSCustomObject]@{
            DistinguishedName = "CN=$Computer,OU=Domain Controllers,DC=contoso,DC=com"
            Attribute         = @{
                'msDS-KrbTgtLink'  = @("CN=$Account,CN=Users,DC=contoso,DC=com")
                userAccountControl = @($Flag)
            }
        }
    }

    # A krbtgt_ account as the pack's own search returns it. A value of $null in Extra leaves
    # the attribute out, as the directory does when the identity cannot read it.
    function Get-AccountRow {
        param([string] $Name = 'krbtgt_1234', [hashtable] $Extra = @{})
        $values = @{
            objectClass        = @('top', 'person', 'organizationalPerson', 'user')
            sAMAccountName     = @($Name)
            userAccountControl = @('514')
            whenCreated        = @('20220506070809.0Z')
            pwdLastSet         = @([string]([datetime]'2023-08-09').ToFileTimeUtc())
        }
        foreach ($key in $Extra.Keys) {
            if ($null -eq $Extra[$key]) { $values.Remove($key) } else {
                $values[$key] = @($Extra[$key])
            }
        }
        [PSCustomObject]@{
            DistinguishedName = "CN=$Name,CN=Users,DC=contoso,DC=com"
            Attribute         = $values
        }
    }

    function Use-Ad {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', '',
            Justification = 'The mock uses it through GetNewClosure; the analyzer misses that.')]
        param(
            [AllowNull()] [object[]] $User = @((Get-UserFixture -Name 'krbtgt'), (Get-UserFixture)),
            [AllowNull()] [object[]] $Link = @(Get-LinkRow),
            [AllowNull()] [object[]] $Found = @(Get-AccountRow),
            [AllowNull()] [object] $Heuristics = '000',
            [switch] $NoConfiguration
        )
        $state = [PSCustomObject]@{
            Users             = $User
            ProtocolEvidence  = $script:evidence
            Configuration     = if (-not $NoConfiguration) {
                [PSCustomObject]@{ DsHeuristics = $Heuristics } }
        }
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith (
            { @($Link) + @($Found) }.GetNewClosure())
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

        It 'searches and passes, stating the limit, when neither source finds an account' {
            Use-Ad -User @(Get-UserFixture -Name 'krbtgt'; Get-UserFixture -Name 'alice') `
                -Link @() -Found @()

            Test-MtAnssiAdRodcOrphanKrbtgt | Should -Be $true
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match "Maester and the pack's own search found no krbtgt_ account" -and
                $Result -match 'neither Maester nor the pack can read would go unnoticed' -and
                $Result -match 'read by the pack as CONTOSO\\\\scanner' -and
                $Result -cnotmatch 'Only '
            }
        }

        It '<Verdict> for an account that only the pack found, <Label>' -ForEach @(
            @{ Verdict = 'passes'; Label = 'alone'; Known = $false; Linked = $true }
            @{ Verdict = 'fails'; Label = 'alone'; Known = $false; Linked = $false }
            @{ Verdict = 'passes'; Label = 'beside another'; Known = $true; Linked = $true }
            @{ Verdict = 'fails'; Label = 'beside another'; Known = $true; Linked = $false }
        ) {
            $users = @(Get-UserFixture -Name 'krbtgt')
            $links = @()
            $found = @(Get-AccountRow -Name 'krbtgt_77')
            if ($Known) {
                $users += Get-UserFixture; $links += Get-LinkRow; $found += Get-AccountRow
            }
            if ($Linked) { $links += Get-LinkRow -Account 'krbtgt_77' -Computer 'RODC2' }
            Use-Ad -User $users -Link $links -Found $found

            Test-MtAnssiAdRodcOrphanKrbtgt | Should -Be $Linked
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match "\b$(1 + [int]$Known) krbtgt_ accounts are " -and
                $Result -match ("Only the pack's own search, not Maester, found 1 krbtgt_ " +
                    'accounts: krbtgt\\_77\.') -and $Result -notmatch 'Only Maester' -and
                ($Linked -or $Result -match
                    '\| krbtgt\\_77 \| False \| 2022-05-06 \| 2023-08-09 \|')
            }
        }

        It 'fails for an orphan that only Maester found, and names the source' {
            Use-Ad -User @((Get-UserFixture), (Get-UserFixture -Name 'krbtgt_5'))

            Test-MtAnssiAdRodcOrphanKrbtgt | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 of 2 krbtgt_ accounts are not linked' -and
                $Result -match ("Only Maester, not the pack's own search, found 1 krbtgt_ " +
                    'accounts: krbtgt\\_5\.') -and $Result -notmatch 'Only the pack'
            }
        }

        It 'counts an account once when the sources differ in the case of its name' {
            $row = Get-AccountRow
            $row.DistinguishedName = $row.DistinguishedName.ToUpperInvariant()
            Use-Ad -Found @($row) -Link @()

            Test-MtAnssiAdRodcOrphanKrbtgt | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 of 1 krbtgt_ accounts' -and $Result -cnotmatch 'Only '
            }
        }

        It '<Verdict> for a row of the search that is <Label>' -ForEach @(
            @{ Verdict = 'passes'; Label = 'a group'; Class = @('top', 'group'); Expected = $true }
            @{ Verdict = 'passes'; Label = 'a computer'; Expected = $true
                Class = @('top', 'person', 'organizationalPerson', 'user', 'computer') }
            @{ Verdict = 'fails'; Label = 'of an unread class'; Class = $null; Expected = $false }
        ) {
            $row = Get-AccountRow -Name 'krbtgt_77' -Extra @{ objectClass = $Class }
            Use-Ad -Found @((Get-AccountRow), $row)

            Test-MtAnssiAdRodcOrphanKrbtgt | Should -Be $Expected
        }

        It 'says which values of an orphan that only the pack found were not read' {
            $row = Get-AccountRow -Name 'krbtgt_77' -Extra @{
                userAccountControl = $null; whenCreated = $null; pwdLastSet = $null }
            Use-Ad -Found @((Get-AccountRow), $row)

            Test-MtAnssiAdRodcOrphanKrbtgt | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '\| krbtgt\\_77 \| Not read \| Not read \| Never or not read \|'
            }
        }

        It 'does not count a user as not assessed when the pack read its krbtgt_ name' {
            $unread = Get-UserFixture -Name 'krbtgt_77'
            $unread.SamAccountName = ''
            Use-Ad -User @((Get-UserFixture), $unread) `
                -Found @((Get-AccountRow), (Get-AccountRow -Name 'krbtgt_77')) `
                -Link @((Get-LinkRow), (Get-LinkRow -Account 'krbtgt_77'))

            Test-MtAnssiAdRodcOrphanKrbtgt | Should -Be $true
        }

        It 'is skipped when the search fails although Maester returned no account' {
            Use-Ad -User @(Get-UserFixture -Name 'krbtgt')
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'Denied.' }

            Test-MtAnssiAdRodcOrphanKrbtgt | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'Denied\.'
            }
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
            Use-Ad -User @($user) -Link @($row) -Found @(Get-AccountRow -Name 'krbtgt_77')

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

    Context 'holder of the link' {
        It 'fails and names the holder when it is <Label>' -ForEach @(
            @{ Label = 'a workstation'; Flag = '4096' }
            @{ Label = 'a writable domain controller'; Flag = '532480' }
        ) {
            Use-Ad -Link @(Get-LinkRow -Computer 'PC_1' -Flag $Flag)

            Test-MtAnssiAdRodcOrphanKrbtgt | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 of 1 krbtgt_ accounts are not linked' -and
                $Result -match '\| CN=PC\\_1,OU=Domain Controllers,DC=contoso,DC=com \|'
            }
        }

        It 'is skipped when the flags of the holder are "<Flag>", so unread' -ForEach @(
            @{ Flag = $null }, @{ Flag = '0' }
        ) {
            Use-Ad -Link @(Get-LinkRow -Flag $Flag)

            Test-MtAnssiAdRodcOrphanKrbtgt | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match ('^1 of 1 krbtgt_ accounts could not be assessed: ' +
                    'the userAccountControl of the account that links to them was not read')
            }
        }

        It '<Verdict> when the holders are an RODC and <Label>' -ForEach @(
            @{ Verdict = 'passes'; Label = 'a workstation'; Flag = '4096' }
            @{ Verdict = 'passes'; Label = 'one with unread flags'; Flag = $null }
        ) {
            Use-Ad -Link @((Get-LinkRow), (Get-LinkRow -Computer 'PC1' -Flag $Flag))

            Test-MtAnssiAdRodcOrphanKrbtgt | Should -Be $true
        }

        It 'is skipped when a workstation and a holder with unread flags link the account' {
            Use-Ad -Link @((Get-LinkRow -Flag '4096'), (Get-LinkRow -Computer 'PC1' -Flag $null))

            Test-MtAnssiAdRodcOrphanKrbtgt | Should -BeNullOrEmpty
        }

        It 'fails for an orphan beside an account that could not be assessed' {
            Use-Ad -User @((Get-UserFixture), (Get-UserFixture -Name 'krbtgt_5')) `
                -Link @(Get-LinkRow -Flag $null)

            Test-MtAnssiAdRodcOrphanKrbtgt | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 of 2 krbtgt_ accounts are not linked' -and
                $Result -match '1 of 2 krbtgt_ accounts could not be assessed' -and
                $Result -notmatch '\| krbtgt\\_1234 \|'
            }
        }
    }

    Context 'List Object mode' {
        It 'is skipped in the mode when <Label>' -ForEach @(
            @{ Label = 'all is compliant'; Empty = $false }
            @{ Label = 'neither source finds anything'; Empty = $true }
        ) {
            if ($Empty) { Use-Ad -Heuristics '001' -User @(
                    Get-UserFixture -Name 'krbtgt') -Link @() -Found @() }
            else { Use-Ad -Heuristics '001' }

            Test-MtAnssiAdRodcOrphanKrbtgt | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '^List Object mode is on' -and
                $SkippedCustomReason -match 'read by the pack as CONTOSO\\\\scanner'
            }
            Should -Invoke Get-MtADDomainState -ModuleName Maester -ParameterFilter {
                $Categories -contains 'Configuration' }
        }

        It 'fails for a finding all the same, and names the mode' {
            Use-Ad -Heuristics '001' -Link @()

            Test-MtAnssiAdRodcOrphanKrbtgt | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'List Object mode is on'
            }
        }

        It 'passes when dSHeuristics is "<Value>", unread: <Unread>' -ForEach @(
            @{ Value = '000'; Unread = $false }, @{ Value = '10'; Unread = $false }
            @{ Value = ''; Unread = $true }, @{ Value = $null; Unread = $true }
        ) {
            Use-Ad -Heuristics $Value

            Test-MtAnssiAdRodcOrphanKrbtgt | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter {
                ($Result -match 'dSHeuristics returned no value') -eq $Unread -and
                $Result -notmatch 'List Object mode is on'
            }
        }

        It 'is skipped when Maester did not return the configuration' {
            Use-Ad -NoConfiguration

            Test-MtAnssiAdRodcOrphanKrbtgt | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'Maester did not return the configuration'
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
        It 'reads the users from Maester, and the links and accounts with one search' {
            Use-Ad

            Test-MtAnssiAdRodcOrphanKrbtgt

            Should -Invoke Get-MtADDomainState -ModuleName Maester -ParameterFilter {
                ($Categories -join ',') -eq 'Users,Configuration'
            }
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                $Filter -eq '(|(msDS-KrbTgtLink=*)(sAMAccountName=krbtgt_*))' -and
                ($Attribute -join ',') -eq ('msDS-KrbTgtLink,objectClass,sAMAccountName,' +
                    'userAccountControl,whenCreated,pwdLastSet')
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
