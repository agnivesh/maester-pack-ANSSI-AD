BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPrivilegedFixture.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.052.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdRodcRevealedPrivilegedAccount {
        InModuleScope Maester { Test-MtAnssiAdRodcRevealedPrivilegedAccount }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }

    function Get-Rodc {
        param([string] $Name = 'RO1')
        Get-FixtureObject -Name $Name -Rid '2001' -Extra @{
            DistinguishedName = "CN=$Name,OU=Domain Controllers,DC=contoso,DC=com"
            PrimaryGroupId = 521; UserAccountControl = 83890176 }
    }

    $script:entries = @([PSCustomObject]@{ ServerReference = 'CN=x'; IsReadOnly = $false })

    # Maester's state with an RODC, and the msDS-RevealedList the pack reads, by RODC name: a
    # list of account names, $null to leave the attribute out, or no key for no row.
    function Use-Revealed {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', '',
            Justification = 'The mock uses them through GetNewClosure; the analyzer misses that.')]
        param(
            [hashtable] $Revealed = @{ RO1 = @('RO1', 'krbtgt_1234') },
            [object[]] $Rodc = @(Get-Rodc),
            [string[]] $Earlier = @(),
            [hashtable] $RowValue = @{ userAccountControl = '83890176'; primaryGroupID = '521' },
            [hashtable] $Member = @{ 'Domain Admins' = @('alice') }
        )
        $computers = @(
            Get-FixtureObject -Name 'PC1' -Rid '1200' -Extra @{
                PrimaryGroupId = 515; UserAccountControl = 4096 }
            Get-FixtureObject -Name 'DC1' -Rid '1000' -Extra @{
                PrimaryGroupId = 516; UserAccountControl = 532480 }
        ) + $Rodc
        Use-PrivilegedAd -Computer $computers -Member $Member `
            -Extra @{ DomainControllers = $script:entries }
        $rows = foreach ($name in $Revealed.Keys) {
            $attribute = @{ sAMAccountName = @("$name`$") }
            foreach ($key in $RowValue.Keys) { $attribute[$key] = @($RowValue[$key]) }
            if ($null -ne $Revealed[$name]) {
                $attribute['msDS-RevealedUsers'] = @($Revealed[$name] + $Earlier |
                        ForEach-Object { "B:8:0A000000:$(Get-FixtureDn $_)" })
                $attribute['msDS-RevealedList'] = @($Revealed[$name] | ForEach-Object {
                        if ($_ -like 'raw:*') { $_ } else { "S:10:unicodePwd:$(Get-FixtureDn $_)" }
                    })
            }
            [PSCustomObject]@{
                DistinguishedName = "CN=$name,OU=Domain Controllers,DC=contoso,DC=com"
                Attribute         = $attribute
            }
        }
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $Filter -like '*67108864*'
        } -MockWith ({ $rows }.GetNewClosure())
    }
}

Describe 'Test-MtAnssiAdRodcRevealedPrivilegedAccount' {
    BeforeEach { Initialize-PrivilegedTest }

    Context 'verdict' {
        It 'passes when no privileged account is revealed on an RODC' {
            Use-Revealed

            Test-MtAnssiAdRodcRevealedPrivilegedAccount | Should -Be $true
        }

        It 'fails when a privileged account is revealed on an RODC' {
            Use-Revealed -Revealed @{ RO1 = @('RO1', 'alice') }

            Test-MtAnssiAdRodcRevealedPrivilegedAccount | Should -Be $false
        }

        It 'passes when the password changed since the secrets were sent to the RODC' {
            Use-Revealed -Earlier 'alice'

            Test-MtAnssiAdRodcRevealedPrivilegedAccount | Should -Be $true
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                $Attribute -contains 'msDS-RevealedList' -and
                $Attribute -notcontains 'msDS-RevealedUsers' }
        }

        It 'passes when neither Maester nor the pack finds an RODC, and names the identity' {
            Use-Revealed -Rodc @() -Revealed @{}

            Test-MtAnssiAdRodcRevealedPrivilegedAccount | Should -Be $true
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter { $Filter -like '*67108864*' }
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'no read-only domain controller' -and
                $Result -match 'The 0 accounts that the search for read-only' -and
                $Result -match 'read by the pack as CONTOSO\\\\scanner'
            }
        }

        It '<Verdict> for an RODC that only the pack found, <Label>' -ForEach @(
            @{ Verdict = 'fails'; Label = 'alone'; Known = $false; List = @('RO2', 'alice')
                Expected = $false }
            @{ Verdict = 'passes'; Label = 'alone'; Known = $false; List = @('RO2')
                Expected = $true }
            @{ Verdict = 'is skipped'; Label = 'without its list'; Known = $false; List = $null
                Expected = $null }
            @{ Verdict = 'fails'; Label = 'beside one Maester returned'; Known = $true
                List = @('RO2', 'alice'); Expected = $false }
            @{ Verdict = 'is skipped'; Label = 'beside one, without its list'; Known = $true
                List = $null; Expected = $null }
        ) {
            $revealed = @{ RO2 = $List }
            $rodc = @()
            if ($Known) { $rodc = @(Get-Rodc); $revealed['RO1'] = @('RO1') }
            $total = 1 + [int]$Known
            Use-Revealed -Rodc $rodc -Revealed $revealed

            Test-MtAnssiAdRodcRevealedPrivilegedAccount | Should -Be $Expected
            Should -Invoke @script:detail -ParameterFilter {
                "$Result$SkippedCustomReason" -match @{
                    fails        = '\| RO2\$ \|'
                    passes       = "on the $total read-only domain controllers"
                    'is skipped' = "1 of $total read-only domain controllers could not"
                }[$Verdict]
            }
        }

        It '<Verdict> for a writable DC with primary group 521 whose flags are <Label>' -ForEach @(
            @{ Verdict = 'passes'; Label = 'read'; Flag = '532480'; Expected = $true }
            @{ Verdict = 'is skipped'; Label = 'not read'; Flag = $null; Expected = $null }
        ) {
            $value = @{ primaryGroupID = '521' }
            if ($Flag) { $value['userAccountControl'] = $Flag }
            Use-Revealed -Rodc @() -Revealed @{ DC1 = $null } -RowValue $value

            Test-MtAnssiAdRodcRevealedPrivilegedAccount | Should -Be $Expected
        }

        It 'names an RODC without an account name by its distinguished name' {
            Use-Revealed -Rodc @() -Revealed @{ RO2 = @('RO2', 'alice') } `
                -RowValue @{ sAMAccountName = $null }

            Test-MtAnssiAdRodcRevealedPrivilegedAccount | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '\| CN=RO2,OU=Domain Controllers,DC=contoso,DC=com \|'
            }
        }

        It 'is skipped when the search for RODCs fails although Maester returned none' {
            Use-Revealed -Rodc @()
            Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
                $Filter -like '*67108864*'
            } -MockWith { throw 'Denied.' }

            Test-MtAnssiAdRodcRevealedPrivilegedAccount | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'Denied\.'
            }
        }

        It 'matches the distinguished names without regard to case' {
            Use-Revealed -Revealed @{ RO1 = @('RO1', 'CN=ALICE,CN=USERS,DC=CONTOSO,DC=COM') }

            Test-MtAnssiAdRodcRevealedPrivilegedAccount | Should -Be $false
        }
    }

    Context 'result text' {
        It 'counts the RODCs and names the identity when it passes' {
            Use-Revealed

            Test-MtAnssiAdRodcRevealedPrivilegedAccount

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'None of the 2 privileged accounts is revealed on the 1' -and
                $Result -match 'read by the pack as CONTOSO\\\\scanner'
            }
        }

        It 'lists each account with the RODC that holds its secrets, escaped' {
            Use-Revealed -Rodc @((Get-Rodc), (Get-Rodc -Name 'RO_2')) -Revealed @{
                RO1 = @('RO1', 'alice'); 'RO_2' = @('RO_2', 'alice') }

            Test-MtAnssiAdRodcRevealedPrivilegedAccount

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 privileged accounts are revealed on read-only domain' -and
                $Result -match '\| alice \| User \| True \| RO1, RO\\_2 \|'
            }
        }
    }

    Context 'data that could not be read' {
        It 'is skipped when <Name> is <Label>, since an RODC could be hidden' -ForEach @(
            @{ Name = 'Computers'; Label = 'not returned'; Value = $null }
            @{ Name = 'Computers'; Label = 'empty'; Value = @() }
            @{ Name = 'DomainControllers'; Label = 'not returned'; Value = $null }
            @{ Name = 'DomainControllers'; Label = 'empty'; Value = @() }
        ) {
            Use-Revealed -Rodc @()
            $script:fixtureState.$Name = $Value

            Test-MtAnssiAdRodcRevealedPrivilegedAccount | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match $Name
            }
        }

        It 'is skipped when no domain controller account is found' {
            Use-Revealed -Rodc @()
            $script:fixtureState.Computers = @(Get-FixtureObject -Name 'PC1' -Rid '1200' -Extra @{
                    PrimaryGroupId = 515; UserAccountControl = 4096 })

            Test-MtAnssiAdRodcRevealedPrivilegedAccount | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'No domain controller computer account'
            }
        }

        It 'is skipped when an RODC is returned without revealed accounts' {
            Use-Revealed -Revealed @{ RO1 = $null }

            Test-MtAnssiAdRodcRevealedPrivilegedAccount | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match '1 of 1 read-only domain controllers could not be'
            }
        }

        It 'is skipped when a value has an unknown form' {
            Use-Revealed -Revealed @{ RO1 = @('RO1', 'raw:CN=alice') }

            Test-MtAnssiAdRodcRevealedPrivilegedAccount | Should -BeNullOrEmpty
        }

        It 'is skipped when the read does not return an RODC' {
            Use-Revealed -Revealed @{}

            Test-MtAnssiAdRodcRevealedPrivilegedAccount | Should -BeNullOrEmpty
        }

        It '<Verdict> when only a site entry shows a controller, <Label>' -ForEach @(
            @{ Verdict = 'is skipped'; Label = 'alone'; Known = $false; List = @('RO1')
                Expected = $null; Count = '1 of 1' }
            @{ Verdict = 'is skipped'; Label = 'beside a clean RODC'; Known = $true
                List = @('RO1'); Expected = $null; Count = '1 of 2' }
            @{ Verdict = 'fails'; Label = 'beside a finding'; Known = $true
                List = @('RO1', 'alice'); Expected = $false; Count = '1 of 2' }
        ) {
            $set = @{ Rodc = @(); Revealed = @{} }
            if ($Known) { $set = @{ Revealed = @{ RO1 = $List } } }
            Use-Revealed @set
            $script:fixtureState.DomainControllers = $script:entries + [PSCustomObject]@{
                ServerReference = 'CN=RO9,OU=Domain Controllers,DC=contoso,DC=com'
                IsReadOnly      = $true }

            Test-MtAnssiAdRodcRevealedPrivilegedAccount | Should -Be $Expected
            Should -Invoke @script:detail -ParameterFilter {
                $text = "$Result$SkippedCustomReason"
                $text -match "$Count read-only domain controllers could not be assessed" -and
                $text -match 'may be read-only: CN=RO9,OU'
            }
        }

        It '<Verdict> when a site entry names no computer account, <Label>' -ForEach @(
            @{ Verdict = 'is skipped'; Label = 'alone'; Set = @{ Rodc = @(); Revealed = @{} }
                Expected = $null; Count = '1 of 1' }
            @{ Verdict = 'is skipped'; Label = 'beside a clean RODC'; Set = @{}
                Expected = $null; Count = '1 of 2' }
            @{ Verdict = 'fails'; Label = 'beside a finding'
                Set = @{ Revealed = @{ RO1 = @('RO1', 'alice') } }
                Expected = $false; Count = '1 of 2' }
        ) {
            Use-Revealed @Set
            $script:fixtureState.DomainControllers = $script:entries + [PSCustomObject]@{
                ServerReference = $null; IsReadOnly = $false
                DistinguishedName = 'CN=NTDS Settings,CN=RO9,CN=Servers,CN=A,CN=Sites' }

            Test-MtAnssiAdRodcRevealedPrivilegedAccount | Should -Be $Expected
            Should -Invoke @script:detail -ParameterFilter {
                $text = "$Result$SkippedCustomReason"
                $text -match "$Count read-only domain controllers could not be assessed" -and
                $text -match 'no computer account, so .*CN=NTDS Settings,CN=RO9'
            }
        }

        It 'names the RODC that only the pack found when it passes' {
            Use-Revealed -Rodc @() -Revealed @{ RO2 = @('RO2') }

            Test-MtAnssiAdRodcRevealedPrivilegedAccount | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'RO2' -and $Result -match 'would go unnoticed' }
        }

        It 'fails beside an RODC that could not be assessed' {
            Use-Revealed -Rodc @((Get-Rodc), (Get-Rodc -Name 'RO2')) -Revealed @{
                RO1 = @('RO1', 'alice'); RO2 = $null }

            Test-MtAnssiAdRodcRevealedPrivilegedAccount | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 of 2 read-only domain controllers could not be assessed'
            }
        }

        It 'is skipped with the error when the read fails' {
            Use-Revealed
            Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
                $Filter -like '*67108864*'
            } -MockWith { throw 'Denied.' }

            Test-MtAnssiAdRodcRevealedPrivilegedAccount | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'Denied\.'
            }
        }

        It 'is skipped when the list of privileged accounts is incomplete' {
            Use-Revealed -Member @{
                'Domain Admins' = @('alice'); Administrators = @('CN=EA,CN=Users,DC=root,DC=com')
            }

            Test-MtAnssiAdRodcRevealedPrivilegedAccount | Should -BeNullOrEmpty
        }
    }
}
