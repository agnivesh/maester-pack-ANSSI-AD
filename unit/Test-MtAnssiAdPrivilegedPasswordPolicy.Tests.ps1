BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPrivilegedFixture.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.050.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdPrivilegedPasswordPolicy {
        InModuleScope Maester { Test-MtAnssiAdPrivilegedPasswordPolicy }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }
    $script:psoDn = 'CN=Admins PSO,CN=Password Settings Container,CN=System,DC=contoso,DC=com'

    function Get-Pso {
        param([object] $Length = 14, [object] $Days = 365)
        $age = if ($null -eq $Days) { $null } else { [timespan]::FromDays($Days) }
        [PSCustomObject]@{
            DistinguishedName = $script:psoDn; Name = 'Admins PSO'
            MinPwdLength = $Length; MaxPwdAge = $age
        }
    }

    # Maester's state with the domain policy and the PSOs, and the msDS-ResultantPSO the pack
    # reads, by account name ($null leaves the attribute out; a missing name gives no row).
    function Use-Policy {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', 'Resultant',
            Justification = 'The mock uses it through GetNewClosure; the analyzer misses that.')]
        param(
            [object] $Length = 12,
            [object] $Days = 365,
            [AllowNull()] [object[]] $Pso = @(),
            [hashtable] $Resultant = @{ alice = $null },
            [ValidateSet('Read', 'Listed', 'Missing')] [string] $Container = 'Read',
            [ValidateSet('Read', 'Listed', 'Missing')] [string] $PackPso = 'Missing'
        )
        $age = if ($null -eq $Days) { $null } else { [timespan]::FromDays($Days) }
        Use-PrivilegedAd -Extra @{ FineGrainedPasswordPolicies = $Pso }
        $domain = $script:fixtureState.Domain
        $domain | Add-Member -NotePropertyName MinPwdLength -NotePropertyValue $Length
        $domain | Add-Member -NotePropertyName MaxPwdAge -NotePropertyValue $age
        $rows = foreach ($name in $Resultant.Keys) {
            $attribute = @{}
            if ($null -ne $Resultant[$name]) {
                $attribute['msDS-ResultantPSO'] = @($Resultant[$name])
            }
            [PSCustomObject]@{ DistinguishedName = Get-FixtureDn $name; Attribute = $attribute }
        }
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $Filter -like '(|(distinguishedName=*'
        } -MockWith ({ $rows }.GetNewClosure())
        # What the pack's own search returns: the container and a PSO, with or without values.
        $psc = @{ objectClass = @('top', 'msDS-PasswordSettingsContainer') }
        if ($Container -eq 'Read') { $psc['whenCreated'] = @('2020') }
        $own = @{ objectClass = @('top', 'msDS-PasswordSettings'); whenCreated = @('2020') }
        if ($PackPso -eq 'Read') { $own['msDS-MinimumPasswordLength'] = @('14') }
        $found = @(
            if ($Container -ne 'Missing') {
                [PSCustomObject]@{ DistinguishedName = 'CN=PSC'; Attribute = $psc }
            }
            if ($PackPso -ne 'Missing') {
                [PSCustomObject]@{ DistinguishedName = $script:psoDn; Attribute = $own }
            }
        )
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $Filter -like '*(objectClass=msDS-PasswordSettingsContainer)*'
        } -MockWith ({ $found }.GetNewClosure())
    }
}

Describe 'Test-MtAnssiAdPrivilegedPasswordPolicy' {
    BeforeEach { Initialize-PrivilegedTest }

    Context 'verdict' {
        It 'passes when the domain policy is strong and no PSO applies' {
            Use-Policy

            Test-MtAnssiAdPrivilegedPasswordPolicy | Should -Be $true
        }

        It 'fails when the domain policy allows <Label>' -ForEach @(
            @{ Label = 'passwords shorter than 8'; Length = 7; Days = 365 }
            @{ Label = 'passwords that never expire'; Length = 12; Days = 0 }
            @{ Label = 'negative max age (passwords never expire)'; Length = 12; Days = -1 }
            @{ Label = 'passwords older than 3 years'; Length = 12; Days = 1100 }
        ) {
            Use-Policy -Length $Length -Days $Days

            Test-MtAnssiAdPrivilegedPasswordPolicy | Should -Be $false
        }

        It 'judges the resultant PSO instead of the domain policy' {
            Use-Policy -Length 4 -Pso @(Get-Pso) -Resultant @{ alice = $script:psoDn }

            Test-MtAnssiAdPrivilegedPasswordPolicy | Should -Be $true
        }

        It 'fails for a weak resultant PSO' {
            Use-Policy -Pso @(Get-Pso -Length 6) -Resultant @{ alice = $script:psoDn }

            Test-MtAnssiAdPrivilegedPasswordPolicy | Should -Be $false
        }

        It 'treats negative MaxAge as passwords never expire' {
            $weakness = InModuleScope Maester {
                Get-MtAnssiAdPasswordPolicyWeakness -MinLength 12 `
                    -MaxAge ([timespan]::FromDays(-1))
            }

            $weakness.Weakness | Should -Contain 'passwords never expire'
        }
    }

    Context 'result text' {
        It 'names the policy and its weaknesses' {
            Use-Policy -Pso @(Get-Pso -Length 6 -Days 0) -Resultant @{ alice = $script:psoDn }

            Test-MtAnssiAdPrivilegedPasswordPolicy

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 of 1 privileged user accounts have a weak password policy' -and
                $Result -match '\| Admins PSO \| minimum length 6; passwords never expire \|'
            }
        }

        It 'names the identity when it passes' {
            Use-Policy

            Test-MtAnssiAdPrivilegedPasswordPolicy

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'All 1 privileged user accounts have a password policy' -and
                $Result -match 'read by the pack as CONTOSO\\\\scanner'
            }
        }
    }

    Context 'accounts without a resultant PSO' {
        It 'is skipped when the PSOs cannot be read: container <State>, length <Length>' -ForEach @(
            @{ State = 'Missing'; Length = 12 }, @{ State = 'Listed'; Length = 12 }
            @{ State = 'Missing'; Length = 4 }
        ) {
            Use-Policy -Container $State -Length $Length

            Test-MtAnssiAdPrivilegedPasswordPolicy | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'cannot read the PSOs'
            }
        }

        It 'is judged by the domain policy when the pack itself read a PSO' {
            Use-Policy -Container 'Missing' -PackPso 'Read'

            Test-MtAnssiAdPrivilegedPasswordPolicy | Should -Be $true
        }

        It 'is skipped when the pack listed a PSO without its values: container <State>' -ForEach @(
            @{ State = 'Missing' }, @{ State = 'Read' }
        ) {
            Use-Policy -Container $State -PackPso 'Listed'

            Test-MtAnssiAdPrivilegedPasswordPolicy | Should -BeNullOrEmpty
        }

        It 'is skipped when only Maester read a PSO, <Label>' -ForEach @(
            @{ Label = 'with a credential'; Credential = '<redacted>' }
            @{ Label = 'without a credential'; Credential = $null }
        ) {
            Use-Policy -Container 'Missing' -Pso @(Get-Pso)
            $session = @{ ADCredential = $Credential }
            Mock Get-MtSession -ModuleName Maester -MockWith ({ $session }.GetNewClosure())

            Test-MtAnssiAdPrivilegedPasswordPolicy | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'cannot read the PSOs'
            }
        }

        It 'is counted in a passing result, with the limit' {
            Use-Policy

            Test-MtAnssiAdPrivilegedPasswordPolicy

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 of them have no resultant PSO and were judged by the domain' -and
                $Result -match 'msDS-ResultantPSO the identity cannot read looks the same'
            }
        }

        It 'still fails for a weak PSO when the PSOs are readable' {
            Use-Policy -Container 'Missing' -Pso @(Get-Pso -Length 6) `
                -Resultant @{ alice = $script:psoDn }

            Test-MtAnssiAdPrivilegedPasswordPolicy | Should -Be $false
        }
    }

    Context 'data that could not be read' {
        It 'is skipped when the resultant PSO is not among the PSOs Maester read' {
            Use-Policy -Resultant @{ alice = $script:psoDn }

            Test-MtAnssiAdPrivilegedPasswordPolicy | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match '1 of 1 privileged user accounts could not be assessed'
            }
        }

        It 'is skipped when the read does not return the account' {
            Use-Policy -Resultant @{}

            Test-MtAnssiAdPrivilegedPasswordPolicy | Should -BeNullOrEmpty
        }

        It 'is skipped when the domain policy was not read' {
            Use-Policy -Length $null

            Test-MtAnssiAdPrivilegedPasswordPolicy | Should -BeNullOrEmpty
        }

        It 'is skipped when the PSOs were not returned' {
            Use-Policy -Pso $null

            Test-MtAnssiAdPrivilegedPasswordPolicy | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'FineGrainedPasswordPolicies'
            }
        }

        It 'is skipped with the error when the read fails' {
            Use-Policy
            Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
                $Filter -like '(|(distinguishedName=*'
            } -MockWith { throw 'Denied.' }

            Test-MtAnssiAdPrivilegedPasswordPolicy | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'Denied\.'
            }
        }
    }
}
