BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPrivilegedFixture.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.073.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdPrivilegedAuthenticationSilo {
        InModuleScope Maester { Test-MtAnssiAdPrivilegedAuthenticationSilo }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }
    $script:config = 'CN=Configuration,DC=contoso,DC=com'
    $script:siloBase = "CN=AuthN Policy Configuration,CN=Services,$script:config"

    function Get-SiloDn {
        param([string] $Name = 'Tier0')
        "CN=$Name,CN=AuthN Silos,$script:siloBase"
    }

    # A silo row: Enforced 'TRUE', 'FALSE' or $null (left out); Member a list of account names,
    # or $null to leave the attribute out.
    function Get-Silo {
        param([string] $Name = 'Tier0', [object] $Enforced = 'TRUE', [object] $Member = @('alice'),
            [string] $Class = 'msDS-AuthNPolicySilo')
        $attribute = @{ name = @($Name) }
        if ($Class) { $attribute['objectClass'] = @('top', $Class) }
        if ($null -ne $Enforced) { $attribute['msDS-AuthNPolicySiloEnforced'] = @($Enforced) }
        if ($null -ne $Member) {
            $attribute['msDS-AuthNPolicySiloMembers'] = @(
                $Member | ForEach-Object { Get-FixtureDn $_ })
        }
        [PSCustomObject]@{ DistinguishedName = Get-SiloDn $Name; Attribute = $attribute }
    }

    function Use-Silo {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', '',
            Justification = 'The mocks use the parameters through GetNewClosure.')]
        param(
            [object[]] $Silo = @(Get-Silo),
            [hashtable] $Assigned = @{ alice = (Get-SiloDn) },
            [string[]] $Admin = @('alice')
        )
        $users = @($Admin | ForEach-Object { Get-FixtureObject -Name $_ -Rid "11$($_.Length)" })
        Use-PrivilegedAd -User $users -Member @{ 'Domain Admins' = $Admin } -Extra @{
            RootDSE = [PSCustomObject]@{ ConfigurationNamingContext = $script:config } }
        $rows = foreach ($name in $Assigned.Keys) {
            $attribute = @{}
            if ($null -ne $Assigned[$name]) {
                $attribute['msDS-AssignedAuthNPolicySilo'] = @($Assigned[$name])
            }
            [PSCustomObject]@{ DistinguishedName = Get-FixtureDn $name; Attribute = $attribute }
        }
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $Filter -eq '(objectClass=*)' -and $SearchBase -eq $script:siloBase
        } -MockWith ({ $Silo }.GetNewClosure())
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $Filter -like '(|(distinguishedName=*'
        } -MockWith ({ $rows }.GetNewClosure())
    }
}

Describe 'Test-MtAnssiAdPrivilegedAuthenticationSilo' {
    BeforeEach { Initialize-PrivilegedTest }

    Context 'verdict' {
        It 'passes when every privileged account is assigned to an enforced silo that lists it' {
            Use-Silo

            Test-MtAnssiAdPrivilegedAuthenticationSilo | Should -Be $true
        }

        It 'fails with <Reason>' -ForEach @(
            @{ Case = 'NoSilo'; Reason = 'Not in an enforced authentication silo' }
            @{ Case = 'NotEnforced'; Reason = 'Silo not enforced' }
            @{ Case = 'OtherSilo'; Reason = 'Assigned to another silo' }
        ) {
            switch ($Case) {
                'NoSilo' { Use-Silo -Silo @(Get-Silo -Member @('bob')) }
                'NotEnforced' { Use-Silo -Silo @(Get-Silo -Enforced 'FALSE') }
                'OtherSilo' { Use-Silo -Assigned @{ alice = (Get-SiloDn 'Other') } }
            }

            Test-MtAnssiAdPrivilegedAuthenticationSilo | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter { $Result -match "\| $Reason \|" }
        }

        It 'fails for every privileged account when the forest has no silo' {
            Use-Silo -Silo @()

            Test-MtAnssiAdPrivilegedAuthenticationSilo | Should -Be $false
        }
    }

    Context 'silo that lists the account' {
        It 'fails with Silo not enforced when none is enforced and the account is <Label>' `
            -ForEach @(
            @{ Label = 'returned without an assignment'; Kind = 'Absent' }
            @{ Label = 'not returned'; Kind = 'NoRow' }
            @{ Label = 'assigned elsewhere'; Kind = 'Other' }
        ) {
            $assigned = @{
                Absent = @{ alice = $null }; NoRow = @{}; Other = @{ alice = (Get-SiloDn 'X') }
            }[$Kind]
            Use-Silo -Silo @((Get-Silo -Enforced 'FALSE'), (Get-Silo 'T1' -Enforced 'FALSE')) `
                -Assigned $assigned

            Test-MtAnssiAdPrivilegedAuthenticationSilo | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter { $Result -match 'Silo not enforced' }
        }

        It '<Verdict> when a silo that is <State> was returned without its members' -ForEach @(
            @{ Verdict = 'is skipped'; State = 'TRUE'; Expected = $null }
            @{ Verdict = 'is skipped'; State = $null; Expected = $null }
            @{ Verdict = 'fails'; State = 'FALSE'; Expected = $false }
        ) {
            Use-Silo -Assigned @{ alice = (Get-SiloDn 'T1') } -Silo @(
                (Get-Silo -Enforced 'FALSE'), (Get-Silo 'T1' -Enforced $State -Member $null))

            Test-MtAnssiAdPrivilegedAuthenticationSilo | Should -Be $Expected
        }

        It '<Verdict> for an account in no silo, assigned to <To>, next to a silo without members' `
            -ForEach @(
            @{ Verdict = 'is skipped'; To = 'T1'; State = 'TRUE'; Expected = $null }
            @{ Verdict = 'is skipped'; To = 'T1'; State = $null; Expected = $null }
            @{ Verdict = 'fails'; To = 'T1'; State = 'FALSE'; Expected = $false }
            @{ Verdict = 'fails'; To = 'Tier0'; State = 'TRUE'; Expected = $false }
            @{ Verdict = 'fails'; To = 'Tier0'; State = $null; Expected = $false }
        ) {
            Use-Silo -Assigned @{ alice = (Get-SiloDn $To) } -Silo @(
                (Get-Silo -Member 'bob'), (Get-Silo 'T1' -Enforced $State -Member $null))

            Test-MtAnssiAdPrivilegedAuthenticationSilo | Should -Be $Expected
        }

        It 'is skipped when the account is assigned to a silo returned without its members' {
            Use-Silo -Assigned @{ alice = (Get-SiloDn 'T1') } -Silo @(
                (Get-Silo), (Get-Silo 'T1' -Member $null))

            Test-MtAnssiAdPrivilegedAuthenticationSilo | Should -BeNullOrEmpty
        }

        It 'fails when the account is assigned to a listed silo that is not enforced' {
            Use-Silo -Silo @((Get-Silo -Enforced 'FALSE'), (Get-Silo 'T1' -Member $null))

            Test-MtAnssiAdPrivilegedAuthenticationSilo | Should -Be $false
        }

        It 'fails for an unset assignment when the read returned one for another account' {
            Use-Silo -Admin 'alice', 'bob' -Silo @(Get-Silo -Member 'alice', 'bob') `
                -Assigned @{ alice = (Get-SiloDn); bob = $null }

            Test-MtAnssiAdPrivilegedAuthenticationSilo | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '\| bob \| User \| True \| Not assigned to a silo \|' -and
                $Result -notmatch '\| alice \|' -and
                $Result -match '1 of them were returned without msDS-AssignedAuthNPolicySilo'
            }
        }
    }

    Context 'result text and reads' {
        It 'names the identity when it passes' {
            Use-Silo

            Test-MtAnssiAdPrivilegedAuthenticationSilo

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'All 1 privileged accounts are assigned to an enforced' -and
                $Result -match 'read by the pack as CONTOSO\\\\scanner'
            }
        }

        It 'finds the silos by class under the configuration partition' {
            Use-Silo

            Test-MtAnssiAdPrivilegedAuthenticationSilo

            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                $Filter -eq '(objectClass=*)' -and
                $SearchBase -eq $script:siloBase
            }
        }
    }

    Context 'data that could not be read' {
        It 'is skipped when <Label>' -ForEach @(
            @{ Label = 'the account is returned without its assigned silo'; Case = 'NoAssigned' }
            @{ Label = 'the read does not return the account'; Case = 'NoRow' }
            @{ Label = 'a silo is returned without its enforcement'; Case = 'NoEnforced' }
            @{ Label = 'a silo is returned without its members'; Case = 'NoMembers' }
        ) {
            switch ($Case) {
                'NoAssigned' { Use-Silo -Assigned @{ alice = $null } }
                'NoRow' { Use-Silo -Assigned @{} }
                'NoEnforced' { Use-Silo -Silo @(Get-Silo -Enforced $null) }
                'NoMembers' { Use-Silo -Silo @(Get-Silo -Member $null) }
            }

            Test-MtAnssiAdPrivilegedAuthenticationSilo | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match '1 of 1 privileged accounts could not be assessed'
            }
        }

        It '<Verdict> for an account in no silo next to a hidden one when it is <Label>' -ForEach @(
            @{ Verdict = 'is skipped'; Label = 'assigned to the hidden one'; To = 'Hidden'
                Expected = $null }
            @{ Verdict = 'is skipped'; Label = 'without an assignment, like all others'; To = $null
                Other = $null; Expected = $null }
            @{ Verdict = 'is skipped'; Label = 'not returned'; To = 'NoRow'; Expected = $null }
            @{ Verdict = 'fails'; Label = 'without an assignment, unlike another'; To = $null
                Other = 'Tier0'; Expected = $false; Gap = 'Not assigned to a silo' }
            @{ Verdict = 'fails'; Label = 'assigned to a silo that was read'; To = 'Tier0'
                Expected = $false; Gap = 'Assigned to a silo that does not protect it' }
        ) {
            $assigned = @{ alice = if ($To) { Get-SiloDn $To } }
            if ($To -eq 'NoRow') { $assigned = @{} }
            if ($Other) { $assigned['bob'] = Get-SiloDn $Other }
            Use-Silo -Admin 'alice', 'bob' -Assigned $assigned -Silo @(
                (Get-Silo -Member 'bob'), (Get-Silo -Name 'Hidden' -Class ''))

            Test-MtAnssiAdPrivilegedAuthenticationSilo | Should -Be $Expected
            $script:gap = $Gap
            Should -Invoke @script:detail -ParameterFilter {
                if ($script:gap) { $Result -match "\| alice \| User \| True \| $script:gap \|" }
                else {
                    $SkippedCustomReason -match ('Not assessed: 1 objects that hide their class ' +
                        '.* may be authentication policy silos')
                }
            }
        }

        It 'passes next to a hidden object when the silo of the account is in order' {
            Use-Silo -Silo @((Get-Silo), (Get-Silo -Name 'Hidden' -Class ''))

            Test-MtAnssiAdPrivilegedAuthenticationSilo | Should -Be $true
        }

        It 'counts a hidden object only where a silo can be: <Dn> is <Verdict>' -ForEach @(
            @{ Dn = 'CN=x,CN=AuthN Silos'; Verdict = 'counted'; Expected = $null }
            @{ Dn = 'CN=AuthN Silos'; Verdict = 'counted'; Expected = $null }
            @{ Dn = 'CN=x,CN=AuthN Policies'; Verdict = 'left out'; Expected = $false }
            @{ Dn = 'CN=x,CN=Not AuthN Silos'; Verdict = 'left out'; Expected = $false }
        ) {
            $dn = "$Dn,$script:siloBase"
            Use-Silo -Assigned @{ alice = $dn } -Silo @(
                [PSCustomObject]@{ DistinguishedName = $dn; Attribute = @{} })

            Test-MtAnssiAdPrivilegedAuthenticationSilo | Should -Be $Expected
        }

        It 'does not take an object of another class for a silo' {
            Use-Silo -Silo @(Get-Silo -Class 'msDS-AuthNPolicy')

            Test-MtAnssiAdPrivilegedAuthenticationSilo | Should -Be $false
        }

        It 'is skipped with the error when the silos cannot be read' {
            Use-Silo
            Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
                $Filter -eq '(objectClass=*)'
            } -MockWith { throw 'No access.' }

            Test-MtAnssiAdPrivilegedAuthenticationSilo | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'No access\.'
            }
        }

        It 'is skipped when the configuration naming context is unknown' {
            Use-Silo
            $script:fixtureState.RootDSE = $null

            Test-MtAnssiAdPrivilegedAuthenticationSilo | Should -BeNullOrEmpty
        }
    }

    Context 'domain functional level' {
        It 'warns on pass when DomainMode is below Windows Server 2012 R2' {
            Use-Silo
            Add-Member -InputObject $script:fixtureState.Domain -NotePropertyName 'DomainMode' `
                -NotePropertyValue 'Windows2012Domain'

            Test-MtAnssiAdPrivilegedAuthenticationSilo | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match ('domain functional level.*Windows2012Domain.*' +
                    'below Windows Server 2012 R2') -and
                $Result -match 'domain-controller-side enforcement' -and
                $Result -match 'Authentication Policy Silo'
            }
        }

        It 'warns on fail when DomainMode is below Windows Server 2012 R2' {
            Use-Silo -Silo @() -Assigned @{ alice = $null }
            Add-Member -InputObject $script:fixtureState.Domain -NotePropertyName 'DomainMode' `
                -NotePropertyValue 'Windows2012Domain'

            Test-MtAnssiAdPrivilegedAuthenticationSilo | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match ('domain functional level.*Windows2012Domain.*' +
                    'below Windows Server 2012 R2') -and
                $Result -match 'domain-controller-side enforcement' -and
                $Result -match 'Authentication Policy Silo'
            }
        }

        It 'does not warn when DomainMode is Windows2012R2Domain or higher' {
            Use-Silo
            Add-Member -InputObject $script:fixtureState.Domain -NotePropertyName 'DomainMode' `
                -NotePropertyValue 'Windows2012R2Domain'

            Test-MtAnssiAdPrivilegedAuthenticationSilo | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter {
                $Result -notmatch 'below Windows Server 2012 R2'
            }
        }
    }
}
