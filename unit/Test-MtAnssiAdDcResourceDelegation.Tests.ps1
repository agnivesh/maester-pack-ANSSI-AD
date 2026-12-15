BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPrivilegedFixture.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.009.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdDcResourceDelegation {
        InModuleScope Maester { Test-MtAnssiAdDcResourceDelegation }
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
    $script:attribute = 'msDS-AllowedToActOnBehalfOfOtherIdentity'

    function Get-ComputerFixture {
        param([string] $Name = 'DC1', [int] $Uac = 532480, [int] $Group = 516)
        [PSCustomObject]@{
            DistinguishedName  = "CN=$Name,OU=Domain Controllers,DC=contoso,DC=com"
            Name               = $Name
            UserAccountControl = $Uac
            PrimaryGroupId     = $Group
        }
    }

    # An object with the attribute, as the pack's own search returns it: the descriptor as bytes.
    # An empty name leaves sAMAccountName out.
    function Get-Row {
        param(
            [AllowEmptyString()] [string] $Name = 'DC1$',
            [string] $Dn = 'CN=DC1,OU=Domain Controllers,DC=contoso,DC=com'
        )
        $values = @{ $script:attribute = @(, [byte[]](1, 0, 4, 128, 20, 0, 0, 0)) }
        if ($Name) { $values['sAMAccountName'] = @($Name) }
        [PSCustomObject]@{ DistinguishedName = $Dn; Attribute = $values }
    }

    function Use-Ad {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', 'Row',
            Justification = 'The mock uses it through GetNewClosure; the analyzer misses that.')]
        param(
            [AllowNull()] [object[]] $Computer = @(
                (Get-ComputerFixture), (Get-ComputerFixture -Name 'RO1' -Uac 83890176 -Group 521)),
            [AllowNull()] [object[]] $Row = @(
                Get-Row -Name 'APP1$' -Dn 'CN=APP1,OU=Servers,DC=contoso,DC=com'),
            [object[]] $User = @(Get-FixtureObject -Name 'alice' -Rid '1100'),
            [hashtable] $Member = @{ 'Domain Admins' = @('alice') },
            [AllowNull()] [object] $Configuration = [PSCustomObject]@{ DsHeuristics = '000' }
        )
        Use-PrivilegedAd -User $User -Computer $Computer -Member $Member -Extra @{
            Configuration     = $Configuration
            DomainControllers = @(
                [PSCustomObject]@{ ServerReference = 'CN=x'; IsReadOnly = $false })
        }
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith ({ $Row }.GetNewClosure())
    }
}

Describe 'Test-MtAnssiAdDcResourceDelegation' {
    BeforeEach { Initialize-PrivilegedTest }

    Context 'verdict' {
        It 'passes when only other servers have the attribute' {
            Use-Ad

            Test-MtAnssiAdDcResourceDelegation | Should -Be $true
        }

        It 'passes when no object has the attribute' {
            Use-Ad -Row @()

            Test-MtAnssiAdDcResourceDelegation | Should -Be $true
        }

        It 'fails for a <Label>' -ForEach @(
            @{ Label = 'writable domain controller'; Name = 'DC1' }
            @{ Label = 'read-only domain controller'; Name = 'RO1' }
        ) {
            Use-Ad -Row @(Get-Row -Name "$Name`$" `
                    -Dn "CN=$Name,OU=Domain Controllers,DC=contoso,DC=com")

            Test-MtAnssiAdDcResourceDelegation | Should -Be $false
        }

        It 'fails for the krbtgt account <Name>' -ForEach @(
            @{ Name = 'krbtgt' }, @{ Name = 'krbtgt_1234' }
        ) {
            Use-Ad -Row @(Get-Row -Name $Name -Dn "CN=$Name,CN=Users,DC=contoso,DC=com")

            Test-MtAnssiAdDcResourceDelegation | Should -Be $false
        }

        It 'does not take <Name> for a krbtgt account' -ForEach @(
            @{ Name = 'krbtgt_app' }, @{ Name = 'krbtgt_' }, @{ Name = 'krbtgt_12a' }
            @{ Name = 'krbtgt_1.2' }, @{ Name = "krbtgt_12`n" }
        ) {
            Use-Ad -Row @(Get-Row -Name $Name -Dn "CN=$Name,CN=Users,DC=contoso,DC=com")

            Test-MtAnssiAdDcResourceDelegation | Should -Be $true
        }

        It 'is skipped when the name of an object that is no domain controller was not read' {
            Use-Ad -Row @(
                Get-Row -Name '' -Dn 'CN=krbtgt,CN=Users,DC=contoso,DC=com'
                Get-Row -Name 'APP1$' -Dn 'CN=APP1,OU=Servers,DC=contoso,DC=com'
            )

            Test-MtAnssiAdDcResourceDelegation | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match '1 of 2 objects with msDS-AllowedToAct\w+ could ' +
                'not be assessed' -and $SkippedCustomReason -match 'CONTOSO'
            }
        }

        It 'fails and counts an object whose name was not read beside a finding' {
            Use-Ad -Row @((Get-Row), (Get-Row -Name '' -Dn 'CN=x,CN=Users,DC=contoso,DC=com'))

            Test-MtAnssiAdDcResourceDelegation | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 privileged accounts allow' -and
                $Result -match '1 of 2 objects with msDS-AllowedToAct\w+ could not be assessed'
            }
        }

        It 'reports a domain controller whose account name was not read' {
            Use-Ad -Row @(Get-Row -Name '')

            Test-MtAnssiAdDcResourceDelegation | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -notmatch 'could not be assessed'
            }
        }

        It 'joins a domain controller without regard to case' {
            Use-Ad -Row @(Get-Row -Dn 'cn=dc1,ou=domain controllers,dc=contoso,dc=com')

            Test-MtAnssiAdDcResourceDelegation | Should -Be $false
        }
    }

    Context 'privileged accounts' {
        It 'fails for a privileged user and names the group' {
            Use-Ad -Row @(Get-Row -Name 'alice' -Dn 'cn=ALICE,cn=Users,dc=contoso,dc=com')

            Test-MtAnssiAdDcResourceDelegation | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '\| alice \| User privileged through Domain Admins \| 8 \|'
            }
        }

        It 'states the limit when Schema Admins was taken as empty' {
            Use-Ad -Member @{ 'Domain Admins' = @('alice'); 'Schema Admins' = $null }

            Test-MtAnssiAdDcResourceDelegation | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter { $Result -match 'taken as empty' }
        }

        It 'fails for a privileged computer that is not a domain controller' {
            $server = Get-ComputerFixture -Name 'SRV1' -Uac 4096 -Group 515
            Use-Ad -Computer @((Get-ComputerFixture), $server) `
                -Row @(Get-Row -Name 'SRV1$' -Dn $server.DistinguishedName) `
                -Member @{ 'Domain Admins' = @('alice', $server.DistinguishedName) }

            Test-MtAnssiAdDcResourceDelegation | Should -Be $false
        }

        It '<Verdict> when the list of privileged accounts is incomplete and <Label>' -ForEach @(
            @{ Verdict = 'is skipped'; Label = 'another account allows it'; Kind = 'Other' }
            @{ Verdict = 'passes'; Label = 'no account allows it'; Kind = 'None' }
            @{ Verdict = 'fails'; Label = 'a domain controller allows it'; Kind = 'Dc' }
        ) {
            $parameters = @{ Member = @{
                    'Domain Admins' = @('alice'); Administrators = @('CN=EA,DC=root,DC=com') } }
            if ($Kind -eq 'None') { $parameters.Row = @() }
            if ($Kind -eq 'Dc') { $parameters.Row = @(Get-Row) }
            $expected = @{ Other = $null; None = $true; Dc = $false }[$Kind]
            $note = $Kind -ne 'None'
            Use-Ad @parameters

            Test-MtAnssiAdDcResourceDelegation | Should -Be $expected
            Should -Invoke @script:detail -ParameterFilter {
                ("$Result$SkippedCustomReason" -match 'may be incomplete') -eq $note
            }
        }
    }

    Context 'name not read and list of privileged accounts incomplete' {
        It '<Verdict> with both reasons' -ForEach @(
            @{ Verdict = 'is skipped'; Finding = $false; Expected = $null }
            @{ Verdict = 'fails'; Finding = $true; Expected = $false }
        ) {
            $unnamed = Get-Row -Dn 'CN=X,OU=Servers,DC=contoso,DC=com'
            $unnamed.Attribute.Remove('sAMAccountName')
            $rows = @($unnamed)
            if ($Finding) { $rows += Get-Row }
            Use-Ad -Row $rows -Member @{
                'Domain Admins' = @('alice'); Administrators = @('CN=EA,DC=root,DC=com') }

            Test-MtAnssiAdDcResourceDelegation | Should -Be $Expected
            Should -Invoke @script:detail -ParameterFilter {
                "$Result$SkippedCustomReason" -match '1 of . objects with' -and
                "$Result$SkippedCustomReason" -match 'privileged accounts may be incomplete'
            }
        }
    }

    Context 'result text' {
        It 'names the identity and says the allowed accounts are not listed when it passes' {
            Use-Ad

            Test-MtAnssiAdDcResourceDelegation

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'None of the 2 domain controllers, nor a krbtgt account' -and
                $Result -match 'read by the pack as CONTOSO\\\\scanner'
            }
        }

        It 'lists the accounts with their type and the size of the descriptor, escaped' {
            Use-Ad -Row @(
                Get-Row
                Get-Row -Name 'RO1$' -Dn 'CN=RO1,OU=Domain Controllers,DC=contoso,DC=com'
                Get-Row -Name 'krbtgt_9' -Dn 'CN=krbtgt_9,CN=Users,DC=contoso,DC=com'
                Get-Row -Name 'APP1$' -Dn 'CN=APP1,OU=Servers,DC=contoso,DC=com'
            )

            Test-MtAnssiAdDcResourceDelegation

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '3 privileged accounts allow resource-based' -and
                $Result -match 'RO1\$ \| Read-only domain controller \| 8 \|' -and
                $Result -match 'DC1\$ \| Writable domain controller \| 8 \|' -and
                $Result -match 'krbtgt\\_9 \| krbtgt account \| 8 \|' -and
                $Result -notmatch 'APP1' -and
                $Result -match 'does not list the accounts'
            }
        }
    }

    Context 'data requested' {
        It 'reads the objects that have the attribute, the descriptor as bytes' {
            Use-Ad

            Test-MtAnssiAdDcResourceDelegation

            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                $Filter -eq "($script:attribute=*)" -and
                ($Attribute -join ',') -eq 'sAMAccountName' -and
                ($BinaryAttribute -join ',') -eq $script:attribute
            }
        }
    }

    Context 'List Object mode' {
        It 'is skipped when List Object mode is on and no finding exists' {
            Use-Ad -Configuration ([PSCustomObject]@{ DsHeuristics = '001' })

            Test-MtAnssiAdDcResourceDelegation | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'List Object mode is on'
            }
        }

        It 'fails with the note when List Object mode is on and a finding exists' {
            Use-Ad -Row @(Get-Row) -Configuration ([PSCustomObject]@{ DsHeuristics = '001' })

            Test-MtAnssiAdDcResourceDelegation | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'List Object mode is on'
            }
        }

        It 'includes List Object mode note even when Users were not returned' {
            Use-Ad -User $null -Row @(Get-Row) -Configuration (
                [PSCustomObject]@{ DsHeuristics = '001' })

            Test-MtAnssiAdDcResourceDelegation | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'List Object mode is on'
            }
        }

        It 'is skipped when Configuration was not returned and no finding exists' {
            Use-Ad -Configuration $null

            Test-MtAnssiAdDcResourceDelegation | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'did not return the configuration'
            }
        }

        It 'fails with the note when Configuration was not returned and a finding exists' {
            Use-Ad -Row @(Get-Row) -Configuration $null

            Test-MtAnssiAdDcResourceDelegation | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'did not return the configuration'
            }
        }

        It 'passes with the note when dSHeuristics is unset' {
            Use-Ad -Configuration ([PSCustomObject]@{ DsHeuristics = $null })

            Test-MtAnssiAdDcResourceDelegation | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'dSHeuristics returned no value'
            }
        }

        It 'fails with the note when dSHeuristics is unset and a finding exists' {
            Use-Ad -Row @(Get-Row) -Configuration ([PSCustomObject]@{ DsHeuristics = $null })

            Test-MtAnssiAdDcResourceDelegation | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'dSHeuristics returned no value'
            }
        }
    }

    Context 'test cannot run' {
        It 'is skipped when the domain controller entries were not returned' {
            $state = [PSCustomObject]@{
                Computers = @(Get-ComputerFixture); DomainControllers = $null
                ProtocolEvidence = $script:evidence
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { @() }

            Test-MtAnssiAdDcResourceDelegation | Should -BeNullOrEmpty
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 -Exactly
        }

        It 'is skipped, not thrown, when Maester returns no state' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { $null }

            Test-MtAnssiAdDcResourceDelegation | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'Computers, DomainControllers not returned'
            }
        }

        It 'is skipped when no domain controller account is found' {
            Use-Ad -Computer @(Get-ComputerFixture -Name 'PC1' -Uac 4096 -Group 515)

            Test-MtAnssiAdDcResourceDelegation | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'No domain controller computer account'
            }
        }

        It 'is skipped with the error when the read fails' {
            Use-Ad
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'Size limit.' }

            Test-MtAnssiAdDcResourceDelegation | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'Size limit\.' -and
                $SkippedCustomReason -match 'CONTOSO'
            }
        }
    }
}
