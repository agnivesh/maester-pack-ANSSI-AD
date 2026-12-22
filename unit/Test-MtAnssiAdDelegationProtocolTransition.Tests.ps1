BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.010.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdDelegationProtocolTransition {
        InModuleScope Maester { Test-MtAnssiAdDelegationProtocolTransition }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }
    $script:transition = [string](512 + 0x1000000)
    $script:guidSpn = 'ldap/7a1f3c2e-0b4d-4e5f-9a8b-1c2d3e4f5a6b._msdcs.contoso.com'
    $script:drsSpn = 'E3514235-4B06-11D1-AB04-00C04FC2DCD2/' +
    '7a1f3c2e-0b4d-4e5f-9a8b-1c2d3e4f5a6b/contoso.com'
    $script:evidence = [PSCustomObject]@{
        ResolvedServer       = 'dc1.contoso.com'
        TlsMode              = 'Ldaps'
        SkipCertificateCheck = $false
        DefaultNamingContext = 'DC=contoso,DC=com'
    }

    function Get-ComputerFixture {
        param([string] $Name = 'DC1', [int] $Uac = 532480, [int] $Group = 516)
        [PSCustomObject]@{
            DistinguishedName  = "CN=$Name,OU=Domain Controllers,DC=contoso,DC=com"
            Name               = $Name
            DnsHostName        = "$($Name.ToLowerInvariant()).contoso.com"
            UserAccountControl = $Uac
            PrimaryGroupId     = $Group
            ServicePrincipalName = [string[]]@(
                "ldap/$($Name.ToLowerInvariant()).contoso.com", $script:guidSpn, $script:drsSpn,
                'HOST/alt.contoso.com', 'HOST/ALT')
        }
    }

    function Get-Row {
        param(
            [string] $Name = 'svc_app',
            [AllowNull()] [string[]] $Target = @('cifs/dc1.contoso.com'),
            [AllowNull()] [object] $Uac = $script:transition
        )
        $values = @{
            sAMAccountName             = @($Name)
            objectClass                = @('top', 'person', 'organizationalPerson', 'user')
        }
        if ($null -ne $Target) { $values['msDS-AllowedToDelegateTo'] = $Target }
        if ($null -ne $Uac) { $values['userAccountControl'] = @([string]$Uac) }
        [PSCustomObject]@{
            DistinguishedName = "CN=$Name,OU=Apps,DC=contoso,DC=com"
            Attribute         = $values
        }
    }

    function Get-EntryFixture {
        param(
            [string] $Name = 'DC1',
            [AllowEmptyString()] [string] $DnsHostName = "$($Name.ToLowerInvariant()).contoso.com",
            [string] $Domain = 'DC=contoso,DC=com'
        )
        [PSCustomObject]@{
            Name            = $Name
            DnsHostName     = $DnsHostName
            ServerReference = "CN=$Name,OU=Domain Controllers,$Domain"
            IsReadOnly      = $false
        }
    }

    function Get-ForeignEntry {
        param(
            [string] $Name = 'DC2',
            [AllowEmptyString()] [string] $DnsHostName = 'dc2.child.contoso.com'
        )
        Get-EntryFixture -Name $Name -DnsHostName $DnsHostName -Domain 'DC=child,DC=contoso,DC=com'
    }

    function Use-Ad {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', 'Row',
            Justification = 'The mock uses it through GetNewClosure; the analyzer misses that.')]
        param(
            [AllowNull()] [object[]] $Computer = @(Get-ComputerFixture),
            [AllowNull()] [object[]] $Row = @(Get-Row -Target @('cifs/app1.contoso.com')),
            [string] $DsHeuristics = '0',
            [object[]] $Entry = @(Get-EntryFixture),
            [switch] $NoConfiguration
        )
        $state = [PSCustomObject]@{
            Configuration     = if (-not $NoConfiguration) {
                [PSCustomObject]@{ DsHeuristics = $DsHeuristics } }
            Computers         = $Computer
            DomainControllers = $Entry
            ProtocolEvidence  = $script:evidence
        }
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith ({ $Row }.GetNewClosure())
    }
}

Describe 'Test-MtAnssiAdDelegationProtocolTransition' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = $null } }
        Mock Get-MtAnssiAdCurrentIdentity -ModuleName Maester -MockWith { 'CONTOSO\scanner' }
    }

    Context 'domain controller of another domain of the forest' {
        BeforeEach { $script:other = @((Get-EntryFixture), (Get-ForeignEntry)) }

        It 'fails for protocol transition to <Spn> and names the domain of the controller' `
            -ForEach @(
            @{ Spn = 'ldap/dc2.child.contoso.com' }
            @{ Spn = 'CIFS/DC2.CHILD.CONTOSO.COM:389' }
            @{ Spn = 'cifs/DC2' }
        ) {
            Use-Ad -Entry $script:other -Row @(Get-Row -Target @($Spn))

            Test-MtAnssiAdDelegationProtocolTransition | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'domain controller of another domain\\: child\.contoso\.com'
            }
        }

        It 'passes for a short name that is an ordinary computer of this domain' {
            $pc = Get-ComputerFixture -Name 'DC2' -Uac 4096 -Group 515
            Use-Ad -Computer @((Get-ComputerFixture), $pc) -Entry $script:other `
                -Row @(Get-Row -Target @('cifs/dc2'))

            Test-MtAnssiAdDelegationProtocolTransition | Should -Be $true
        }

        It 'says in the pass text what was considered and what was not' {
            Use-Ad -Entry $script:other

            Test-MtAnssiAdDelegationProtocolTransition | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'by host name only those of other domains \(1\)' -and
                $Result -match 'Accounts of other domains are not read: run the pack there'
            }
        }
    }

    Context 'domain controller entry that cannot be matched' {
        It 'fails and gives the count beside the finding' {
            Use-Ad -Row @(Get-Row -Target @('cifs/dc1.contoso.com')) `
                -Entry @((Get-EntryFixture), (Get-ForeignEntry -DnsHostName ''))

            Test-MtAnssiAdDelegationProtocolTransition | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 domain controller entries have no host name' -and
                $Result -match '\| cifs/dc1\.contoso\.com \|'
            }
        }

        It '<Verb> when <Why>' -ForEach @(
            @{ Verb = 'is skipped'; Why = 'an account has a delegation'; Expected = $null
                Target = 'cifs/app1.contoso.com' }
            @{ Verb = 'passes'; Why = 'no account has a delegation'; Expected = $true
                Target = $null }
        ) {
            $rows = @(if ($Target) { Get-Row -Target $Target })
            Use-Ad -Row $rows -Entry @((Get-EntryFixture), (Get-ForeignEntry -DnsHostName ''))

            Test-MtAnssiAdDelegationProtocolTransition | Should -Be $Expected
            if ($Target) {
                Should -Invoke @script:detail -ParameterFilter {
                    $SkippedCustomReason -match '1 domain controller entries have no host name'
                }
            }
        }
    }

    Context 'accounts that cannot have protocol transition' {
        It 'passes with <Why>, since no account that may have protocol transition is affected' `
            -ForEach @(
            @{ Why = 'an entry without a host name'; Target = 'cifs/app1.contoso.com'
                NoHost = $true }
            @{ Why = 'a target in GUID form no known controller holds'
                Target = 'ldap/11111111-2222-3333-4444-555555555555._msdcs.contoso.com'
                NoHost = $false }
        ) {
            $other = if ($NoHost) { Get-ForeignEntry -DnsHostName '' } else { Get-ForeignEntry }
            Use-Ad -Entry @((Get-EntryFixture), $other) -Row @(
                Get-Row -Target @($Target) -Uac '512')

            Test-MtAnssiAdDelegationProtocolTransition | Should -Be $true
        }

        It 'is skipped when the flags of the account were not read' {
            Use-Ad -Entry @((Get-EntryFixture), (Get-ForeignEntry -DnsHostName '')) `
                -Row @(Get-Row -Target @('cifs/app1.contoso.com') -Uac $null)

            Test-MtAnssiAdDelegationProtocolTransition | Should -BeNullOrEmpty
        }
    }

    Context 'List Object mode' {
        It '<Verb> when the mode is on, and says why' -ForEach @(
            @{ Verb = 'is skipped'; Target = 'cifs/app1.contoso.com'; Expected = $null }
            @{ Verb = 'fails'; Target = 'ldap/dc1.contoso.com'; Expected = $false }
        ) {
            Use-Ad -Row @(Get-Row -Target $Target) -DsHeuristics '001'

            Test-MtAnssiAdDelegationProtocolTransition | Should -Be $Expected
            Should -Invoke @detail -ParameterFilter {
                "$Result$SkippedCustomReason" -match 'List Object mode is enabled'
            }
        }

        It 'is skipped when Maester did not return the configuration' {
            Use-Ad -NoConfiguration

            Test-MtAnssiAdDelegationProtocolTransition | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'Maester did not return the Configuration partition'
            }
        }

        It 'passes without a List Object note when dSHeuristics returned no value' {
            Use-Ad -DsHeuristics ''

            Test-MtAnssiAdDelegationProtocolTransition | Should -Be $true
            Should -Invoke @detail -ParameterFilter { $Result -notmatch 'List Object mode' }
        }

        It 'reads the mode, and does not mention it when it is off' {
            Use-Ad

            Test-MtAnssiAdDelegationProtocolTransition | Should -Be $true
            Should -Invoke @detail -ParameterFilter {
                $Result -notmatch 'dSHeuristics' -and
                $Result -match 'contents the identity may not list go unnoticed' }
            Should -Invoke Get-MtADDomainState -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter { $Categories -contains 'Configuration' }
        }
    }

    Context 'verdict' {
        It 'passes when no account delegates to a domain controller or to krbtgt' {
            Use-Ad

            Test-MtAnssiAdDelegationProtocolTransition | Should -Be $true
        }

        It 'passes for delegation to a domain controller without protocol transition' {
            Use-Ad -Row @(Get-Row -Uac '512')

            Test-MtAnssiAdDelegationProtocolTransition | Should -Be $true
        }

        It 'fails for protocol transition to <Label>' -ForEach @(
            @{ Label = 'a domain controller service'; Spn = 'ldap/dc1.contoso.com' }
            @{ Label = 'the krbtgt service'; Spn = 'krbtgt/CONTOSO.COM' }
        ) {
            Use-Ad -Row @(Get-Row -Target @($Spn))

            Test-MtAnssiAdDelegationProtocolTransition | Should -Be $false
        }

        It 'fails for a disabled account' {
            Use-Ad -Row @(Get-Row -Uac ([string](514 + 0x1000000)))

            Test-MtAnssiAdDelegationProtocolTransition | Should -Be $false
        }

        It 'is skipped when an account is returned without its delegation targets' {
            Use-Ad -Row @(Get-Row -Target $null)

            Test-MtAnssiAdDelegationProtocolTransition | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match '1 of 1 accounts returned by the search for ' +
                'constrained delegation could not be assessed' -and
                $SkippedCustomReason -notmatch 'userAccountControl'
            }
        }

        It 'fails and counts an account returned without its delegation targets' {
            Use-Ad -Row @((Get-Row), (Get-Row -Name 'svc_x' -Target $null))

            Test-MtAnssiAdDelegationProtocolTransition | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 of 2 accounts returned by the search for constrained ' +
                'delegation could not be assessed'
            }
        }

        It 'passes beside an account without targets that has no protocol transition' {
            Use-Ad -Row @(Get-Row -Target $null -Uac '512')

            Test-MtAnssiAdDelegationProtocolTransition | Should -Be $true
        }

        It 'is skipped for an account without targets whose flags are <Uac>, so not read' `
            -ForEach @(@{ Uac = $null }, @{ Uac = '0' }, @{ Uac = '-1' }) {
            Use-Ad -Row @(
                Get-Row -Target $null -Uac $Uac
                Get-Row -Name 'svc_x' -Target $null -Uac '512'
            )

            Test-MtAnssiAdDelegationProtocolTransition | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match '1 of 2 accounts returned by the search'
            }
        }

        It 'fails beside an account whose flags were not read' {
            Use-Ad -Row @((Get-Row), (Get-Row -Name 'svc_x' -Uac $null))

            Test-MtAnssiAdDelegationProtocolTransition | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 of 2 accounts with constrained delegation to a domain ' +
                'controller or to krbtgt could not be assessed'
            }
        }
    }

    Context 'domain controller named by the GUID of its directory service object' {
        It 'fails for a target that is a service principal name of a domain controller: <Kind>' `
            -ForEach @(@{ Kind = 'ldap' }, @{ Kind = 'replication' }) {
            $spn = if ($Kind -eq 'ldap') { $script:guidSpn } else { $script:drsSpn }
            Use-Ad -Row @(Get-Row -Target @($spn))

            Test-MtAnssiAdDelegationProtocolTransition | Should -Be $false
        }
    }

    Context 'domain controller named by an alternate name of its account' {
        It 'fails for <Spn>, a service on a host named by a SPN of a domain controller' `
            -ForEach @(
            @{ Spn = 'cifs/alt.contoso.com' }
            @{ Spn = 'ldap/alt.contoso.com' }
            @{ Spn = 'cifs/ALT' }
            @{ Spn = 'http/Alt.Contoso.Com:8080' }
            @{ Spn = 'cifs/alt.contoso.com.' }
        ) {
            Use-Ad -Row @(Get-Row -Target @($Spn))

            Test-MtAnssiAdDelegationProtocolTransition | Should -Be $false
        }

        It 'passes for a service on an unrelated host' {
            Use-Ad -Row @(Get-Row -Target @('cifs/alt2.contoso.com', 'cifs/ALTX'))

            Test-MtAnssiAdDelegationProtocolTransition | Should -Be $true
        }
    }

    Context 'result text' {
        It 'lists only the accounts with protocol transition, escaped' {
            Use-Ad -Row @((Get-Row -Name 'svc_*a'), (Get-Row -Name 'svc_b' -Uac '512'))

            Test-MtAnssiAdDelegationProtocolTransition

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 accounts have constrained delegation with protocol' -and
                $Result -match 'svc\\_\\\*a \| User \| True \| True \|' -and
                $Result -match 'True \| cifs/dc1\.contoso\.com \|' -and
                $Result -notmatch 'svc\\_b' -and
                $Result -match 'read by the pack as CONTOSO\\\\scanner'
            }
        }
    }

    Context 'test cannot run' {
        It 'is skipped when the computers were not returned' {
            Use-Ad -Computer $null

            Test-MtAnssiAdDelegationProtocolTransition | Should -BeNullOrEmpty
        }

        It 'is skipped with the error when the read fails' {
            Use-Ad
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'Unwilling.' }

            Test-MtAnssiAdDelegationProtocolTransition | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'Unwilling\.'
            }
        }

        It 'is skipped when no finding is made but the flags of an account were not read' {
            Use-Ad -Row @(Get-Row -Uac $null)

            Test-MtAnssiAdDelegationProtocolTransition | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match '1 of 1 accounts' -and
                $SkippedCustomReason -match 'read by the pack'
            }
        }
    }
}
