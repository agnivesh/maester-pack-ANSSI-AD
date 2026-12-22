BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPrivilegedFixture.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.008.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdDelegationToPrivilegedService {
        InModuleScope Maester { Test-MtAnssiAdDelegationToPrivilegedService }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }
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
            [AllowNull()] [object] $Uac = '512'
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
            [AllowEmptyString()] [string] $Domain = 'DC=contoso,DC=com'
        )
        [PSCustomObject]@{
            Name            = $Name
            DnsHostName     = $DnsHostName
            ServerReference = if ($Domain) { "CN=$Name,OU=Domain Controllers,$Domain" } else { '' }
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
            [object[]] $User = @(Get-FixtureObject -Name 'alice' -Rid '1100'),
            [hashtable] $Member = @{ 'Domain Admins' = @('alice') },
            [AllowNull()] [object] $Configuration = [PSCustomObject]@{ DsHeuristics = '000' },
            [object[]] $Entry = @(Get-EntryFixture)
        )
        Use-PrivilegedAd -User $User -Computer $Computer -Member $Member -Extra @{
            Configuration     = $Configuration
            DomainControllers = $Entry
        }
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith ({ $Row }.GetNewClosure())
    }
}

Describe 'Test-MtAnssiAdDelegationToPrivilegedService' {
    BeforeEach { Initialize-PrivilegedTest }

    Context 'verdict' {
        It 'passes when no account delegates to a domain controller or to krbtgt' {
            Use-Ad

            Test-MtAnssiAdDelegationToPrivilegedService | Should -Be $true
        }

        It 'passes when no account has constrained delegation' {
            Use-Ad -Row @()

            Test-MtAnssiAdDelegationToPrivilegedService | Should -Be $true
        }

        It 'is skipped when an account is returned without its delegation targets' {
            Use-Ad -Row @(Get-Row -Target $null)

            Test-MtAnssiAdDelegationToPrivilegedService | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match '1 of 1 accounts returned by the search for ' +
                'constrained delegation could not be assessed' -and
                $SkippedCustomReason -match 'read by the pack'
            }
        }

        It 'fails and counts an account returned without its delegation targets' {
            Use-Ad -Row @((Get-Row), (Get-Row -Name 'svc_x' -Target $null))

            Test-MtAnssiAdDelegationToPrivilegedService | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 of 2 accounts returned by the search for constrained ' +
                'delegation could not be assessed'
            }
        }

        It 'fails for delegation to <Label>' -ForEach @(
            @{ Label = 'a domain controller service'; Spn = 'ldap/dc1.contoso.com' }
            @{ Label = 'the short name of a domain controller'; Spn = 'cifs/DC1' }
            @{ Label = 'the krbtgt service'; Spn = 'krbtgt/CONTOSO.COM' }
        ) {
            Use-Ad -Row @(Get-Row -Target @($Spn))

            Test-MtAnssiAdDelegationToPrivilegedService | Should -Be $false
        }

        It 'fails for delegation to a read-only domain controller' {
            Use-Ad -Computer @((Get-ComputerFixture), (Get-ComputerFixture -Name 'RO1' `
                        -Uac 83890176 -Group 521)) -Row @(Get-Row -Target @('cifs/ro1.contoso.com'))

            Test-MtAnssiAdDelegationToPrivilegedService | Should -Be $false
        }

        It 'fails for <Label> too' -ForEach @(
            @{ Label = 'an account with protocol transition'; Uac = [string](512 + 0x1000000) }
            @{ Label = 'a disabled account'; Uac = '514' }
            @{ Label = 'an account whose flags were not read'; Uac = $null }
        ) {
            Use-Ad -Row @(Get-Row -Uac $Uac)

            Test-MtAnssiAdDelegationToPrivilegedService | Should -Be $false
        }
    }

    Context 'domain controller named by the GUID of its directory service object' {
        It 'fails for a target that is a service principal name of a domain controller: <Kind>' `
            -ForEach @(@{ Kind = 'ldap' }, @{ Kind = 'replication' }) {
            $spn = if ($Kind -eq 'ldap') { $script:guidSpn } else { $script:drsSpn }
            Use-Ad -Row @(Get-Row -Target @($spn))

            Test-MtAnssiAdDelegationToPrivilegedService | Should -Be $false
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

            Test-MtAnssiAdDelegationToPrivilegedService | Should -Be $false
        }

        It 'passes for a service on an unrelated host' {
            Use-Ad -Row @(Get-Row -Target @('cifs/alt2.contoso.com', 'cifs/ALTX'))

            Test-MtAnssiAdDelegationToPrivilegedService | Should -Be $true
        }
    }

    Context 'domain controller of another domain of the forest' {
        BeforeEach { $script:other = @((Get-EntryFixture), (Get-ForeignEntry)) }

        It 'fails for <Spn>, a service on a controller of another domain, and names its domain' `
            -ForEach @(
            @{ Spn = 'ldap/dc2.child.contoso.com' }
            @{ Spn = 'CIFS/DC2.CHILD.CONTOSO.COM:389/child.contoso.com' }
            @{ Spn = 'cifs/dc2.child.contoso.com.' }
            @{ Spn = 'cifs/DC2' }
        ) {
            Use-Ad -Entry $script:other -Row @(Get-Row -Target @($Spn))

            Test-MtAnssiAdDelegationToPrivilegedService | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'domain controller of another domain\\: child\.contoso\.com'
            }
        }

        It 'passes for a short name that is an ordinary computer of this domain' {
            $pc = Get-ComputerFixture -Name 'DC2' -Uac 4096 -Group 515
            Use-Ad -Computer @((Get-ComputerFixture), $pc) -Entry $script:other `
                -Row @(Get-Row -Target @('cifs/dc2'))

            Test-MtAnssiAdDelegationToPrivilegedService | Should -Be $true
        }

        It 'still fails for the full name when an ordinary computer has the short name' {
            $pc = Get-ComputerFixture -Name 'DC2' -Uac 4096 -Group 515
            Use-Ad -Computer @((Get-ComputerFixture), $pc) -Entry $script:other `
                -Row @(Get-Row -Target @('cifs/dc2.child.contoso.com'))

            Test-MtAnssiAdDelegationToPrivilegedService | Should -Be $false
        }

        It 'passes for an ordinary server of the other domain' {
            Use-Ad -Entry $script:other -Row @(Get-Row -Target @('cifs/srv1.child.contoso.com'))

            Test-MtAnssiAdDelegationToPrivilegedService | Should -Be $true
        }

        It 'says in the pass text what was considered and what was not' {
            Use-Ad -Entry $script:other

            Test-MtAnssiAdDelegationToPrivilegedService | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'by host name only those of other domains \(1\)' -and
                $Result -match 'Accounts of other domains are not read: run the pack there'
            }
        }

        It 'keeps the text of a single domain forest' {
            Use-Ad

            Test-MtAnssiAdDelegationToPrivilegedService | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter { $Result -notmatch 'other domains' }
        }

        It 'fails for a controller of this domain whose computer account was not returned' {
            $entry = Get-EntryFixture -Name 'DC3'
            Use-Ad -Entry @((Get-EntryFixture), $entry) `
                -Row @(Get-Row -Target @('ldap/dc3.contoso.com'))

            Test-MtAnssiAdDelegationToPrivilegedService | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'computer account not returned'
            }
        }
    }

    Context 'domain controller entry that cannot be matched' {
        It '<Verb> when <Why>' -ForEach @(
            @{ Verb = 'is skipped'; Why = 'an account has a delegation'; Expected = $null
                Target = 'cifs/app1.contoso.com' }
            @{ Verb = 'passes'; Why = 'no account has a delegation'; Expected = $true
                Target = $null }
        ) {
            $rows = @(if ($Target) { Get-Row -Target $Target })
            Use-Ad -Row $rows -Entry @((Get-EntryFixture), (Get-ForeignEntry -DnsHostName ''))

            Test-MtAnssiAdDelegationToPrivilegedService | Should -Be $Expected
            if ($Target) {
                Should -Invoke @script:detail -ParameterFilter {
                    $SkippedCustomReason -match '1 domain controller entries have no host name' -and
                    $SkippedCustomReason -match 'by its full host name'
                }
            }
        }

        It 'fails and gives the count when a finding exists' {
            Use-Ad -Row @(Get-Row) -Entry @((Get-EntryFixture), (Get-ForeignEntry -DnsHostName ''))

            Test-MtAnssiAdDelegationToPrivilegedService | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 domain controller entries have no host name'
            }
        }
    }

    Context 'target that names a controller by a GUID that no known controller holds' {
        It '<Verb> when <Why>' -ForEach @(
            @{ Verb = 'is skipped'; Why = 'the forest has other domains'; Other = $true
                Expected = $null }
            @{ Verb = 'passes'; Why = 'the forest has one domain'; Other = $false
                Expected = $true }
        ) {
            $unknown = 'ldap/11111111-2222-3333-4444-555555555555._msdcs.contoso.com'
            $entries = @(Get-EntryFixture)
            if ($Other) { $entries += Get-ForeignEntry }
            Use-Ad -Entry $entries -Row @(Get-Row -Target @($unknown))

            Test-MtAnssiAdDelegationToPrivilegedService | Should -Be $Expected
            if ($Other) {
                Should -Invoke @script:detail -ParameterFilter {
                    $SkippedCustomReason -match '1 targets name a domain controller by GUID'
                }
            }
        }
    }

    Context 'target in GUID form that a controller of this domain holds' {
        It 'fails without the GUID gap for <Spn>, a name of a controller of this domain' `
            -ForEach @(
            @{ Spn = 'ldap/7A1F3C2E-0B4D-4E5F-9A8B-1C2D3E4F5A6B._msdcs.contoso.com.' }
            @{ Spn = 'E3514235-4B06-11D1-AB04-00C04FC2DCD2/7a1f3c2e-0b4d-4e5f-9a8b-1c2d3e4f5a6b' }
        ) {
            Use-Ad -Entry @((Get-EntryFixture), (Get-ForeignEntry)) -Row @(Get-Row -Target @($Spn))

            Test-MtAnssiAdDelegationToPrivilegedService | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter { $Result -notmatch 'by GUID' }
        }
    }

    Context 'service of a privileged account' {
        It 'fails for a service principal name of a privileged user, whatever its case' {
            $user = Get-FixtureObject -Name 'alice' -Rid '1100' -Extra @{
                ServicePrincipalName = [string[]]@('MSSQLSvc/sql1.contoso.com:1433') }
            Use-Ad -User @($user) -Row @(
                Get-Row -Target @('mssqlsvc/SQL1.contoso.com:1433', 'cifs/app1'))

            Test-MtAnssiAdDelegationToPrivilegedService | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '\| mssqlsvc/SQL1\.contoso\.com\\:1433 \|'
            }
        }

        It 'fails for any service on a name in a HOST/ name of a privileged computer' {
            $server = Get-ComputerFixture -Name 'SRV1' -Uac 4096 -Group 515
            $server.ServicePrincipalName = [string[]]@('HOST/srv1.contoso.com', 'HOST/SRV1')
            Use-Ad -Computer @((Get-ComputerFixture), $server) -Row @(
                Get-Row -Target @('cifs/srv1.contoso.com')) -Member @{
                'Domain Admins' = @('alice', $server.DistinguishedName) }

            Test-MtAnssiAdDelegationToPrivilegedService | Should -Be $false
        }

        It 'fails for <Spn>, a name of a privileged computer without HOST/ names' -ForEach @(
            @{ Spn = 'cifs/srv1.contoso.com' }, @{ Spn = 'cifs/SRV1' }
        ) {
            $server = Get-ComputerFixture -Name 'SRV1' -Uac 4096 -Group 515
            $server.ServicePrincipalName = [string[]]@()
            Use-Ad -Computer @((Get-ComputerFixture), $server) -Row @(
                Get-Row -Target @($Spn)) -Member @{
                'Domain Admins' = @('alice', $server.DistinguishedName) }

            Test-MtAnssiAdDelegationToPrivilegedService | Should -Be $false
        }

        It 'states the limit when Schema Admins was taken as empty' {
            Use-Ad -Member @{ 'Domain Admins' = @('alice'); 'Schema Admins' = $null }

            Test-MtAnssiAdDelegationToPrivilegedService | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter { $Result -match 'taken as empty' }
        }

        It 'passes for another service on the server where a privileged user runs one' {
            $user = Get-FixtureObject -Name 'alice' -Rid '1100' -Extra @{
                ServicePrincipalName = [string[]]@('MSSQLSvc/sql1.contoso.com:1433') }
            Use-Ad -User @($user) -Row @(Get-Row -Target @('cifs/sql1.contoso.com'))

            Test-MtAnssiAdDelegationToPrivilegedService | Should -Be $true
        }

        It 'passes for a service principal name of a user that is not privileged' {
            $user = Get-FixtureObject -Name 'bob' -Rid '1101' -Extra @{
                ServicePrincipalName = [string[]]@('http/web1') }
            Use-Ad -User @((Get-FixtureObject -Name 'alice' -Rid '1100'), $user) `
                -Row @(Get-Row -Target @('http/web1'))

            Test-MtAnssiAdDelegationToPrivilegedService | Should -Be $true
        }
    }

    Context 'list of privileged accounts incomplete or missing' {
        BeforeEach {
            $script:incomplete = @{
                'Domain Admins' = @('alice'); Administrators = @('CN=EA,CN=Users,DC=root,DC=com')
            }
        }

        It 'is skipped when an account delegates to a service that may be privileged' {
            Use-Ad -Member $script:incomplete

            Test-MtAnssiAdDelegationToPrivilegedService | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'privileged accounts may be incomplete' -and
                $SkippedCustomReason -match 'read by the pack as CONTOSO\\\\scanner'
            }
        }

        It 'passes when no account has constrained delegation' {
            Use-Ad -Member $script:incomplete -Row @()

            Test-MtAnssiAdDelegationToPrivilegedService | Should -Be $true
        }

        It 'fails with the note for delegation to a domain controller' {
            Use-Ad -Member $script:incomplete -Row @(Get-Row)

            Test-MtAnssiAdDelegationToPrivilegedService | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'privileged accounts may be incomplete'
            }
        }

        It '<Verdict> with both reasons when targets were not returned either' -ForEach @(
            @{ Verdict = 'is skipped'; Target = 'cifs/app1'; Expected = $null }
            @{ Verdict = 'fails'; Target = 'cifs/dc1.contoso.com'; Expected = $false }
        ) {
            Use-Ad -Member $script:incomplete -Row @(
                (Get-Row -Target @($Target)), (Get-Row -Name 'svc_x' -Target $null))

            Test-MtAnssiAdDelegationToPrivilegedService | Should -Be $Expected
            Should -Invoke @script:detail -ParameterFilter {
                "$Result$SkippedCustomReason" -match '1 of 2 accounts returned by the search' -and
                "$Result$SkippedCustomReason" -match 'privileged accounts may be incomplete'
            }
        }

        It '<Verdict> with the reason when the users were not returned: <Target>' -ForEach @(
            @{ Verdict = 'is skipped'; Target = 'cifs/app1'; Expected = $null }
            @{ Verdict = 'fails'; Target = 'cifs/dc1.contoso.com'; Expected = $false }
        ) {
            Use-Ad -User $null -Row @(Get-Row -Target @($Target))

            Test-MtAnssiAdDelegationToPrivilegedService | Should -Be $Expected
            Should -Invoke @script:detail -ParameterFilter {
                "$Result$SkippedCustomReason" -match 'Users not returned'
            }
        }
    }

    Context 'result text' {
        It 'names the identity when it passes' {
            Use-Ad

            Test-MtAnssiAdDelegationToPrivilegedService

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'No accounts have constrained delegation to a domain controller' -and
                $Result -match 'read by the pack as CONTOSO\\\\scanner'
            }
        }

        It 'lists the accounts with their state, protocol transition and targets, escaped' {
            Use-Ad -Row @(
                Get-Row -Name 'svc_*a' -Target @('cifs/app1', 'ldap/DC1', 'krbtgt/X') -Uac '514'
                Get-Row -Name 'svc_b' -Uac ([string](512 + 0x1000000))
            )

            Test-MtAnssiAdDelegationToPrivilegedService

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '\*\*2 account\(s\) found\*\* with constrained delegation' -and
                $Result -match 'svc\\_\\\*a \| User \| False \| False \| ldap/DC1, krbtgt/X \|' -and
                $Result -match 'svc\\_b \| User \| True \| True \| cifs/dc1\.contoso\.com \|'
            }
        }
    }

    Context 'data requested' {
        It 'reads only the accounts with constrained delegation' {
            Use-Ad

            Test-MtAnssiAdDelegationToPrivilegedService

            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                $Filter -eq '(msDS-AllowedToDelegateTo=*)' -and ($Attribute -join ',') -eq
                'sAMAccountName,objectClass,userAccountControl,msDS-AllowedToDelegateTo'
            }
        }
    }

    Context 'List Object mode' {
        It 'is skipped when List Object mode is on and no privileged delegation is found' {
            Use-Ad -Configuration ([PSCustomObject]@{ DsHeuristics = '001' })

            Test-MtAnssiAdDelegationToPrivilegedService | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'List Object mode is enabled'
            }
        }

        It 'fails with the note when List Object mode is on and a finding exists' {
            Use-Ad -Row @(Get-Row) -Configuration ([PSCustomObject]@{ DsHeuristics = '001' })

            Test-MtAnssiAdDelegationToPrivilegedService | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'List Object mode is enabled'
            }
        }

        It 'includes List Object mode note even when Users were not returned' {
            Use-Ad -User $null -Row @(Get-Row) -Configuration (
                [PSCustomObject]@{ DsHeuristics = '001' })

            Test-MtAnssiAdDelegationToPrivilegedService | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'List Object mode is enabled'
            }
        }

        It 'is skipped when Configuration was not returned and no finding exists' {
            Use-Ad -Configuration $null

            Test-MtAnssiAdDelegationToPrivilegedService | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'did not return the Configuration partition'
            }
        }

        It 'passes without a List Object note when dSHeuristics is unset' {
            Use-Ad -Configuration ([PSCustomObject]@{ DsHeuristics = $null })

            Test-MtAnssiAdDelegationToPrivilegedService | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter {
                $Result -notmatch 'List Object mode'
            }
        }
    }

    Context 'test cannot run' {
        It 'is skipped with the reason when Maester returned no state' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { $null }
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { @() }

            Test-MtAnssiAdDelegationToPrivilegedService | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'Computers, DomainControllers not returned'
            }
        }

        It 'is skipped when the computers were not returned' {
            Use-Ad -Computer $null

            Test-MtAnssiAdDelegationToPrivilegedService | Should -BeNullOrEmpty
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 -Exactly
        }

        It 'is skipped when no domain controller account is found' {
            Use-Ad -Computer @(Get-ComputerFixture -Name 'PC1' -Uac 4096 -Group 515)

            Test-MtAnssiAdDelegationToPrivilegedService | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'No domain controller computer account'
            }
        }

        It 'is skipped with the error when the read fails' {
            Use-Ad
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'Unwilling.' }

            Test-MtAnssiAdDelegationToPrivilegedService | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'Unwilling\.' -and $SkippedCustomReason -match 'CONTOSO'
            }
        }
    }
}
