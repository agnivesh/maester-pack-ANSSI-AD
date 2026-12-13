BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.065.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdRodcNeverRevealList {
        InModuleScope Maester { Test-MtAnssiAdRodcNeverRevealList }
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
    $script:groupSpec = [ordered]@{
        'Administrators'                         = 'S-1-5-32-544'
        'Server Operators'                       = 'S-1-5-32-549'
        'Account Operators'                      = 'S-1-5-32-548'
        'Backup Operators'                       = 'S-1-5-32-551'
        'Denied RODC Password Replication Group' = 'S-1-5-21-1-2-3-572'
        'Domain Users'                           = 'S-1-5-21-1-2-3-513'
    }

    function Get-GroupDn {
        param([string] $Name)
        $container = if ($script:groupSpec[$Name] -like 'S-1-5-32-*') { 'Builtin' } else { 'Users' }
        "CN=$Name,CN=$container,DC=contoso,DC=com"
    }

    # The groups as Maester collects them; Sid has a Value, like a SecurityIdentifier.
    function Get-GroupFixture {
        param([string[]] $Leave = @())
        foreach ($name in $script:groupSpec.Keys) {
            if ($Leave -contains $name) { continue }
            [PSCustomObject]@{
                DistinguishedName = Get-GroupDn $name
                Name              = $name
                Sid               = [PSCustomObject]@{ Value = $script:groupSpec[$name] }
            }
        }
    }

    function Get-ComputerFixture {
        param([string] $Name = 'RO1', [int] $Uac = 83890176, [int] $Group = 521)
        [PSCustomObject]@{
            DistinguishedName  = "CN=$Name,OU=Domain Controllers,DC=contoso,DC=com"
            Name               = $Name
            UserAccountControl = $Uac
            PrimaryGroupId     = $Group
        }
    }

    $script:required = @('Administrators', 'Server Operators', 'Account Operators',
        'Backup Operators', 'Denied RODC Password Replication Group')

    # The RODC row of the pack's own search; $null for List leaves the attribute out.
    function Get-Row {
        param([string] $Name = 'RO1', [AllowNull()] [string[]] $List = $script:required)
        $values = @{}
        if ($null -ne $List) {
            $values['msDS-NeverRevealGroup'] = @($List | ForEach-Object { Get-GroupDn $_ })
        }
        [PSCustomObject]@{
            DistinguishedName = "CN=$Name,OU=Domain Controllers,DC=contoso,DC=com"
            Attribute         = $values
        }
    }

    function Use-Ad {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', 'Row',
            Justification = 'The mock uses it through GetNewClosure; the analyzer misses that.')]
        param(
            [AllowNull()] [object[]] $Computer = @(
                (Get-ComputerFixture -Name 'DC1' -Uac 532480 -Group 516), (Get-ComputerFixture)),
            [AllowNull()] [object[]] $Group = @(Get-GroupFixture),
            [AllowNull()] [object[]] $Row = @(Get-Row),
            [AllowNull()] [object] $DomainSid = [PSCustomObject]@{ Value = 'S-1-5-21-1-2-3' },
            [object[]] $Entry = @(
                [PSCustomObject]@{ ServerReference = 'CN=x'; IsReadOnly = $false }),
            [AllowNull()] [object] $Heuristics = '000',
            [switch] $NoConfiguration
        )
        $state = [PSCustomObject]@{
            Domain            = [PSCustomObject]@{ DomainSID = $DomainSid }
            Computers         = $Computer
            Groups            = $Group
            DomainControllers = $Entry
            Configuration     = if (-not $NoConfiguration) {
                [PSCustomObject]@{ DsHeuristics = $Heuristics } }
            ProtocolEvidence  = $script:evidence
        }
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith ({ $Row }.GetNewClosure())
    }
}

Describe 'Test-MtAnssiAdRodcNeverRevealList' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = $null } }
        Mock Get-MtAnssiAdCurrentIdentity -ModuleName Maester -MockWith { 'CONTOSO\scanner' }
    }

    Context 'verdict' {
        It 'passes when every RODC lists the five groups' {
            Use-Ad

            Test-MtAnssiAdRodcNeverRevealList | Should -Be $true
        }

        It 'passes with other groups in the list too' {
            Use-Ad -Row @(Get-Row -List ($script:required + 'Domain Users'))

            Test-MtAnssiAdRodcNeverRevealList | Should -Be $true
        }

        It 'fails when an RODC misses <Missing>' -ForEach @(
            @{ Missing = 'Administrators' }, @{ Missing = 'Server Operators' }
            @{ Missing = 'Account Operators' }, @{ Missing = 'Backup Operators' }
            @{ Missing = 'Denied RODC Password Replication Group' }
        ) {
            Use-Ad -Row @(Get-Row -List @($script:required | Where-Object { $_ -ne $Missing }))

            Test-MtAnssiAdRodcNeverRevealList | Should -Be $false
        }

        It 'fails when the list of an RODC is empty' {
            Use-Ad -Row @(Get-Row -List $null)

            Test-MtAnssiAdRodcNeverRevealList | Should -Be $false
        }

        It 'compares distinguished names without regard to case' {
            $row = Get-Row
            $row.Attribute['msDS-NeverRevealGroup'] = @(
                $row.Attribute['msDS-NeverRevealGroup'] | ForEach-Object { $_.ToLowerInvariant() })
            Use-Ad -Row @($row)

            Test-MtAnssiAdRodcNeverRevealList | Should -Be $true
        }

        It 'searches and passes, stating the limit, when neither source finds an RODC' {
            Use-Ad -Computer @(Get-ComputerFixture -Name 'DC1' -Uac 532480 -Group 516) -Row @()

            Test-MtAnssiAdRodcNeverRevealList | Should -Be $true
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'no read-only domain controller' -and
                $Result -match 'neither Maester nor the pack can read would go unnoticed' -and
                $Result -match 'read by the pack as CONTOSO\\\\scanner'
            }
        }

        It '<Verdict> for an RODC that only the pack found, <Label>' -ForEach @(
            @{ Verdict = 'passes'; Label = 'alone'; Known = $false; Bad = $false }
            @{ Verdict = 'fails'; Label = 'alone'; Known = $false; Bad = $true }
            @{ Verdict = 'passes'; Label = 'beside another'; Known = $true; Bad = $false }
            @{ Verdict = 'fails'; Label = 'beside another'; Known = $true; Bad = $true }
        ) {
            $computers = @(Get-ComputerFixture -Name 'DC1' -Uac 532480 -Group 516)
            $rows = @(if ($Bad) { Get-Row -Name 'RO_2' -List @('Administrators') }
                else { Get-Row -Name 'RO_2' })
            $rows[0].Attribute['sAMAccountName'] = @('RO_2$')
            if ($Known) { $computers += Get-ComputerFixture; $rows += Get-Row }
            $total = 1 + [int]$Known
            Use-Ad -Computer $computers -Row $rows

            Test-MtAnssiAdRodcNeverRevealList | Should -Be (-not $Bad)
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match "\b$total read-only domain controllers (hold|do not)" -and
                $Result -match ("Only the pack's own search, not Maester, found 1 read-only " +
                    'domain controllers: RO\\_2') -and
                $Result -notmatch 'Only Maester'
            }
        }

        It 'does not pass, and names the source, when only Maester found one of two RODCs' {
            $computers = @((Get-ComputerFixture), (Get-ComputerFixture -Name 'RO2'))
            Use-Ad -Computer $computers -Row @(Get-Row)

            Test-MtAnssiAdRodcNeverRevealList | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match '1 of 2 read-only domain controllers could not' -and
                $SkippedCustomReason -match ("Only Maester, not the pack's own search, found 1 " +
                    'read-only domain controllers: RO2\.') -and
                $SkippedCustomReason -notmatch 'Only the pack'
            }
        }

        It 'does not pass when only the sites show a domain controller, which may be an RODC' {
            Use-Ad -Computer @(Get-ComputerFixture -Name 'DC1' -Uac 532480 -Group 516) -Row @() `
                -Entry @([PSCustomObject]@{
                    # Maester reads IsReadOnly from the hidden account, so it stays false.
                    ServerReference = 'CN=RO_9,OU=Domain Controllers,DC=contoso,DC=com'
                    IsReadOnly      = $false
                })

            Test-MtAnssiAdRodcNeverRevealList | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match '1 of 1 read-only domain controllers could not' -and
                $SkippedCustomReason -match ('The sites show 1 domain controllers whose account ' +
                    'was not returned, or only without its flags, and that may be read-only') -and
                $SkippedCustomReason -match 'CN=RO\\_9'
            }
        }

        It 'does not pass when the flags of a domain controller were not read' {
            $hidden = Get-ComputerFixture -Name 'RO9' -Uac 0
            Use-Ad -Row @() -Computer @(
                (Get-ComputerFixture -Name 'DC1' -Uac 532480 -Group 516), $hidden) -Entry @(
                [PSCustomObject]@{
                    ServerReference = $hidden.DistinguishedName; IsReadOnly = $false })

            Test-MtAnssiAdRodcNeverRevealList | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'may be read-only: CN=RO9'
            }
        }

        It 'leaves out a site entry <Label>' -ForEach @(
            @{ Label = 'of an RODC that Maester returned'; Dn = 'CN=ro1,OU=Domain Controllers,'
                Domain = 'DC=contoso,DC=com'; Pack = $false }
            @{ Label = 'of an RODC that only the pack returned'; Pack = $true
                Dn = 'cn=ro1,OU=Domain Controllers,'; Domain = 'DC=contoso,DC=com' }
            @{ Label = 'of a writable domain controller'; Dn = 'CN=DC1,OU=Domain Controllers,'
                Domain = 'DC=contoso,DC=com'; Pack = $false }
            @{ Label = 'of another domain'; Dn = 'CN=RO9,OU=Domain Controllers,'
                Domain = 'DC=child,DC=contoso,DC=com'; Pack = $false }
        ) {
            $computers = @(Get-ComputerFixture -Name 'DC1' -Uac 532480 -Group 516)
            if (-not $Pack) { $computers += Get-ComputerFixture }
            Use-Ad -Computer $computers -Entry @(
                [PSCustomObject]@{ ServerReference = "$Dn$Domain"; IsReadOnly = $false })

            Test-MtAnssiAdRodcNeverRevealList | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter { $Result -notmatch 'The sites show' }
        }

        It 'is skipped when no domain controller account was collected' {
            Use-Ad -Computer @(Get-ComputerFixture -Name 'PC1' -Uac 4096 -Group 515)

            Test-MtAnssiAdRodcNeverRevealList | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'No domain controller computer account'
            }
        }

        It 'is skipped when the search fails although Maester returned no RODC' {
            Use-Ad -Computer @(Get-ComputerFixture -Name 'DC1' -Uac 532480 -Group 516)
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'Denied.' }

            Test-MtAnssiAdRodcNeverRevealList | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'Denied\.'
            }
        }

        It 'fails when a group is missing beside a required group that was not found' {
            Use-Ad -Group @(Get-GroupFixture -Leave 'Backup Operators') `
                -Row @(Get-Row -List @('Administrators'))

            Test-MtAnssiAdRodcNeverRevealList | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 of 1 read-only domain controllers could not be fully ' +
                'assessed' -and
                $Result -match 'the collected groups do not hold Backup Operators'
            }
        }
    }

    Context 'List Object mode' {
        It 'is skipped in the mode when <Label>' -ForEach @(
            @{ Label = 'all is compliant'; Empty = $false }
            @{ Label = 'neither source finds anything'; Empty = $true }
        ) {
            if ($Empty) { Use-Ad -Heuristics '001' -Computer @(
                    Get-ComputerFixture -Name 'DC1' -Uac 532480 -Group 516) -Row @() }
            else { Use-Ad -Heuristics '001' }

            Test-MtAnssiAdRodcNeverRevealList | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '^List Object mode is on' -and
                $SkippedCustomReason -match 'read by the pack as CONTOSO\\\\scanner'
            }
            Should -Invoke Get-MtADDomainState -ModuleName Maester -ParameterFilter {
                $Categories -contains 'Configuration' }
        }

        It 'fails for a finding all the same, and names the mode' {
            Use-Ad -Heuristics '001' -Row @(Get-Row -List @('Administrators'))

            Test-MtAnssiAdRodcNeverRevealList | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'List Object mode is on'
            }
        }

        It 'passes when dSHeuristics is "<Value>", unread: <Unread>' -ForEach @(
            @{ Value = '000'; Unread = $false }, @{ Value = '10'; Unread = $false }
            @{ Value = ''; Unread = $true }, @{ Value = $null; Unread = $true }
        ) {
            Use-Ad -Heuristics $Value

            Test-MtAnssiAdRodcNeverRevealList | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter {
                ($Result -match 'dSHeuristics returned no value') -eq $Unread -and
                $Result -notmatch 'List Object mode is on'
            }
        }

        It 'is skipped when Maester did not return the configuration' {
            Use-Ad -NoConfiguration

            Test-MtAnssiAdRodcNeverRevealList | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'Maester did not return the configuration'
            }
        }
    }

    Context 'result text' {
        It 'counts the RODCs and names the identity when it passes' {
            Use-Ad

            Test-MtAnssiAdRodcNeverRevealList

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'all 1 read-only domain controllers hold' -and
                $Result -match 'read by the pack as CONTOSO\\\\scanner'
            }
        }

        It 'lists the RODCs with the missing groups, escaped' {
            $computers = @((Get-ComputerFixture -Name 'RO_1'), (Get-ComputerFixture -Name 'RO2'))
            Use-Ad -Computer $computers `
                -Row @((Get-Row -Name 'RO_1' -List @('Administrators')), (Get-Row -Name 'RO2'))

            Test-MtAnssiAdRodcNeverRevealList

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 of 2 read-only domain controllers do not' -and
                $Result -match ('RO\\_1 \| Server Operators, Account Operators, Backup ' +
                    'Operators, Denied RODC Password Replication Group \|') -and
                $Result -notmatch '\| RO2 \|'
            }
        }
    }

    Context 'data requested' {
        It 'reads the never-reveal list of the RODC accounts only' {
            Use-Ad

            Test-MtAnssiAdRodcNeverRevealList

            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                $Filter -eq ('(&(objectCategory=computer)(|(userAccountControl:' +
                    '1.2.840.113556.1.4.803:=67108864)(primaryGroupID=521)))') -and
                ($Attribute -join ',') -eq ('sAMAccountName,userAccountControl,' +
                    'primaryGroupID,msDS-NeverRevealGroup')
            }
        }
    }

    Context 'test cannot run' {
        It 'is skipped when the domain SID was not read' {
            Use-Ad -DomainSid $null

            Test-MtAnssiAdRodcNeverRevealList | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'SID of the domain was not read'
            }
        }

        It 'is skipped when the groups were not returned' {
            Use-Ad -Group $null

            Test-MtAnssiAdRodcNeverRevealList | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter { $SkippedCustomReason -match 'Groups' }
        }

        It 'is skipped when the computers are empty' {
            Use-Ad -Computer @()

            Test-MtAnssiAdRodcNeverRevealList | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'Computers'
            }
        }

        It '<Verdict> when a site entry names no computer account, <Label>' -ForEach @(
            @{ Verdict = 'is skipped'; Label = 'alone'; Expected = $null; Count = '1 of 1' }
            @{ Verdict = 'is skipped'; Label = 'beside a clean RODC'; Expected = $null
                Count = '1 of 2'; Known = $true }
            @{ Verdict = 'fails'; Label = 'beside a finding'; Expected = $false
                Count = '1 of 2'; Known = $true; Bad = $true }
        ) {
            $set = @{ Row = @()
                Computer = @(Get-ComputerFixture -Name 'DC1' -Uac 532480 -Group 516) }
            if ($Known) { $set = @{ Row = @(Get-Row) } }
            if ($Bad) { $set = @{ Row = @(Get-Row -List 'Administrators') } }
            Use-Ad @set -Entry @(
                [PSCustomObject]@{ ServerReference = 'CN=x'; IsReadOnly = $false }
                [PSCustomObject]@{ ServerReference = $null; IsReadOnly = $false
                    DistinguishedName = 'CN=NTDS Settings,CN=RO9,CN=Servers,CN=A,CN=Sites' })

            Test-MtAnssiAdRodcNeverRevealList | Should -Be $Expected
            Should -Invoke @script:detail -ParameterFilter {
                $text = "$Result$SkippedCustomReason"
                $text -match $Count -and
                $text -match 'no computer account, so .*CN=NTDS Settings,CN=RO9'
            }
        }

        It 'is skipped with the error when the read fails' {
            Use-Ad
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'Timeout.' }

            Test-MtAnssiAdRodcNeverRevealList | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'Timeout\.' -and $SkippedCustomReason -match 'CONTOSO'
            }
        }

        It 'is skipped when the read did not return the RODC' {
            Use-Ad -Row @()

            Test-MtAnssiAdRodcNeverRevealList | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match '1 of 1 read-only domain controllers could not be' -and
                $SkippedCustomReason -match 'the read did not return them\.'
            }
        }

        It 'is skipped when a required group was not found and the others are listed' {
            Use-Ad -Group @(Get-GroupFixture -Leave 'Backup Operators')

            Test-MtAnssiAdRodcNeverRevealList | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match '1 of 1 read-only domain controllers could not be' -and
                $SkippedCustomReason -match 'the collected groups do not hold Backup Operators' -and
                $SkippedCustomReason -notmatch 'did not return'
            }
        }
    }
}
