BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.066.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdRodcRevealList {
        InModuleScope Maester { Test-MtAnssiAdRodcRevealList }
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
    $script:domainSid = 'S-1-5-21-1-2-3'

    function Get-ObjectFixture {
        param([string] $Name, [string] $Rid, [string] $Container = 'Users')
        $sid = if ($Rid -like 'S-*') { $Rid } else { "$script:domainSid-$Rid" }
        [PSCustomObject]@{
            DistinguishedName = "CN=$Name,CN=$Container,DC=contoso,DC=com"
            Name              = $Name
            Sid               = [PSCustomObject]@{ Value = $sid }
        }
    }

    function Get-GroupFixture {
        @(
            Get-ObjectFixture -Name 'Allowed RODC Password Replication Group' -Rid '571'
            Get-ObjectFixture -Name 'Domain Admins' -Rid '512'
            Get-ObjectFixture -Name 'Branch Users' -Rid '1105'
            Get-ObjectFixture -Name 'Administrators' -Rid 'S-1-5-32-544' -Container 'Builtin'
        )
    }

    function Get-UserFixture {
        @(
            Get-ObjectFixture -Name 'Administrator' -Rid '500'
            Get-ObjectFixture -Name 'alice' -Rid '1106'
        )
    }

    function Get-Dn {
        param([string] $Name, [string] $Container = 'Users')
        "CN=$Name,CN=$Container,DC=contoso,DC=com"
    }

    function Get-ComputerFixture {
        param(
            [string] $Name = 'RO1', [int] $Uac = 83890176, [int] $Group = 521,
            [string] $Sid = "$script:domainSid-2001"
        )
        [PSCustomObject]@{
            DistinguishedName  = "CN=$Name,OU=Domain Controllers,DC=contoso,DC=com"
            Name               = $Name
            UserAccountControl = $Uac
            PrimaryGroupId     = $Group
            Sid                = [PSCustomObject]@{ Value = $Sid }
        }
    }

    # The RODC row of the pack's own search; $null for List leaves the attribute out.
    function Get-Row {
        param(
            [string] $Name = 'RO1',
            [AllowNull()] [string[]] $List = @(
                (Get-Dn 'Allowed RODC Password Replication Group'), (Get-Dn 'Branch Users'))
        )
        $values = @{}
        if ($null -ne $List) { $values['msDS-RevealOnDemandGroup'] = $List }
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
            [AllowNull()] [object[]] $User = @(Get-UserFixture),
            [AllowNull()] [object[]] $Row = @(Get-Row),
            [AllowNull()] [object] $DomainSid = [PSCustomObject]@{ Value = $script:domainSid },
            [object[]] $Entry = @(
                [PSCustomObject]@{ ServerReference = 'CN=x'; IsReadOnly = $false }),
            [AllowNull()] [object] $Heuristics = '000',
            [switch] $NoConfiguration
        )
        $state = [PSCustomObject]@{
            Domain            = [PSCustomObject]@{ DomainSID = $DomainSid }
            Users             = $User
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

Describe 'Test-MtAnssiAdRodcRevealList' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = $null } }
        Mock Get-MtAnssiAdCurrentIdentity -ModuleName Maester -MockWith { 'CONTOSO\scanner' }
    }

    Context 'verdict' {
        It 'passes with the default entry and a custom group' {
            Use-Ad

            Test-MtAnssiAdRodcRevealList | Should -Be $true
        }

        It 'does not pass when the list of an RODC is <Label>' -ForEach @(
            @{ Label = 'not returned'; Empty = $false }
            @{ Label = 'empty'; Empty = $true }
        ) {
            $list = if ($Empty) { [string[]]@() } else { $null }
            Use-Ad -Row @(Get-Row -List $list)

            Test-MtAnssiAdRodcRevealList | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match '1 of 1 read-only domain controllers could not be' -and
                $SkippedCustomReason -match '1 read-only domain controllers returned an empty list'
            }
        }

        It 'fails beside an RODC whose list is empty, and says so' {
            $computers = @((Get-ComputerFixture), (Get-ComputerFixture -Name 'RO2'))
            Use-Ad -Computer $computers -Row @(
                Get-Row -List @(Get-Dn 'Domain Admins')
                Get-Row -Name 'RO2' -List $null
            )

            Test-MtAnssiAdRodcRevealList | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 read-only domain controllers returned an empty list' -and
                $Result -match '1 of 2 read-only domain controllers could not be fully assessed'
            }
        }

        It 'fails when an RODC may cache <Label>' -ForEach @(
            @{ Label = 'a privileged domain group'; Name = 'Domain Admins'; Container = 'Users' }
            @{ Label = 'a built-in group'; Name = 'Administrators'; Container = 'Builtin' }
            @{ Label = 'a built-in user'; Name = 'Administrator'; Container = 'Users' }
        ) {
            Use-Ad -Row @(Get-Row -List @((Get-Dn 'Branch Users'), (Get-Dn $Name $Container)))

            Test-MtAnssiAdRodcRevealList | Should -Be $false
        }

        It 'fails for a well-known SID added as a foreign security principal' {
            $fsp = 'CN=S-1-5-11,CN=ForeignSecurityPrincipals,DC=contoso,DC=com'
            Use-Ad -Row @(Get-Row -List @($fsp))

            Test-MtAnssiAdRodcRevealList | Should -Be $false
        }

        It 'passes for a user of RID 1000 or more' {
            Use-Ad -Row @(Get-Row -List @(Get-Dn 'alice'))

            Test-MtAnssiAdRodcRevealList | Should -Be $true
        }

        It 'searches and passes, stating the limit, when neither source finds an RODC' {
            Use-Ad -Computer @(Get-ComputerFixture -Name 'DC1' -Uac 532480 -Group 516) -Row @()

            Test-MtAnssiAdRodcRevealList | Should -Be $true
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
            $rows = @(if ($Bad) { Get-Row -Name 'RO_2' -List @(Get-Dn 'Domain Admins') }
                else { Get-Row -Name 'RO_2' })
            $rows[0].Attribute['sAMAccountName'] = @('RO_2$')
            if ($Known) { $computers += Get-ComputerFixture; $rows += Get-Row }
            $total = 1 + [int]$Known
            Use-Ad -Computer $computers -Row $rows

            Test-MtAnssiAdRodcRevealList | Should -Be (-not $Bad)
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match "\b$total read-only domain controllers (hold|may)" -and
                $Result -match ("Only the pack's own search, not Maester, found 1 read-only " +
                    'domain controllers: RO\\_2') -and
                $Result -notmatch 'Only Maester'
            }
        }

        It 'does not pass, and names the source, when only Maester found one of two RODCs' {
            $computers = @((Get-ComputerFixture), (Get-ComputerFixture -Name 'RO2'))
            Use-Ad -Computer $computers -Row @(Get-Row)

            Test-MtAnssiAdRodcRevealList | Should -BeNullOrEmpty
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

            Test-MtAnssiAdRodcRevealList | Should -BeNullOrEmpty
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

            Test-MtAnssiAdRodcRevealList | Should -BeNullOrEmpty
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

            Test-MtAnssiAdRodcRevealList | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter { $Result -notmatch 'The sites show' }
        }

        It 'is skipped when no domain controller account was collected' {
            Use-Ad -Computer @(Get-ComputerFixture -Name 'PC1' -Uac 4096 -Group 515)

            Test-MtAnssiAdRodcRevealList | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'No domain controller computer account'
            }
        }

        It 'is skipped when the search fails although Maester returned no RODC' {
            Use-Ad -Computer @(Get-ComputerFixture -Name 'DC1' -Uac 532480 -Group 516)
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'Denied.' }

            Test-MtAnssiAdRodcRevealList | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'Denied\.'
            }
        }

        It 'resolves the entries without regard to case' {
            Use-Ad -Row @(Get-Row -List @((Get-Dn 'Domain Admins').ToLowerInvariant()))

            Test-MtAnssiAdRodcRevealList | Should -Be $false
        }

        It 'fails beside an entry outside the collected data' {
            $other = 'CN=Enterprise Admins,CN=Users,DC=root,DC=com'
            Use-Ad -Row @(Get-Row -List @((Get-Dn 'Domain Admins'), $other))

            Test-MtAnssiAdRodcRevealList | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 entries could not be resolved' -and
                $Result -notmatch 'were not returned|returned an empty' -and
                $Result -match '1 of 1 read-only domain controllers could not be fully assessed'
            }
        }

        It 'does not claim an unresolved entry belongs to another domain' {
            Use-Ad -Row @(Get-Row -List @((Get-Dn 'Domain Admins'), (Get-Dn 'Unknown object')))

            Test-MtAnssiAdRodcRevealList | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -notmatch 'they are outside the collected domain' -and
                $Result -match 'another domain is one possible cause'
            }
        }

        It 'fails beside an RODC that the read did not return' {
            $computers = @((Get-ComputerFixture), (Get-ComputerFixture -Name 'RO2'))
            Use-Ad -Computer $computers -Row @(Get-Row -List @(Get-Dn 'Domain Admins'))

            Test-MtAnssiAdRodcRevealList | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 read-only domain controllers were not returned by the read' -and
                $Result -match '1 of 2 read-only domain controllers could not be fully ' +
                'assessed' -and $Result -notmatch 'resolved'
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

            Test-MtAnssiAdRodcRevealList | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '^List Object mode is on' -and
                $SkippedCustomReason -match 'read by the pack as CONTOSO\\\\scanner'
            }
            Should -Invoke Get-MtADDomainState -ModuleName Maester -ParameterFilter {
                $Categories -contains 'Configuration' }
        }

        It 'fails for a finding all the same, and names the mode' {
            Use-Ad -Heuristics '001' -Row @(Get-Row -List @(Get-Dn 'Domain Admins'))

            Test-MtAnssiAdRodcRevealList | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'List Object mode is on'
            }
        }

        It 'passes when dSHeuristics is "<Value>", unread: <Unread>' -ForEach @(
            @{ Value = '000'; Unread = $false }, @{ Value = '10'; Unread = $false }
            @{ Value = ''; Unread = $true }, @{ Value = $null; Unread = $true }
        ) {
            Use-Ad -Heuristics $Value

            Test-MtAnssiAdRodcRevealList | Should -Be $true
            Should -Invoke @script:detail -ParameterFilter {
                ($Result -match 'dSHeuristics returned no value') -eq $Unread -and
                $Result -notmatch 'List Object mode is on'
            }
        }

        It 'is skipped when Maester did not return the configuration' {
            Use-Ad -NoConfiguration

            Test-MtAnssiAdRodcRevealList | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'Maester did not return the configuration'
            }
        }
    }

    Context 'result text' {
        It 'counts the RODCs and names the identity when it passes' {
            Use-Ad

            Test-MtAnssiAdRodcRevealList

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match 'all 1 read-only domain controllers hold no account or group' -and
                $Result -match 'apart from the Allowed RODC Password Replication Group of the ' +
                'domain \(RID 571\), which is accepted' -and
                $Result -match 'read by the pack as CONTOSO\\\\scanner'
            }
        }

        It 'lists every privileged entry of an RODC, escaped' {
            $computers = @((Get-ComputerFixture -Name 'RO_1'), (Get-ComputerFixture -Name 'RO2'))
            Use-Ad -Computer $computers -Row @(
                Get-Row -Name 'RO_1' -List @((Get-Dn 'Domain Admins'), (Get-Dn 'Administrator'))
                Get-Row -Name 'RO2'
            )

            Test-MtAnssiAdRodcRevealList

            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '1 of 2 read-only domain controllers may cache' -and
                $Result -match ('RO\\_1 \| Domain Admins \\\(S-1-5-21-1-2-3-512\\\), ' +
                    'Administrator \\\(S-1-5-21-1-2-3-500\\\) \|') -and
                $Result -notmatch '\| RO2 \|' -and $Result -notmatch 'could not be'
            }
        }
    }

    Context 'data requested' {
        It 'reads the reveal list of the RODC accounts only' {
            Use-Ad

            Test-MtAnssiAdRodcRevealList

            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                $Filter -match '67108864' -and ($Attribute -join ',') -eq (
                    'sAMAccountName,userAccountControl,primaryGroupID,msDS-RevealOnDemandGroup')
            }
        }
    }

    Context 'test cannot run' {
        It 'is skipped when the domain SID was not read' {
            Use-Ad -DomainSid $null

            Test-MtAnssiAdRodcRevealList | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'SID of the domain was not read'
            }
        }

        It 'is skipped when the users were not returned' {
            Use-Ad -User $null

            Test-MtAnssiAdRodcRevealList | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'Users'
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
            if ($Bad) { $set = @{ Row = @(Get-Row -List (Get-Dn 'Domain Admins')) } }
            Use-Ad @set -Entry @(
                [PSCustomObject]@{ ServerReference = 'CN=x'; IsReadOnly = $false }
                [PSCustomObject]@{ ServerReference = $null; IsReadOnly = $false
                    DistinguishedName = 'CN=NTDS Settings,CN=RO9,CN=Servers,CN=A,CN=Sites' })

            Test-MtAnssiAdRodcRevealList | Should -Be $Expected
            Should -Invoke @script:detail -ParameterFilter {
                $text = "$Result$SkippedCustomReason"
                $text -match $Count -and
                $text -match 'no computer account, so .*CN=NTDS Settings,CN=RO9'
            }
        }

        It 'is skipped with the error when the read fails' {
            Use-Ad
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'Refused.' }

            Test-MtAnssiAdRodcRevealList | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match 'Refused\.' -and $SkippedCustomReason -match 'CONTOSO'
            }
        }

        It 'is skipped when the read did not return the RODC' {
            Use-Ad -Row @()

            Test-MtAnssiAdRodcRevealList | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match '1 of 1 read-only domain controllers could not be' -and
                $SkippedCustomReason -match '1 read-only domain controllers were not returned'
            }
        }

        It 'is skipped when the only other entry is outside the collected data' {
            $other = 'CN=Enterprise Admins,CN=Users,DC=root,DC=com'
            Use-Ad -Row @(Get-Row -List @((Get-Dn 'Branch Users'), $other))

            Test-MtAnssiAdRodcRevealList | Should -BeNullOrEmpty
            Should -Invoke @script:detail -ParameterFilter {
                $SkippedCustomReason -match '1 of 1 read-only domain controllers could not be' -and
                $SkippedCustomReason -match '1 entries could not be resolved'
            }
        }
    }

    Context 'Microsoft Entra Kerberos server object' {
        It 'keeps judging a recognized AzureADKerberos object because its reveal list matters' {
            $entraSid = "$script:domainSid-1105"
            $entra = Get-ComputerFixture -Name 'AzureADKerberos' -Uac 83890176 -Group 521 `
                -Sid $entraSid
            $row = Get-Row -Name 'AzureADKerberos' -List @(Get-Dn 'Domain Admins')
            $point = [PSCustomObject]@{
                DistinguishedName = 'CN=900274c4-b7d2-43c8-90ee-00a9f650e335,' +
                    'CN=AzureAD,CN=System,DC=contoso,DC=com'
                Attribute         = @{
                    keywords = @("{`"ComputerAccountSid`":`"$entraSid`"}")
                }
            }
            Use-Ad -Computer @((Get-ComputerFixture -Name 'DC1' -Uac 532480 -Group 516), $entra) `
                -Row @($row)
            $rows = @($row)
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith ({
                    param($Filter)
                    if ($Filter -like '*serviceConnectionPoint*') { @($point) } else { $rows }
                }.GetNewClosure())

            Test-MtAnssiAdRodcRevealList | Should -Be $false
            Should -Invoke @script:detail -ParameterFilter {
                $Result -match '\| AzureADKerberos \|.*Domain Admins'
            }
        }
    }
}
