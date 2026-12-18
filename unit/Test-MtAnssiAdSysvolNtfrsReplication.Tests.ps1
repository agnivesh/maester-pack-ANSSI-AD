BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    # A native test is not part of the module: define its function in the module scope so that
    # the mocks of the internal helpers apply, and call it through a proxy of the same name.
    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.054.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdSysvolNtfrsReplication {
        InModuleScope Maester { Test-MtAnssiAdSysvolNtfrsReplication }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }

    function Get-ComputerFixture {
        param(
            [string] $Name = 'DC1',
            [int] $PrimaryGroupId = 516,
            [string] $OperatingSystem = 'Windows Server 2022 Standard'
        )
        [PSCustomObject]@{
            DistinguishedName = "CN=$Name,OU=Domain Controllers,DC=contoso,DC=com"
            Name              = $Name
            PrimaryGroupId    = $PrimaryGroupId
            OperatingSystem   = $OperatingSystem
        }
    }

    function Get-SubscriptionFixture {
        param([string] $Name = 'DC1')
        [PSCustomObject]@{
            DistinguishedName = 'CN=SYSVOL Subscription,CN=Domain System Volume,' +
            "CN=DFSR-LocalSettings,CN=$Name,OU=Domain Controllers,DC=contoso,DC=com"
        }
    }

    function Use-Migration {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', 'Reason',
            Justification = 'The mock uses it through GetNewClosure; the analyzer misses that.')]
        param(
            [AllowNull()] [string] $GlobalFlag = '48',
            [object[]] $Local = @(),
            [int] $FrsMemberCount = 0,
            [string] $Reason
        )
        $read = [PSCustomObject]@{
            Reason = $Reason; GlobalFlag = $GlobalFlag; Local = $Local
            FrsMemberCount = $FrsMemberCount; Note = 'Read by the pack as CONTOSO\\reader.'
        }
        Mock Read-MtAnssiAdSysvolMigration -ModuleName Maester -MockWith (
            { $read }.GetNewClosure())
    }

    function Use-Ad {
        param([object[]] $Computer, [AllowNull()] [object[]] $Subscription)
        $state = [PSCustomObject]@{
            Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
            Domain            = [PSCustomObject]@{ Name = 'contoso'
        }
            Computers         = $Computer
            DomainControllers = @()
            DfsrSubscriptions = $Subscription
        }
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
    }
}

Describe 'Test-MtAnssiAdSysvolNtfrsReplication' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
        Use-Migration
    }

    Context 'verdict' {
        It 'passes when every controller has a SYSVOL subscription' {
            Use-Ad -Computer @(Get-ComputerFixture -Name 'DC1'; Get-ComputerFixture -Name 'DC2') `
                -Subscription @(
                Get-SubscriptionFixture -Name 'DC1'
                Get-SubscriptionFixture -Name 'DC2'
            )

            Test-MtAnssiAdSysvolNtfrsReplication | Should -Be $true
        }

        It 'fails when one controller has no subscription' {
            Use-Ad -Computer @(Get-ComputerFixture -Name 'DC1'; Get-ComputerFixture -Name 'DC2') `
                -Subscription @(Get-SubscriptionFixture -Name 'DC1')

            Test-MtAnssiAdSysvolNtfrsReplication | Should -Be $false
        }

        It 'fails when the domain has no subscription at all' {
            Use-Ad -Computer @(Get-ComputerFixture) -Subscription @()

            Test-MtAnssiAdSysvolNtfrsReplication | Should -Be $false
        }

        It 'checks read-only domain controllers' {
            Use-Ad -Computer @(
                Get-ComputerFixture -Name 'DC1'
                Get-ComputerFixture -Name 'RO1' -PrimaryGroupId 521
            ) -Subscription @(Get-SubscriptionFixture -Name 'DC1')

            Test-MtAnssiAdSysvolNtfrsReplication | Should -Be $false
        }

        It 'ignores computers that are not domain controllers' {
            Use-Ad -Computer @(
                Get-ComputerFixture -Name 'DC1'
                Get-ComputerFixture -Name 'SRV1' -PrimaryGroupId 515
            ) -Subscription @(Get-SubscriptionFixture -Name 'DC1')

            Test-MtAnssiAdSysvolNtfrsReplication | Should -Be $true
        }
        It 'fails and counts the unassessed controllers when another one has no subscription' {
            $unknown = Get-ComputerFixture -Name 'DC1'
            $unknown.DistinguishedName = $null
            Use-Ad -Computer @($unknown; Get-ComputerFixture -Name 'DC2') -Subscription @()

            Test-MtAnssiAdSysvolNtfrsReplication | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match '^1 of 2 domain controllers have no SYSVOL' -and
                $Result -match '\| DC2 \|' -and $Result -notmatch '\| DC1 \|' -and
                $Result -match '1 of 2 domain controllers could not be assessed'
            }
        }
    }

    Context 'migration state' {
        BeforeEach {
            Use-Ad -Computer @(Get-ComputerFixture -Name 'DC1'; Get-ComputerFixture -Name 'DC2') `
                -Subscription @(
                Get-SubscriptionFixture -Name 'DC1'
                Get-SubscriptionFixture -Name 'DC2'
            )
        }

        It 'fails while the domain is in the <State> state although subscriptions exist' `
            -ForEach @(
            @{ Flag = '16'; State = 'Prepared' }
            @{ Flag = '32'; State = 'Redirected' }
        ) {
            Use-Migration -GlobalFlag $Flag

            Test-MtAnssiAdSysvolNtfrsReplication | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match "\| the domain \| $State \| $Flag \|" -and
                $Result -match 'NTFRS' -and $Result -match 'dfsrmig'
            }
        }

        It 'fails and names a controller whose own state is not Eliminated' {
            Use-Migration -GlobalFlag '48' -Local @(
                [PSCustomObject]@{ Name = 'DC1'; Value = '48' }
                [PSCustomObject]@{ Name = 'DC2'; Value = '96' }
            )

            Test-MtAnssiAdSysvolNtfrsReplication | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match '\| DC2 \| Redirecting \|' -and $Result -notmatch '\| DC1 \|'
            }
        }

        It 'fails when NTFRS member objects remain and no state is recorded' {
            Use-Migration -GlobalFlag $null -FrsMemberCount 2

            Test-MtAnssiAdSysvolNtfrsReplication | Should -Be $false
        }

        It 'passes a migrated domain and says that it is Eliminated' {
            Use-Migration -GlobalFlag '48'

            Test-MtAnssiAdSysvolNtfrsReplication | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'Eliminated' -and $Result -match 'reader'
            }
        }

        It 'passes a domain without a state and says what the pass rests on' {
            Use-Migration -GlobalFlag $null

            Test-MtAnssiAdSysvolNtfrsReplication | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'no migration state' -and
                $Result -match 'created with DFS Replication'
            }
        }

        It 'is skipped with the reason when the migration state could not be read' {
            Use-Migration -Reason 'The DFS Replication migration state could not be read.'

            Test-MtAnssiAdSysvolNtfrsReplication | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'migration state'
            }
        }

        It 'is skipped when a value is no migration state' {
            Use-Migration -GlobalFlag '7'

            Test-MtAnssiAdSysvolNtfrsReplication | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedCustomReason -match 'msDFSR-Flags' -and $SkippedCustomReason -match '7'
            }
        }

        It 'still fails a controller without subscription when the migration read failed' {
            Use-Ad -Computer @(Get-ComputerFixture -Name 'DC1'; Get-ComputerFixture -Name 'DC2') `
                -Subscription @(Get-SubscriptionFixture -Name 'DC1')
            Use-Migration -Reason 'The DFS Replication migration state could not be read.'

            Test-MtAnssiAdSysvolNtfrsReplication | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match '\| DC2 \|' -and $Result -match 'migration state'
            }
        }

        It 'is skipped when CN=DFSR-GlobalSettings or CN=DFSR-LocalSettings is missing' -ForEach @(
            @{ Object = 'CN=DFSR-GlobalSettings' }
            @{ Object = 'CN=DFSR-LocalSettings' }
        ) {
            Use-Migration -Reason "$Object was not found in the directory."

            Test-MtAnssiAdSysvolNtfrsReplication | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match $Object
            }
        }

        It 'still fails when a DC lacks a subscription and <Object> is missing' -ForEach @(
            @{ Object = 'CN=DFSR-GlobalSettings' }
            @{ Object = 'CN=DFSR-LocalSettings' }
        ) {
            Use-Ad -Computer @(Get-ComputerFixture -Name 'DC1'; Get-ComputerFixture -Name 'DC2') `
                -Subscription @(Get-SubscriptionFixture -Name 'DC1')
            Use-Migration -Reason "$Object was not found in the directory."

            Test-MtAnssiAdSysvolNtfrsReplication | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match '\| DC2 \|' -and $Result -match $Object
            }
        }

        It 'still fails when migration is unfinished and CN=DFSR-LocalSettings is missing' {
            Use-Migration -GlobalFlag '16' `
                -Reason 'CN=DFSR-LocalSettings was not found for 1 domain controller(s).'

            Test-MtAnssiAdSysvolNtfrsReplication | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match '\| the domain \| Prepared \| 16 \|' -and
                $Result -match 'CN=DFSR-LocalSettings'
            }
        }

        It 'fails on unfinished migration even when a controller has no distinguished name' {
            $unknown = Get-ComputerFixture -Name 'DC1'
            $unknown.DistinguishedName = $null
            Use-Ad -Computer @($unknown; Get-ComputerFixture -Name 'DC2') `
                -Subscription @(Get-SubscriptionFixture -Name 'DC2')
            Use-Migration -GlobalFlag '16'

            Test-MtAnssiAdSysvolNtfrsReplication | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match '\| the domain \| Prepared \| 16 \|' -and
                $Result -match '1 of 2 domain controllers could not be assessed'
            }
        }

        It 'escapes markdown in the name of a controller in the migration table' {
            Use-Migration -GlobalFlag '48' -Local @(
                [PSCustomObject]@{ Name = '[click](https://evil.example)|x'; Value = '32' })

            $null = Test-MtAnssiAdSysvolNtfrsReplication

            Should -Invoke @detail -ParameterFilter {
                $Result -notmatch [regex]::Escape('[click](https://evil.example)')
            }
        }
    }

    Context 'result text' {
        It 'counts the controllers when the test passes' {
            Use-Ad -Computer @(Get-ComputerFixture -Name 'A'; Get-ComputerFixture -Name 'B') `
                -Subscription @(
                Get-SubscriptionFixture -Name 'A'
                Get-SubscriptionFixture -Name 'B'
            )

            $null = Test-MtAnssiAdSysvolNtfrsReplication

            Should -Invoke @detail -ParameterFilter {
                $Result -match '^All 2 domain controllers have a SYSVOL DFS Replication'
            }
        }

        It 'lists the controllers without a subscription with type and system, by name' {
            Use-Ad -Computer @(
                Get-ComputerFixture -Name 'GOOD'
                Get-ComputerFixture -Name 'ZED' -PrimaryGroupId 521 `
                    -OperatingSystem 'Windows Server 2012 R2 Standard'
                Get-ComputerFixture -Name 'ABC'
            ) -Subscription @(Get-SubscriptionFixture -Name 'GOOD')

            $null = Test-MtAnssiAdSysvolNtfrsReplication

            Should -Invoke @detail -ParameterFilter {
                $Result -match '^2 of 3 domain controllers' -and $Result -match 'NTFRS' -and
                $Result -match '\| contoso\.com \|' -and
                $Result -match '(?s)ABC \| Writable \| Windows Server 2022 Standard \|.*' +
                'ZED \| ReadOnly \| Windows Server 2012 R2 Standard \|' -and
                $Result -notmatch 'GOOD'
            }
        }

        It 'escapes markdown in the controller name' {
            $evil = '[click](https://evil.example)|x'
            Use-Ad -Computer @(Get-ComputerFixture -Name $evil) -Subscription @()

            $null = Test-MtAnssiAdSysvolNtfrsReplication

            Should -Invoke @detail -ParameterFilter {
                $Result -notmatch [regex]::Escape('[click](https://evil.example)') -and
                $Result -notmatch [regex]::Escape('evil.example)|x')
            }
        }
    }

    Context 'data requested' {
        It 'reads the Computers, DomainControllers, DfsrSubscriptions and Domain categories' {
            Use-Ad -Computer @(Get-ComputerFixture) -Subscription @(Get-SubscriptionFixture)

            $null = Test-MtAnssiAdSysvolNtfrsReplication

            Should -Invoke Get-MtADDomainState -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                @($Categories).Count -eq 5 -and
                $Categories -contains 'Configuration' -and
                $Categories -contains 'Computers' -and
                $Categories -contains 'Domain' -and
                $Categories -contains 'DomainControllers' -and
                $Categories -contains 'DfsrSubscriptions'
            }
        }
    }

    Context 'test cannot run' {
        It 'is skipped when no domain controller computer account is found' {
            Use-Ad -Computer @(Get-ComputerFixture -PrimaryGroupId 515) `
                -Subscription @(Get-SubscriptionFixture)

            Test-MtAnssiAdSysvolNtfrsReplication | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'domain controller'
            }
        }

        It 'is skipped when the <Collection> collection was not returned' -ForEach @(
            @{ Collection = 'Computers' }
            @{ Collection = 'DomainControllers' }
            @{ Collection = 'DfsrSubscriptions' }
        ) {
            $props = [ordered]@{
                Domain            = [PSCustomObject]@{ Name = 'contoso' }
                Computers         = @(Get-ComputerFixture)
                DomainControllers = @()
                DfsrSubscriptions = @(Get-SubscriptionFixture)
            }
            $props[$Collection] = $null
            $state = [PSCustomObject]$props
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdSysvolNtfrsReplication | Should -Be $null

            $filter = [scriptblock]::Create(
                "`$SkippedBecause -eq 'Custom' -and `$SkippedCustomReason -match '$Collection not'")
            Should -Invoke @detail -ParameterFilter $filter
        }

        It 'fails for a controller known only from its DomainControllers entry' {
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Domain            = [PSCustomObject]@{ Name = 'contoso' }
                Computers         = @(
                    Get-ComputerFixture
                    Get-ComputerFixture -Name 'DC2' -PrimaryGroupId 515
                )
                DomainControllers = @([PSCustomObject]@{
                        ServerReference = 'CN=DC2,OU=Domain Controllers,DC=contoso,DC=com'
                    })
                DfsrSubscriptions = @(Get-SubscriptionFixture)
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdSysvolNtfrsReplication | Should -Be $false

            Should -Invoke @detail -ParameterFilter { $Result -match '\| DC2 \|' }
        }

        It 'is skipped and counts the controllers whose distinguished name was not returned' {
            $unknown = Get-ComputerFixture -Name 'DC2'
            $unknown.DistinguishedName = $null
            Use-Ad -Computer @(Get-ComputerFixture; $unknown) `
                -Subscription @(Get-SubscriptionFixture)

            Test-MtAnssiAdSysvolNtfrsReplication | Should -Be $null

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match '1 of 2 domain controllers' -and
                $SkippedCustomReason -match 'distinguished name'
            }
        }

        It 'lets the exception reach the engine when reading the AD state fails' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { throw 'LDAP bind failed' }

            { Test-MtAnssiAdSysvolNtfrsReplication } | Should -Throw 'LDAP bind failed'

        }
    }

    Context 'Microsoft Entra Kerberos server object' {
        It 'leaves out a SID-verified Entra Kerberos object and passes with a note' {
            $domainSid = 'S-1-5-21-1-2-3'
            $dc1 = Get-ComputerFixture -Name 'DC1'
            $rodc = Get-ComputerFixture -Name 'RODC1' -PrimaryGroupId 521
            $entra = Get-ComputerFixture -Name 'AzureADKerberos' -PrimaryGroupId 521
            $entra | Add-Member -NotePropertyName UserAccountControl -NotePropertyValue 83890176
            $entra | Add-Member -NotePropertyName Sid `
                -NotePropertyValue ([PSCustomObject]@{ Value = "$domainSid-1105" })
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Domain            = [PSCustomObject]@{
                    Name = 'contoso'; DomainSID = [PSCustomObject]@{ Value = $domainSid }
                }
                ProtocolEvidence  = [PSCustomObject]@{
                    DefaultNamingContext = 'DC=contoso,DC=com'
                }
                Computers         = @($dc1, $rodc, $entra)
                DomainControllers = @(
                    [PSCustomObject]@{
                        ServerReference = 'CN=DC1,OU=Domain Controllers,DC=contoso,DC=com'
                    }
                    [PSCustomObject]@{
                        ServerReference = 'CN=RODC1,OU=Domain Controllers,DC=contoso,DC=com'
                        IsReadOnly      = $true
                    }
                )
                DfsrSubscriptions = @(
                    Get-SubscriptionFixture -Name 'DC1'
                    Get-SubscriptionFixture -Name 'RODC1'
                )
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith {
                @([PSCustomObject]@{
                        DistinguishedName = 'CN=900274c4-b7d2-43c8-90ee-00a9f650e335,' +
                        'CN=AzureAD,CN=System,DC=contoso,DC=com'
                        Attribute         = @{
                            keywords = @('{"ComputerAccountSid":"S-1-5-21-1-2-3-1105"}')
                        }
                    })
            }

            Test-MtAnssiAdSysvolNtfrsReplication | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'All 2 domain controllers' -and
                $Result -match 'AzureADKerberos' -and $Result -match 'Entra Kerberos'
            }
        }

        It 'still fails for a rogue RODC named AzureADKerberos without a matching SCP' {
            $domainSid = 'S-1-5-21-1-2-3'
            $dc1 = Get-ComputerFixture -Name 'DC1'
            $rogue = Get-ComputerFixture -Name 'AzureADKerberos' -PrimaryGroupId 521
            $rogue | Add-Member -NotePropertyName UserAccountControl -NotePropertyValue 83890176
            $rogue | Add-Member -NotePropertyName Sid `
                -NotePropertyValue ([PSCustomObject]@{ Value = "$domainSid-9999" })
            $state = [PSCustomObject]@{
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                Domain            = [PSCustomObject]@{
                    Name = 'contoso'; DomainSID = [PSCustomObject]@{ Value = $domainSid }
                }
                ProtocolEvidence  = [PSCustomObject]@{
                    DefaultNamingContext = 'DC=contoso,DC=com'
                }
                Computers         = @($dc1, $rogue)
                DomainControllers = @(
                    [PSCustomObject]@{
                        ServerReference = 'CN=DC1,OU=Domain Controllers,DC=contoso,DC=com'
                    }
                )
                DfsrSubscriptions = @(Get-SubscriptionFixture -Name 'DC1')
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { @() }

            Test-MtAnssiAdSysvolNtfrsReplication | Should -Be $false

            Should -Invoke @detail -ParameterFilter { $Result -match '\| AzureADKerberos \|' }
        }
    }
}
