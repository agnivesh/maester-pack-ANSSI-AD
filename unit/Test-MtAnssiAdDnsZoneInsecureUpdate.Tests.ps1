BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.014.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdDnsZoneInsecureUpdate {
        InModuleScope Maester { Test-MtAnssiAdDnsZoneInsecureUpdate }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }
    $script:domainDns = 'DC=DomainDnsZones,DC=child,DC=contoso,DC=com'
    $script:forestDns = 'DC=ForestDnsZones,DC=contoso,DC=com'
    $script:custom = 'DC=CustomDns,DC=contoso,DC=com'
    $script:config = 'CN=Configuration,DC=contoso,DC=com'

    function ConvertTo-PropertyValue {
        param([uint32] $Id, [byte[]] $Data)
        $bytes = [System.Collections.Generic.List[byte]]::new()
        foreach ($value in [uint32]$Data.Length, 1, 0, 1, $Id) {
            $bytes.AddRange([BitConverter]::GetBytes([uint32]$value))
        }
        $bytes.AddRange($Data)
        $bytes.Add(0)
        , $bytes.ToArray()
    }

    # A DNS zone as the pack's search returns it; a setting of $null is left out.
    function Get-ZoneFixture {
        param([string] $Name, [AllowNull()] [object] $AllowUpdate = 2,
            [string] $Base = $script:domainDns, [AllowNull()] [object] $Type = 1)
        $attribute = @{ name = @($Name); objectClass = @('top', 'dnsZone') }
        $property = @()
        if ($null -ne $Type) {
            $property += , (ConvertTo-PropertyValue -Id 1 -Data ([byte[]]([byte]$Type, 0, 0, 0)))
        }
        if ($null -ne $AllowUpdate) {
            $property += , (ConvertTo-PropertyValue -Id 2 -Data ([byte[]]@([byte]$AllowUpdate)))
        }
        if ($property.Count -gt 0) { $attribute['dNSProperty'] = $property }
        [PSCustomObject]@{
            DistinguishedName = "DC=$Name,CN=MicrosoftDNS,$Base"
            Attribute         = $attribute
        }
    }

    # The zones are returned by the search under the base they belong to.
    function Use-Ad {
        param(
            [object[]] $Zone = @(
                Get-ZoneFixture -Name 'child.contoso.com'
                Get-ZoneFixture -Name '_msdcs.contoso.com' -Base $script:forestDns
            ),
            [string[]] $NamingContext = @($script:domainDns, $script:forestDns),
            [string[]] $Application = @($script:domainDns, $script:forestDns),
            [string] $DsHeuristics = '0',
            [switch] $NoConfiguration
        )
        $state = [PSCustomObject]@{
            Configuration    = if (-not $NoConfiguration) {
                [PSCustomObject]@{ DsHeuristics = $DsHeuristics } }
            Domain           = [PSCustomObject]@{ DnsRoot = 'child.contoso.com' }
            RootDSE          = [PSCustomObject]@{
                DefaultNamingContext       = 'DC=child,DC=contoso,DC=com'
                RootDomainNamingContext    = 'DC=contoso,DC=com'
                ConfigurationNamingContext = $script:config
                SchemaNamingContext        = "CN=Schema,$script:config"
                NamingContexts             = @('DC=child,DC=contoso,DC=com') + $NamingContext
            }
            ProtocolEvidence = [PSCustomObject]@{
                ResolvedServer       = 'dc1.contoso.com'
                TlsMode              = 'Ldaps'
                DefaultNamingContext = 'DC=child,DC=contoso,DC=com'
            }
        }
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
        $inDomain = @($Zone | Where-Object { $_.DistinguishedName.EndsWith($script:domainDns) })
        $inForest = @($Zone | Where-Object { $_.DistinguishedName.EndsWith($script:forestDns) })
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { }
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $SearchBase -like 'DC=DomainDnsZones,*'
        } -MockWith ({ $inDomain }.GetNewClosure())
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $SearchBase -like 'DC=ForestDnsZones,*'
        } -MockWith ({ $inForest }.GetNewClosure())
        $inCustom = @($Zone | Where-Object { $_.DistinguishedName.EndsWith($script:custom) })
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $SearchBase -eq $script:custom
        } -MockWith ({ $inCustom }.GetNewClosure())
        # The crossRefs: the domain, the configuration and schema, and the application partitions.
        $crossRef = @(foreach ($item in @(
                    @('DC=child,DC=contoso,DC=com', 3), @($script:config, 1),
                    @("CN=Schema,$script:config", 1)) + @($Application | ForEach-Object {
                        , @($_, 5) })) {
                [PSCustomObject]@{
                    DistinguishedName = "CN=$($item[0].Length),CN=Partitions,$script:config"
                    Attribute         = @{
                        nCName = @($item[0]); systemFlags = @("$($item[1])")
                        objectClass = @('top', 'crossRef')
                    }
                }
            })
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $SearchBase -like 'CN=Partitions,*'
        } -MockWith ({ $crossRef }.GetNewClosure())
    }
}

Describe 'Test-MtAnssiAdDnsZoneInsecureUpdate' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = $null } }
        Mock Get-MtAnssiAdCurrentIdentity -ModuleName Maester -MockWith { 'CONTOSO\reader' }
    }

    Context 'verdict' {
        It 'passes when every zone accepts only secure updates, at the most severe level' {
            Use-Ad

            Test-MtAnssiAdDnsZoneInsecureUpdate | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $Severity -eq 'Critical' -and
                $Result -match '^None of the 2 primary DNS zones stored in Active Directory' -and
                $Result -match ('A zone that hides its class goes unnoticed outside the ' +
                    'standard MicrosoftDNS containers, or when one of them hides its name\.') -and
                $Result -match 'were read by the pack as CONTOSO\\\\reader'
            }
        }

        It 'passes for a zone that accepts no dynamic update' {
            Use-Ad -Zone @(Get-ZoneFixture -Name 'child.contoso.com' -AllowUpdate 0)

            Test-MtAnssiAdDnsZoneInsecureUpdate | Should -Be $true
        }

        It 'passes when DSPROPERTY_ZONE_ALLOW_UPDATE has zero data length (ZONE_UPDATE_OFF)' {
            $zone = Get-ZoneFixture -Name 'child.contoso.com' -AllowUpdate $null
            $zone.Attribute['dNSProperty'] += , (ConvertTo-PropertyValue -Id 2 -Data ([byte[]]@()))
            Use-Ad -Zone @($zone)

            Test-MtAnssiAdDnsZoneInsecureUpdate | Should -Be $true
        }

        It 'fails at level <Level> (<Expected>) for the zone <Name>' -ForEach @(
            @{ Name = 'child.contoso.com'; Level = 1; Expected = 'Critical' }
            @{ Name = '_msdcs.contoso.com'; Level = 1; Expected = 'Critical' }
            @{ Name = 'apps.contoso.com'; Level = 3; Expected = 'Medium' }
        ) {
            Use-Ad -Zone @(
                Get-ZoneFixture -Name 'other.contoso.com'
                Get-ZoneFixture -Name $Name -AllowUpdate 1
            )

            Test-MtAnssiAdDnsZoneInsecureUpdate | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Severity -eq $Expected -and
                $Result -match '^1 of 2 primary DNS zones accept nonsecure dynamic updates' -and
                ($Result -replace '\\', '') -match "\| $Name \|"
            }
        }

        It 'does not judge a <Name> zone, whatever its update setting' -ForEach @(
            @{ Name = 'stub'; Type = 3; Value = $null }
            @{ Name = 'forwarder'; Type = 4; Value = 1 }
            @{ Name = 'secondary'; Type = 2; Value = $null }
        ) {
            Use-Ad -Zone @(
                Get-ZoneFixture -Name 'child.contoso.com'
                Get-ZoneFixture -Name 'partner.example' -Type $Type -AllowUpdate $Value
            )

            Test-MtAnssiAdDnsZoneInsecureUpdate | Should -Be $true

            Should -Invoke @detail -ParameterFilter { $Result -match '^None of the 1 primary' }
        }

        It 'reports the most severe level found' {
            Use-Ad -Zone @(
                Get-ZoneFixture -Name 'apps.contoso.com' -AllowUpdate 1
                Get-ZoneFixture -Name 'child.contoso.com' -AllowUpdate 1
            )

            $null = Test-MtAnssiAdDnsZoneInsecureUpdate

            Should -Invoke @detail -ParameterFilter { $Severity -eq 'Critical' }
        }

        It 'fails and gives the zones not assessed when it finds one anyway' {
            Use-Ad -Zone @(
                Get-ZoneFixture -Name 'apps.contoso.com' -AllowUpdate 1
                Get-ZoneFixture -Name 'child.contoso.com' -AllowUpdate $null
            ) -NamingContext @($script:domainDns)

            Test-MtAnssiAdDnsZoneInsecureUpdate | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'were not assessed \(1\): child\.contoso\.com\.' -and
                $Result -match 'does not hold these DNS partitions, whose zones were not assessed'
            }
        }
    }

    Context 'data read' {
        It 'searches the System container and the DNS partitions the controller holds' {
            Use-Ad -NamingContext @($script:forestDns)

            $null = Test-MtAnssiAdDnsZoneInsecureUpdate

            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 3 -Exactly
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                $SearchBase -eq 'CN=System,DC=child,DC=contoso,DC=com' -and
                $Filter -eq '(|(objectClass=dnsZone)(name=MicrosoftDNS))' -and
                $BinaryAttribute -contains 'dNSProperty'
            }
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter { $SearchBase -eq $script:forestDns }
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter { $SearchBase -eq "CN=Partitions,$script:config" }
        }

        It 'fails for a nonsecure zone in a custom DNS partition the controller holds' {
            Use-Ad -Zone @(
                Get-ZoneFixture -Name 'child.contoso.com'
                Get-ZoneFixture -Name '_msdcs.contoso.com' -Base $script:forestDns
                Get-ZoneFixture -Name 'apps.contoso.com' -AllowUpdate 1 -Base $script:custom
            ) -NamingContext @($script:domainDns, $script:forestDns, $script:custom) `
                -Application @($script:domainDns, $script:forestDns, $script:custom)

            Test-MtAnssiAdDnsZoneInsecureUpdate | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                ($Result -replace '\\', '') -match
                '\| DC=CustomDns,DC=contoso,DC=com \| apps\.contoso\.com \|'
            }
        }

        It 'shows the domain for a zone of <Base>' -ForEach @(
            @{ Base = 'DC=DomainDnsZones,DC=child,DC=contoso,DC=com'; Domain = 'child.contoso.com' }
            @{ Base = 'DC=ForestDnsZones,DC=contoso,DC=com'; Domain = 'contoso.com' }
        ) {
            Use-Ad -Zone @(Get-ZoneFixture -Name 'apps.contoso.com' -AllowUpdate 1 -Base $Base)

            $null = Test-MtAnssiAdDnsZoneInsecureUpdate

            Should -Invoke @detail -ParameterFilter {
                ($Result -replace '\\', '') -match "\| $Domain \| apps\.contoso\.com \|"
            }
        }

        It 'fails on zones of other partitions when a custom one cannot be read: <Name>' -ForEach @(
            @{ Name = 'standard one'; Base = 'DC=DomainDnsZones,DC=child,DC=contoso,DC=com' }
            @{ Name = 'another custom one'; Base = 'DC=CustomDns,DC=contoso,DC=com' }
        ) {
            $broken = 'DC=Broken,DC=contoso,DC=com'
            $all = @($script:domainDns, $script:forestDns, $broken, $script:custom)
            Use-Ad -Zone @(Get-ZoneFixture -Name 'apps.contoso.com' -AllowUpdate 1 -Base $Base) `
                -NamingContext $all -Application $all
            Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
                $SearchBase -eq 'DC=Broken,DC=contoso,DC=com'
            } -MockWith { throw 'LDAP search failed' }

            Test-MtAnssiAdDnsZoneInsecureUpdate | Should -Be $false

            Should -Invoke @detail -ParameterFilter {
                $Result -match '^1 of 1 primary DNS zones accept' -and
                $Result -match ('The DNS zones of the partition DC=Broken,DC=contoso,DC=com were ' +
                    'not assessed: .*LDAP search failed\. The DNS zones \(1\) were read') -and
                $Result -match 'apps\.contoso\.com'
            }
        }

        It 'is skipped with the error when a custom partition cannot be read and none is found' {
            $all = @($script:domainDns, $script:forestDns, $script:custom)
            Use-Ad -NamingContext $all -Application $all
            Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
                $SearchBase -eq $script:custom
            } -MockWith { throw 'LDAP search failed' }

            Test-MtAnssiAdDnsZoneInsecureUpdate | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'partition DC=CustomDns,DC=contoso,DC=com were not' -and
                $SkippedCustomReason -match 'LDAP search failed'
            }
        }

        It 'counts the zones of the custom partitions among those read' {
            $all = @($script:domainDns, $script:forestDns, $script:custom)
            Use-Ad -NamingContext $all -Application $all -Zone @(
                Get-ZoneFixture -Name 'child.contoso.com'
                Get-ZoneFixture -Name 'apps.contoso.com' -Base $script:custom)

            Test-MtAnssiAdDnsZoneInsecureUpdate | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $Result -match '^None of the 2 primary' -and
                $Result -match 'The DNS zones \(2\) were read by the pack as CONTOSO'
            }
        }

        It 'passes and names a custom partition held only by other controllers' {
            Use-Ad -Application @($script:domainDns, $script:forestDns, $script:custom)

            Test-MtAnssiAdDnsZoneInsecureUpdate | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $Result -match ('were not checked for DNS zones: ' +
                    'DC=CustomDns,DC=contoso,DC=com\. ') -and
                $Result -match 'were read by the pack as CONTOSO\\\\reader'
            }
        }

        It 'names a custom partition held only by other controllers when it <Verb>' -ForEach @(
            @{ Verb = 'fails'; AllowUpdate = 1; Expected = $false }
            @{ Verb = 'is skipped'; AllowUpdate = $null; Expected = $null }
        ) {
            Use-Ad -Zone @(Get-ZoneFixture -Name 'apps.contoso.com' -AllowUpdate $AllowUpdate) `
                -Application @($script:domainDns, $script:forestDns, $script:custom)

            Test-MtAnssiAdDnsZoneInsecureUpdate | Should -Be $Expected

            Should -Invoke @detail -ParameterFilter {
                "$Result$SkippedCustomReason" -match ('were not checked for DNS zones: ' +
                    'DC=CustomDns,DC=contoso,DC=com\. ')
            }
        }

        It 'is skipped when a crossRef was returned without its naming context' {
            Use-Ad
            Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
                $SearchBase -like 'CN=Partitions,*'
            } -MockWith {
                [PSCustomObject]@{
                    DistinguishedName = 'CN=Hidden,CN=Partitions'
                    Attribute         = @{ objectClass = @('top', 'crossRef') }
                }
            }

            Test-MtAnssiAdDnsZoneInsecureUpdate | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match ('These objects of CN=Partitions ' +
                    '.*CN=Hidden,CN=Partitions\. ')
            }
        }
    }

    Context 'objects that may have been missed' {
        BeforeAll {
            # The MicrosoftDNS container of a partition, and what is directly below it.
            function Use-Container {
                [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
                    'PSReviewUnusedParameter', 'Child',
                    Justification = 'The mock uses it through GetNewClosure.')]
                param([object[]] $Zone, [object[]] $Child, [string] $DsHeuristics = '0')
                $container = [PSCustomObject]@{
                    DistinguishedName = "CN=MicrosoftDNS,$script:domainDns"
                    Attribute         = @{
                        name = @('MicrosoftDNS'); objectClass = @('top', 'container')
                    }
                }
                Use-Ad -Zone (@($Zone) + @($container)) -DsHeuristics $DsHeuristics
                Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
                    $SearchBase -like 'CN=MicrosoftDNS,*'
                } -MockWith ({ $Child }.GetNewClosure())
            }

            function Get-HiddenZone {
                param([string] $Name)
                [PSCustomObject]@{
                    DistinguishedName = "DC=$Name,CN=MicrosoftDNS,$script:domainDns"
                    Attribute         = @{}
                }
            }
        }

        It 'passes when every object below the container shows its class' {
            $zone = Get-ZoneFixture -Name 'child.contoso.com'
            Use-Container -Zone $zone -Child $zone

            Test-MtAnssiAdDnsZoneInsecureUpdate | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'The DNS zones \(1\) were read' -and $Result -notmatch 'dSHeuristics'
            }
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly `
                -ParameterFilter {
                $SearchBase -eq "CN=MicrosoftDNS,$script:domainDns" -and $Scope -eq 'OneLevel' -and
                $Filter -eq '(objectClass=*)' -and ($Attribute -join ',') -eq 'objectClass'
            }
        }

        It '<Verb> when an object there hides its class, and counts it' -ForEach @(
            @{ Verb = 'is skipped'; AllowUpdate = 2; Expected = $null }
            @{ Verb = 'fails'; AllowUpdate = 1; Expected = $false }
        ) {
            $zone = Get-ZoneFixture -Name 'child.contoso.com' -AllowUpdate $AllowUpdate
            Use-Container -Zone $zone -Child @($zone, (Get-HiddenZone -Name 'apps.contoso.com'))

            Test-MtAnssiAdDnsZoneInsecureUpdate | Should -Be $Expected

            Should -Invoke @detail -ParameterFilter {
                $text = "$Result$SkippedCustomReason"
                $text -match 'class, .* not assessed \(1\): apps\.contoso\.com\. ' -and
                $text -match 'The DNS zones \(1\) were read'
            }
        }

        It 'passes when a deleted zone or a trust anchor hides its class' {
            $zone = Get-ZoneFixture -Name 'child.contoso.com'
            Use-Container -Zone $zone -Child @($zone, (Get-HiddenZone -Name '..TrustAnchors'))

            Test-MtAnssiAdDnsZoneInsecureUpdate | Should -Be $true
        }

        It 'searches no other container named MicrosoftDNS' {
            $other = [PSCustomObject]@{
                DistinguishedName = "CN=MicrosoftDNS,CN=x,CN=Policies,$script:domainDns"
                Attribute         = @{ objectClass = @('top', 'container') }
            }
            $zone = Get-ZoneFixture -Name 'child.contoso.com'
            Use-Container -Zone @($zone, $other) -Child $zone
            Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
                $SearchBase -like 'CN=MicrosoftDNS,CN=x,*'
            } -MockWith { Get-HiddenZone -Name 'planted' }

            Test-MtAnssiAdDnsZoneInsecureUpdate | Should -Be $true

            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 -Exactly `
                -ParameterFilter { $SearchBase -like 'CN=MicrosoftDNS,CN=x,*' }
        }

        It '<Verb> with the error when the container cannot be read' -ForEach @(
            @{ Verb = 'is skipped'; AllowUpdate = 2; Expected = $null }
            @{ Verb = 'fails'; AllowUpdate = 1; Expected = $false }
        ) {
            $zone = Get-ZoneFixture -Name 'child.contoso.com' -AllowUpdate $AllowUpdate
            Use-Container -Zone $zone -Child @()
            Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
                $SearchBase -like 'CN=MicrosoftDNS,*'
            } -MockWith { throw 'LDAP search failed' }

            Test-MtAnssiAdDnsZoneInsecureUpdate | Should -Be $Expected

            Should -Invoke @detail -ParameterFilter {
                "$Result$SkippedCustomReason" -match ('The objects of CN=MicrosoftDNS,' +
                    'DC=DomainDnsZones,.* were not assessed: .*LDAP search failed\. ' +
                    'The DNS zones \(1\) were read')
            }
        }

        It '<Verb> in List Object mode, and says why' -ForEach @(
            @{ Verb = 'is skipped'; AllowUpdate = 2; Expected = $null }
            @{ Verb = 'fails'; AllowUpdate = 1; Expected = $false }
        ) {
            Use-Ad -DsHeuristics '001' -Zone @(
                Get-ZoneFixture -Name 'child.contoso.com' -AllowUpdate $AllowUpdate)

            Test-MtAnssiAdDnsZoneInsecureUpdate | Should -Be $Expected

            Should -Invoke @detail -ParameterFilter {
                "$Result$SkippedCustomReason" -match 'List Object mode is enabled.* The DNS zones'
            }
        }

        It 'is skipped when Maester did not return the configuration' {
            Use-Ad -NoConfiguration

            Test-MtAnssiAdDnsZoneInsecureUpdate | Should -BeNullOrEmpty
            Should -Invoke @detail -ParameterFilter {
                $SkippedCustomReason -match 'Maester did not return the Configuration partition'
            }
        }

        It 'passes without a List Object note when dSHeuristics returned no value' {
            Use-Ad -DsHeuristics ''

            Test-MtAnssiAdDnsZoneInsecureUpdate | Should -Be $true

            Should -Invoke @detail -ParameterFilter { $Result -notmatch 'List Object mode' }
        }
    }

    Context 'test cannot run' {
        It 'is skipped when a zone has a dynamic update setting that could not be read' {
            Use-Ad -Zone @(
                Get-ZoneFixture -Name 'child.contoso.com'
                Get-ZoneFixture -Name 'apps.contoso.com' -AllowUpdate $null
            )

            Test-MtAnssiAdDnsZoneInsecureUpdate | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'not assessed \(1\): apps\.contoso\.com\. ' -and
                $SkippedCustomReason -match 'CONTOSO\\\\reader'
            }
        }

        It 'passes on a default domain, where the root hints are no zone, and counts them' {
            $root = @{ AllowUpdate = $null; Type = $null }
            Use-Ad -Zone @(
                Get-ZoneFixture -Name 'child.contoso.com'
                Get-ZoneFixture -Name '_msdcs.contoso.com' -Base $script:forestDns
                Get-ZoneFixture -Name 'RootDNSServers' @root
                Get-ZoneFixture -Name 'RootDNSServers' @root -Base $script:forestDns
            )

            Test-MtAnssiAdDnsZoneInsecureUpdate | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $Result -match '^None of the 2 primary DNS zones' -and
                $Result -match 'Left out: 2 RootDNSServers object\(s\)' -and
                $Result -notmatch 'not assessed'
            }
        }

        It 'is skipped when only the root hints were returned, and says what was left out' {
            $root = @{ AllowUpdate = $null; Type = $null }
            Use-Ad -Zone @(
                Get-ZoneFixture -Name 'RootDNSServers' @root
                Get-ZoneFixture -Name 'RootDNSServers' @root -Base $script:forestDns
            )

            Test-MtAnssiAdDnsZoneInsecureUpdate | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'No DNS zone stored in Active Directory was found' -and
                $SkippedCustomReason -match 'Left out: 2 RootDNSServers object\(s\)'
            }
        }

        It 'does not judge a conflict copy of a zone, and counts it' {
            $copy = Get-ZoneFixture -Name "child.contoso.com`nCNF:0a1b2c3d" -AllowUpdate 1
            Use-Ad -Zone @(Get-ZoneFixture -Name 'child.contoso.com'; $copy)

            Test-MtAnssiAdDnsZoneInsecureUpdate | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $Result -match '^None of the 1 primary DNS zones' -and
                $Result -match 'Left out: 1 conflict object\(s\)'
            }
        }

        It 'counts the objects whose name starts with two dots' {
            Use-Ad -Zone @(
                Get-ZoneFixture -Name 'child.contoso.com'
                Get-ZoneFixture -Name '..TrustAnchors' -AllowUpdate $null -Type $null
            )

            Test-MtAnssiAdDnsZoneInsecureUpdate | Should -Be $true

            Should -Invoke @detail -ParameterFilter {
                $Result -match 'Left out: .*1 object\(s\) whose name starts with two dots'
            }
        }

        It 'does not mention objects left out when there are none' {
            Use-Ad

            Test-MtAnssiAdDnsZoneInsecureUpdate | Should -Be $true

            Should -Invoke @detail -ParameterFilter { $Result -notmatch 'Left out' }
        }

        It 'is skipped when the type of a zone could not be read' {
            Use-Ad -Zone @(
                Get-ZoneFixture -Name 'child.contoso.com'
                Get-ZoneFixture -Name 'apps.contoso.com' -Type $null
            )

            Test-MtAnssiAdDnsZoneInsecureUpdate | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'class, type or dynamic update setting could not'
            }
        }

        It 'is skipped when the domain controller does not hold a DNS partition' {
            Use-Ad -NamingContext @($script:domainDns)

            Test-MtAnssiAdDnsZoneInsecureUpdate | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                ($SkippedCustomReason -replace '\\', '') -match
                'DC=ForestDnsZones,DC=contoso,DC=com'
            }
        }

        It 'is skipped when no DNS zone is visible' {
            Use-Ad -Zone @()

            Test-MtAnssiAdDnsZoneInsecureUpdate | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'No DNS zone stored in Active Directory was found'
            }
        }

        It 'is skipped with the error when the zones cannot be read' {
            Use-Ad
            Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
                $SearchBase -like 'DC=DomainDnsZones,*'
            } -MockWith { throw 'LDAP search failed' }

            Test-MtAnssiAdDnsZoneInsecureUpdate | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and
                $SkippedCustomReason -match 'DNS zones were not assessed' -and
                $SkippedCustomReason -match 'LDAP search failed'
            }
        }

        It 'is skipped when the DNS name of the domain was not read' {
            Use-Ad
            $state = [PSCustomObject]@{
                Domain = [PSCustomObject]@{ DnsRoot = '' }; RootDSE = @{}; ProtocolEvidence = @{}
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdDnsZoneInsecureUpdate | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'DNS name'
            }
            Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 -Exactly
        }

        It 'is skipped when Maester is not connected' {
            Mock Get-MtADDomainState -ModuleName Maester -MockWith { $null }

            Test-MtAnssiAdDnsZoneInsecureUpdate | Should -BeNullOrEmpty

            Should -Invoke @detail -ParameterFilter {
                $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'not returned'
            }
        }
    }
}
