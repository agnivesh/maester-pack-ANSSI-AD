BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:config = 'CN=Configuration,DC=contoso,DC=com'
    $script:domainDns = 'DC=DomainDnsZones,DC=child,DC=contoso,DC=com'
    $script:forestDns = 'DC=ForestDnsZones,DC=contoso,DC=com'
    $script:custom = 'DC=CustomDns,DC=contoso,DC=com'

    function Get-CrossRef {
        param([string] $Name, [AllowNull()] [object] $Flag, [string] $Enabled = 'TRUE')
        [PSCustomObject]@{
            DistinguishedName = "CN=$($Name.Length),CN=Partitions,$script:config"
            Attribute         = @{
                nCName = @($Name); systemFlags = @([string]$Flag); Enabled = @($Enabled)
                objectClass = @('top', 'crossRef')
            }
        }
    }

    # The crossRefs of a forest of two domains, with the default DNS partitions of both.
    $script:defaultCrossRef = @(
        Get-CrossRef -Name 'DC=contoso,DC=com' -Flag 3
        Get-CrossRef -Name 'DC=child,DC=contoso,DC=com' -Flag 3
        Get-CrossRef -Name $script:config -Flag 1
        Get-CrossRef -Name "CN=Schema,$script:config" -Flag 1
        Get-CrossRef -Name $script:domainDns -Flag 5
        Get-CrossRef -Name 'DC=DomainDnsZones,DC=contoso,DC=com' -Flag 5
        Get-CrossRef -Name $script:forestDns -Flag 5
    )

    function Get-Scope {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', 'CrossRef',
            Justification = 'The mock uses it through GetNewClosure; the analyzer misses that.')]
        param(
            [string[]] $NamingContext = @('DC=child,DC=contoso,DC=com', $script:config,
                "CN=Schema,$script:config", $script:domainDns, $script:forestDns),
            [string] $DnsRoot = 'child.contoso.com',
            [object[]] $CrossRef = $script:defaultCrossRef
        )
        $state = [PSCustomObject]@{
            Domain           = [PSCustomObject]@{ DnsRoot = $DnsRoot; Forest = 'contoso.com' }
            RootDSE          = [PSCustomObject]@{
                DefaultNamingContext       = 'DC=child,DC=contoso,DC=com'
                RootDomainNamingContext    = 'DC=contoso,DC=com'
                ConfigurationNamingContext = $script:config
                SchemaNamingContext        = "CN=Schema,$script:config"
                NamingContexts             = $NamingContext
            }
            ProtocolEvidence = [PSCustomObject]@{
                ResolvedServer       = 'dc1.child.contoso.com'
                TlsMode              = 'Ldaps'
                DefaultNamingContext = 'DC=child,DC=contoso,DC=com'
            }
        }
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith ({ $CrossRef }.GetNewClosure())
        InModuleScope Maester -Parameters @{ State = $state } {
            param($State)
            Get-MtAnssiAdDnsZoneScope -State $State
        }
    }
}

Describe 'Get-MtAnssiAdDnsZoneScope' {
    BeforeEach {
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = $null } }
        Mock Get-MtAnssiAdCurrentIdentity -ModuleName Maester -MockWith { 'CONTOSO\reader' }
    }

    It 'searches the System container and both DNS partitions when the controller holds them' {
        $scope = Get-Scope

        $scope.Reason | Should -BeNullOrEmpty
        $scope.SearchBase | Should -Be @('CN=System,DC=child,DC=contoso,DC=com',
            $script:domainDns, $script:forestDns)
        @($scope.CustomBase).Count | Should -Be 0
        @($scope.Unhosted).Count | Should -Be 0
        $scope.Note | Should -BeExactly ''
        $scope.DnsRoot | Should -BeExactly 'child.contoso.com'
    }

    It 'reads the crossRefs of the Partitions container' {
        $null = Get-Scope

        Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly `
            -ParameterFilter {
            $SearchBase -eq "CN=Partitions,$script:config" -and
            $Filter -eq '(objectClass=*)' -and $Attribute -contains 'objectClass' -and
            $Attribute -contains 'nCName' -and $Attribute -contains 'systemFlags' -and
            $Attribute -contains 'Enabled'
        }
    }

    It 'names an object that hides its class, but not the Partitions container itself' {
        $scope = Get-Scope -CrossRef ($script:defaultCrossRef + @(
                [PSCustomObject]@{
                    DistinguishedName = "CN=Partitions,$script:config"; Attribute = @{} }
                [PSCustomObject]@{
                    DistinguishedName = "CN=h,CN=Partitions,$script:config"; Attribute = @{} }))

        $scope.Reason | Should -BeNullOrEmpty
        $scope.UnreadCrossRef | Should -Be @("CN=h,CN=Partitions,$script:config")
    }

    It 'names no crossRef when all were read' {
        @((Get-Scope).UnreadCrossRef).Count | Should -Be 0
    }

    It 'names a DNS partition the controller does not hold, and does not search it' {
        $scope = Get-Scope -NamingContext 'dc=domaindnszones,DC=child,DC=contoso,DC=com'

        $scope.SearchBase | Should -Be @('CN=System,DC=child,DC=contoso,DC=com',
            'dc=domaindnszones,DC=child,DC=contoso,DC=com')
        $scope.Unhosted | Should -Be @($script:forestDns)
    }

    It 'searches a custom application partition the controller holds' {
        $scope = Get-Scope -NamingContext @($script:domainDns, $script:forestDns,
            $script:custom) -CrossRef ($script:defaultCrossRef + @(
                Get-CrossRef -Name $script:custom -Flag 5))

        $scope.CustomBase | Should -Be @($script:custom)
        $scope.SearchBase | Should -Be @('CN=System,DC=child,DC=contoso,DC=com',
            $script:domainDns, $script:forestDns)
        @($scope.Unhosted).Count | Should -Be 0
        $scope.Note | Should -BeExactly ''
    }

    It 'names a custom partition the controller does not hold in the note only, escaped' {
        $scope = Get-Scope -CrossRef ($script:defaultCrossRef + @(
                Get-CrossRef -Name 'DC=Custom_Dns,DC=contoso,DC=com' -Flag 5))

        $scope.SearchBase | Should -Be @('CN=System,DC=child,DC=contoso,DC=com',
            $script:domainDns, $script:forestDns)
        @($scope.Unhosted).Count | Should -Be 0
        $scope.Note | Should -BeExactly ('These custom application partitions, which the domain ' +
            'controller read does not hold, were not checked for DNS zones: ' +
            'DC=Custom\_Dns,DC=contoso,DC=com. ')
    }

    It 'leaves out a custom partition whose crossRef is disabled' {
        $scope = Get-Scope -CrossRef ($script:defaultCrossRef + @(
                Get-CrossRef -Name $script:custom -Flag 5 -Enabled 'FALSE'))

        @($scope.Unhosted).Count | Should -Be 0
        $scope.Note | Should -BeExactly ''
    }

    It 'searches a partition of unknown type that the controller holds' {
        $scope = Get-Scope -NamingContext @($script:domainDns, $script:forestDns,
            $script:custom) -CrossRef ($script:defaultCrossRef + @(
                Get-CrossRef -Name $script:custom -Flag $null))

        $scope.CustomBase | Should -Be @($script:custom)
        $scope.SearchBase | Should -Be @('CN=System,DC=child,DC=contoso,DC=com',
            $script:domainDns, $script:forestDns)
        $scope.Note | Should -BeExactly ''
    }

    It 'names a partition of unknown type that the controller does not hold in the note only' {
        $scope = Get-Scope -CrossRef ($script:defaultCrossRef + @(
                Get-CrossRef -Name 'DC=Custom,DC=contoso,DC=com' -Flag 5
                Get-CrossRef -Name 'DC=fabri_kam,DC=com' -Flag $null))

        $scope.SearchBase.Count | Should -Be 3
        @($scope.Unhosted).Count | Should -Be 0
        @($scope.UnreadCrossRef).Count | Should -Be 0
        $scope.Note | Should -BeExactly ('These custom application partitions, which the domain ' +
            'controller read does not hold, were not checked for DNS zones: ' +
            'DC=Custom,DC=contoso,DC=com. These partitions, whose type was not returned ' +
            '(crossRef without systemFlags) and which the domain controller read does not hold, ' +
            'were not checked for DNS zones: DC=fabri\_kam,DC=com. ')
    }

    It 'does not search or name a known naming context whose type was not returned' {
        $crossRef = @(foreach ($item in $script:defaultCrossRef) {
                Get-CrossRef -Name $item.Attribute['nCName'][0] -Flag $null
            })

        $scope = Get-Scope -CrossRef $crossRef -NamingContext @('DC=child,DC=contoso,DC=com',
            'DC=contoso,DC=com', $script:config, "CN=Schema,$script:config",
            $script:domainDns, $script:forestDns)

        $scope.SearchBase | Should -Be @('CN=System,DC=child,DC=contoso,DC=com',
            $script:domainDns, $script:forestDns)
        @($scope.CustomBase).Count | Should -Be 0
        $scope.Note | Should -BeExactly ''
    }

    It 'stays strict on a standard DNS partition whose crossRef is <Name>' -ForEach @(
        @{ Name = 'disabled'; Extra = 'FALSE' }
        @{ Name = 'missing'; Extra = '' }
    ) {
        $crossRef = @($script:defaultCrossRef |
                Where-Object { $_.Attribute['nCName'][0] -ne $script:forestDns })
        if ($Extra) {
            $crossRef += Get-CrossRef -Name $script:forestDns -Flag 5 -Enabled $Extra
        }

        $scope = Get-Scope -NamingContext $script:domainDns -CrossRef $crossRef

        $scope.Unhosted | Should -Be @($script:forestDns)
    }

    It 'lists a crossRef whose naming context was not read apart from the partitions' {
        $hidden = [PSCustomObject]@{
            DistinguishedName = "CN=Hidden,CN=Partitions,$script:config"; Attribute = @{}
        }
        $scope = Get-Scope -CrossRef ($script:defaultCrossRef + @($hidden))

        @($scope.Unhosted).Count | Should -Be 0
        $scope.UnreadCrossRef | Should -Be @("CN=Hidden,CN=Partitions,$script:config")
    }

    It 'leaves out the DomainDnsZones partition of another domain and the other partitions' {
        $scope = Get-Scope -NamingContext @($script:domainDns, $script:forestDns,
            'DC=contoso,DC=com', $script:config)

        $scope.SearchBase | Should -Be @('CN=System,DC=child,DC=contoso,DC=com',
            $script:domainDns, $script:forestDns)
        @($scope.Unhosted).Count | Should -Be 0
    }

    It 'gives the read failure as the reason when the crossRefs cannot be read' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'LDAP failed' }
        $state = [PSCustomObject]@{
            Domain           = [PSCustomObject]@{ DnsRoot = 'child.contoso.com' }
            RootDSE          = [PSCustomObject]@{ ConfigurationNamingContext = $script:config }
            ProtocolEvidence = [PSCustomObject]@{ ResolvedServer = 'dc1'; TlsMode = 'Ldaps' }
        }

        $scope = InModuleScope Maester -Parameters @{ State = $state } {
            param($State)
            Get-MtAnssiAdDnsZoneScope -State $State
        }

        $scope.Reason | Should -Match 'LDAP failed'
    }

    It 'gives a reason when no crossRef is visible' {
        $scope = Get-Scope -CrossRef @()

        $scope.Reason | Should -Match 'found no partitions of the forest'
    }

    It 'gives a reason when <Name>' -ForEach @(
        @{ Name = 'the domain was not returned'; Kind = 'noDomain'; Like = '*Domain*not returned*' }
        @{ Name = 'the RootDSE was not returned'; Kind = 'noRoot'; Like = '*RootDSE*not returned*' }
        @{ Name = 'the DNS name of the domain was not read'; Kind = 'noName'; Like = '*DNS name*' }
    ) {
        $state = switch ($Kind) {
            'noDomain' { [PSCustomObject]@{ Domain = $null; RootDSE = @{} } }
            'noRoot' { [PSCustomObject]@{ Domain = @{}; RootDSE = $null } }
            'noName' {
                [PSCustomObject]@{
                    Domain  = [PSCustomObject]@{ DnsRoot = ''; Forest = 'contoso.com' }
                    RootDSE = [PSCustomObject]@{ DefaultNamingContext = 'DC=x' }
                }
            }
        }

        $scope = InModuleScope Maester -Parameters @{ State = $state } {
            param($State)
            Get-MtAnssiAdDnsZoneScope -State $State
        }

        $scope.Reason | Should -BeLike $Like
    }
}
