BeforeDiscovery {
    # Every check that judges a list of objects, and the change that gives the directory of
    # Get-DirectoryFixture the defect that the check looks for.
    $script:check = @(
        @{ Id = '006'; Break = { $args[0].Controller.UserAccountControl = 4096 } }
        @{ Id = '007'; Break = {
                $args[0].Controller.OperatingSystem = 'Windows Server 2008 R2 Standard' } }
        @{ Id = '011'; Break = { $args[0].User.TrustedForDelegation = $true } }
        @{ Id = '019'; Break = { $args[0].Controller.PasswordLastSet = $args[0].LongAgo } }
        @{ Id = '020'; Break = { $args[0].Controller.LastLogonDate = $args[0].LongAgo } }
        @{ Id = '035'; Break = { $args[0].State.Trusts = @(Get-TrustFixture 2 0) } }
        @{ Id = '036'; Break = { $args[0].State.Trusts = @(Get-TrustFixture 2 0x48) } }
        @{ Id = '037'; Break = {
                foreach ($account in $args[0].User, $args[0].Server, $args[0].Cluster) {
                    $account.PasswordLastSet = $args[0].LongAgo
                    $account.LastLogonDate = $args[0].LongAgo
                } } }
        @{ Id = '040'; Break = { $args[0].Row.Attribute['msDS-SupportedEncryptionTypes'] = @('28') } }
        @{ Id = '041'; Break = { $args[0].User.PasswordNeverExpires = $true } }
        @{ Id = '043'; Break = { $args[0].User.UseDESKeyOnly = $true } }
        @{ Id = '044'; Break = { $args[0].User.DoesNotRequirePreAuth = $true } }
        @{ Id = '046'; Break = { $args[0].Server.PasswordLastSet = $args[0].LongAgo } }
        @{ Id = '047'; Break = { $args[0].Cluster.PasswordLastSet = $args[0].LongAgo } }
        @{ Id = '053'; Break = { $args[0].User.SidHistory = @('S-1-5-32-544') } }
        @{ Id = '054'; Break = { $args[0].State.DfsrSubscriptions = @() } }
        @{ Id = '055'; Break = {
                $args[0].User.UserAccountControl = 0x820
                $args[0].User.PasswordLastSet = $args[0].LongAgo } }
        @{ Id = '059'; Break = { $args[0].Server.LastLogonDate = $args[0].LongAgo } }
        @{ Id = '060'; Break = { $args[0].Server.PasswordLastSet = $args[0].LongAgo } }
        @{ Id = '070'; Break = { $args[0].User.SidHistory = @('S-1-5-21-9-9-9-1104') } }
        @{ Id = '071'; Break = { $args[0].State.Trusts = @(Get-TrustFixture 1 0x800) } }
    )
}

BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }

    function Get-TrustFixture {
        param([int] $Direction, [int] $Attributes)
        [PSCustomObject]@{
            TrustPartner   = 'partner.example'; TrustType = 2
            TrustDirection = $Direction; TrustAttributes = $Attributes
        }
    }

    function Get-AccountFixture {
        param([string] $Name, [int] $Rid, [int] $Uac, [int] $Group, [string] $System = '',
            [string[]] $Spn = @())
        $now = (Get-Date).ToUniversalTime()
        [PSCustomObject]@{
            Name                   = $Name
            SamAccountName         = $Name
            DistinguishedName      = "CN=$Name,OU=All,DC=contoso,DC=com"
            Sid                    = "S-1-5-21-1-2-3-$Rid"
            Enabled                = $true
            UserAccountControl     = $Uac
            PrimaryGroupId         = $Group
            OperatingSystem        = $System
            OperatingSystemVersion = '10.0 (20348)'
            ServicePrincipalName   = $Spn
            TrustedForDelegation   = $false
            PasswordNeverExpires   = $false
            UseDESKeyOnly          = $false
            DoesNotRequirePreAuth  = $false
            SidHistory             = @()
            PasswordLastSet        = $now.AddDays(-10)
            LastLogonDate          = $now.AddDays(-1)
            Created                = $now.AddDays(-3000)
        }
    }

    # A directory in which every check of the list passes.
    function Get-DirectoryFixture {
        $system = 'Windows Server 2022 Standard'
        $controller = Get-AccountFixture -Name 'DC1' -Rid 1000 -Uac 532480 -Group 516 -System $system
        $server = Get-AccountFixture -Name 'SRV1' -Rid 1101 -Uac 4096 -Group 515 -System $system
        $cluster = Get-AccountFixture -Name 'CLU1' -Rid 1102 -Uac 4096 -Group 515 `
            -Spn 'MSClusterVirtualServer/CLU1'
        $user = Get-AccountFixture -Name 'alice' -Rid 1103 -Uac 512 -Group 513
        [PSCustomObject]@{
            Controller = $controller; Server = $server; Cluster = $cluster; User = $user
            LongAgo    = (Get-Date).ToUniversalTime().AddYears(-4)
            Row        = [PSCustomObject]@{
                DistinguishedName = $controller.DistinguishedName
                Attribute         = @{
                    'msDS-SupportedEncryptionTypes' = @('24'); userAccountControl = @('532480') }
            }
            State      = [PSCustomObject]@{
                Domain            = [PSCustomObject]@{
                    DomainSID = 'S-1-5-21-1-2-3'; DnsRoot = 'contoso.com'; Forest = 'contoso.com' }
                Users             = @($user)
                Computers         = @($controller, $server, $cluster)
                Groups            = @()
                ServiceAccounts   = @()
                Trusts            = @()
                DomainControllers = @([PSCustomObject]@{
                        Name = 'DC1'; IsReadOnly = $false
                        ServerReference = $controller.DistinguishedName })
                DfsrSubscriptions = @([PSCustomObject]@{
                        DistinguishedName = 'CN=SYSVOL Subscription,CN=Domain System Volume,' +
                        "CN=DFSR-LocalSettings,$($controller.DistinguishedName)" })
                Configuration     = [PSCustomObject]@{ DsHeuristics = '0' }
                ProtocolEvidence  = [PSCustomObject]@{ DefaultNamingContext = 'DC=contoso,DC=com' }
            }
        }
    }

    function Use-Directory {
        param([Parameter(Mandatory)] [object] $Directory)
        $state = $Directory.State
        $row = $Directory.Row
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith ({ $row }.GetNewClosure())
    }

    function Invoke-Check {
        param([Parameter(Mandatory)] [string] $Id)
        $path = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.$Id.ps1"
        Import-AnssiPackFile -Path $path
        $name = (Select-String -LiteralPath $path -Pattern '^\W*function (\S+)').Matches[0].Groups[1].Value
        & (Get-Module -Name Maester) { param($Command) & $Command } $name
    }
}

Describe 'List Object mode and MP.ANSSI.<Id>' -ForEach $script:check {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = $null } }
        Mock Get-MtAnssiAdCurrentIdentity -ModuleName Maester -MockWith { 'CONTOSO\scanner' }
        Mock Read-MtAnssiAdManagedServiceAccount -ModuleName Maester -MockWith {
            [PSCustomObject]@{ Account = @(); Reason = '' } }
        Mock Read-MtAnssiAdSysvolMigration -ModuleName Maester -MockWith {
            [PSCustomObject]@{
                Reason = ''; GlobalFlag = '48'; Local = @(); FrsMemberCount = 0; Note = '' } }
        Mock Get-MtAnssiAdPrivilegedAccount -ModuleName Maester -MockWith {
            [PSCustomObject]@{
                Reason = ''; Complete = $true; ReadNote = ''; Account = @(); Group = @()
                Index = @{ ByDn = @{} }; Unresolved = @(); UnknownPrimaryGroup = 0; Gap = @()
                ListObjectGap = '' } }
        $script:directory = Get-DirectoryFixture
    }

    It 'passes without a word about the mode when dSHeuristics leaves it off' {
        Use-Directory -Directory $script:directory

        Invoke-Check -Id $Id | Should -BeTrue
        Should -Invoke @script:detail -ParameterFilter {
            $Result -and $Result -notmatch 'List Object|\\$'
        }
        Should -Invoke Get-MtADDomainState -ModuleName Maester -Times 1 -Exactly -ParameterFilter {
            $Categories -contains 'Configuration'
        }
    }

    It 'passes without a List Object note when dSHeuristics returned no value' {
        $script:directory.State.Configuration.DsHeuristics = $null
        Use-Directory -Directory $script:directory

        Invoke-Check -Id $Id | Should -BeTrue
        Should -Invoke @script:detail -ParameterFilter {
            $Result -and $Result -notmatch 'List Object'
        }
    }

    It 'is skipped when <Name>, as an object may be hidden' -ForEach @(
        @{ Name = 'the mode is on'; Configuration = [PSCustomObject]@{ DsHeuristics = '001' } }
        @{ Name = 'Maester returned no configuration'; Configuration = $null }
    ) {
        $script:directory.State.Configuration = $Configuration
        Use-Directory -Directory $script:directory

        Invoke-Check -Id $Id | Should -BeNullOrEmpty
        Should -Invoke @script:detail -ParameterFilter {
            $SkippedCustomReason -match 'List Object mode'
        }
    }

    It 'still fails for what it finds when the mode is on, and says that more may exist' {
        $script:directory.State.Configuration.DsHeuristics = '001'
        . $Break $script:directory
        Use-Directory -Directory $script:directory

        Invoke-Check -Id $Id | Should -BeFalse
        Should -Invoke @script:detail -ParameterFilter {
            $Result -match 'may be hidden from search results'
        }
    }
}

Describe 'A check of servers or clusters when none is visible' {
    It 'names List Object mode in the reason of MP.ANSSI.<Id> when <Name>' -ForEach @(
        foreach ($id in '046', '047', '059', '060') {
            @{ Id = $id; Name = 'the mode is on'
                Configuration = [PSCustomObject]@{ DsHeuristics = '001' } }
            @{ Id = $id; Name = 'Maester returned no configuration'; Configuration = $null }
        }
    ) {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
        $directory = Get-DirectoryFixture
        $directory.State.Computers = @($directory.Controller)
        $directory.State.Configuration = $Configuration
        Use-Directory -Directory $directory

        Invoke-Check -Id $Id | Should -BeNullOrEmpty
        Should -Invoke @script:detail -ParameterFilter {
            $SkippedCustomReason -match 'No enabled (cluster|server) .*List Object mode'
        }
    }
}
