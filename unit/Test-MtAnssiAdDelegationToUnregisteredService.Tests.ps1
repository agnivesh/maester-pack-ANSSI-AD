BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.102.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdDelegationToUnregisteredService {
        InModuleScope Maester { Test-MtAnssiAdDelegationToUnregisteredService }
    }

    $script:detail = @{
        CommandName = 'Add-MtTestResultDetail'
        ModuleName  = 'Maester'
        Times       = 1
        Exactly     = $true
    }
    $script:config = 'CN=Configuration,DC=contoso,DC=com'
    $script:evidence = [PSCustomObject]@{
        ResolvedServer = 'dc1.contoso.com'; TlsMode = 'Ldaps'
        SkipCertificateCheck = $false; DefaultNamingContext = 'DC=contoso,DC=com'
    }

    function Get-Row {
        param(
            [string] $Name = 'svc_app',
            [AllowNull()] [string[]] $Target = @('cifs/ghost.contoso.com'),
            [string] $Uac = '512',
            [string] $Class = 'user'
        )
        $values = @{
            sAMAccountName = @($Name); userAccountControl = @($Uac)
            objectClass    = @('top', $Class)
        }
        if ($null -ne $Target) { $values['msDS-AllowedToDelegateTo'] = $Target }
        [PSCustomObject]@{
            DistinguishedName = "CN=$Name,OU=Apps,DC=contoso,DC=com"
            Attribute         = $values
        }
    }

    # Holder: names held by an account of the domain. The search for them returns one row with all.
    # Any search that is not mocked here throws.
    function Use-Ad {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', '',
            Justification = 'The mocks use the parameters through GetNewClosure.')]
        param(
            [object[]] $Row = @(Get-Row),
            [string[]] $Holder = @(),
            [string[]] $MappingValue = @('host=cifs,http,ldap'),
            [string[]] $Domain = @('S-1-5-21-1-2-3'),
            [string] $ForestReason = '',
            [string] $DsHeuristics = '0',
            [string] $Fail = ''
        )
        $state = [PSCustomObject]@{
            Domain           = [PSCustomObject]@{ DnsRoot = 'contoso.com' }
            RootDSE          = [PSCustomObject]@{ ConfigurationNamingContext = $script:config }
            Configuration    = [PSCustomObject]@{ DsHeuristics = $DsHeuristics }
            ProtocolEvidence = $script:evidence
        }
        $forest = [PSCustomObject]@{ Sid = $Domain; Reason = $ForestReason }
        $held = [PSCustomObject]@{
            DistinguishedName = 'CN=Holder,DC=contoso,DC=com'
            Attribute         = @{ servicePrincipalName = $Holder }
        }
        $mapping = [PSCustomObject]@{
            DistinguishedName = "CN=Directory Service,CN=Windows NT,CN=Services,$script:config"
            Attribute         = @{ sPNMappings = $MappingValue }
        }
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
        Mock Get-MtAnssiAdForestDomainSid -ModuleName Maester `
            -MockWith ({ $forest }.GetNewClosure())
        $script:ad = @{
            Row = $Row; Holder = $Holder; Held = $held; Mapping = $mapping; Fail = $Fail
        }
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith {
            $ad = $script:ad
            if ($ad.Fail -and $Filter -like "$($ad.Fail)*") { throw 'the search failed' }
            if ($Filter -eq '(msDS-AllowedToDelegateTo=*)') { return $ad.Row }
            if ($SearchBase -like 'CN=Directory Service*') { return $ad.Mapping }
            if ($Filter -like '(|(servicePrincipalName=*') {
                if ($ad.Holder.Count -gt 0) { return $ad.Held }
                return
            }
            throw "Unmocked search: $Filter"
        }
    }
}

Describe 'Test-MtAnssiAdDelegationToUnregisteredService' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = $null } }
        Mock Get-MtAnssiAdCurrentIdentity -ModuleName Maester -MockWith { 'CONTOSO\scanner' }
    }

    Context 'a domain where the answer can be told' {
        It 'fails for a target that nobody holds, and names the account and the target' {
            Use-Ad

            Test-MtAnssiAdDelegationToUnregisteredService | Should -BeFalse
            Should -Invoke @detail -ParameterFilter {
                $Result -match '1 accounts delegate to 1 service principal names' -and
                $Result -match 'svc\\_app' -and $Result -match 'cifs/ghost\.contoso\.com' -and
                $Result -match 'SPN-jacking' -and $Result -match 'CONTOSO\\\\scanner'
            }
        }

        It 'passes when no account has constrained delegation' {
            Use-Ad -Row @()

            Test-MtAnssiAdDelegationToUnregisteredService | Should -BeTrue
            Should -Invoke @detail -ParameterFilter { $Result -match 'No account has constrained' }
        }

        It 'passes when an account holds the target, or its HOST alias' -ForEach @(
            @{ Holder = 'cifs/ghost.contoso.com' }
            @{ Holder = 'HOST/GHOST.contoso.com' }
        ) {
            Use-Ad -Holder $Holder

            Test-MtAnssiAdDelegationToUnregisteredService | Should -BeTrue
            Should -Invoke @detail -ParameterFilter { $Result -match 'is held by an account' }
        }

        It 'fails for a mixed list, and lists only the unheld target' {
            $row = Get-Row -Target @('cifs/ghost.contoso.com', 'cifs/real.contoso.com')
            Use-Ad -Row $row -Holder 'host/real.contoso.com'

            Test-MtAnssiAdDelegationToUnregisteredService | Should -BeFalse
            Should -Invoke @detail -ParameterFilter {
                $Result -match 'ghost\.contoso\.com' -and $Result -notmatch 'real\.contoso\.com'
            }
        }

        It 'counts a name that two accounts delegate to once' {
            Use-Ad -Row @((Get-Row -Name 'a'), (Get-Row -Name 'b'))

            Test-MtAnssiAdDelegationToUnregisteredService | Should -BeFalse
            Should -Invoke @detail -ParameterFilter {
                $Result -match '2 accounts delegate to 1 service principal names'
            }
        }

        It 'escapes markdown in the account name' {
            Use-Ad -Row @(Get-Row -Name '[x](http://evil)')

            Test-MtAnssiAdDelegationToUnregisteredService | Should -BeFalse
            Should -Invoke @detail -ParameterFilter {
                $Result -match '\\\[x\\\]' -and $Result -notmatch '(?<!\\)\[x\]\(http'
            }
        }

        It 'reports a disabled account and a computer account too' {
            $rows = @((Get-Row -Name 'old' -Uac '514'), (Get-Row -Name 'PC1$' -Class 'computer'))
            Use-Ad -Row $rows

            Test-MtAnssiAdDelegationToUnregisteredService | Should -BeFalse
            Should -Invoke @detail -ParameterFilter {
                $Result -match '2 accounts delegate' -and $Result -match 'false' -and
                $Result -match 'Computer'
            }
        }
    }

    Context 'what is not assessed' {
        It 'fails for a ghost and counts the targets that could not be settled' {
            $row = Get-Row -Target @('cifs/ghost.contoso.com', 'cifs/x.fabrikam.com')
            Use-Ad -Row $row

            Test-MtAnssiAdDelegationToUnregisteredService | Should -BeFalse
            Should -Invoke @detail -ParameterFilter {
                $Result -match '1 delegation targets .* were not assessed' -and
                $Result -match 'outside the DNS name'
            }
        }

        It 'is skipped for a target outside the namespace of the domain' {
            Use-Ad -Row @(Get-Row -Target 'cifs/x.fabrikam.com')

            Test-MtAnssiAdDelegationToUnregisteredService | Should -BeNullOrEmpty
            Should -Invoke @detail -ParameterFilter { $SkippedCustomReason -match 'outside' }
        }

        It 'is skipped, not failed, when the forest has other domains' {
            Use-Ad -Domain @('S-1-5-21-1-2-3', 'S-1-5-21-4-5-6')

            Test-MtAnssiAdDelegationToUnregisteredService | Should -BeNullOrEmpty
            Should -Invoke @detail -ParameterFilter { $SkippedCustomReason -match 'other domains' }
        }

        It 'still passes in a forest of several domains when every target is held' {
            Use-Ad -Domain @('S-1-5-21-1-2-3', 'S-1-5-21-4-5-6') -Holder 'cifs/ghost.contoso.com'

            Test-MtAnssiAdDelegationToUnregisteredService | Should -BeTrue
        }

        It 'is skipped when the domains of the forest could not be read' {
            Use-Ad -ForestReason 'a cross-reference came back without a usable SID'

            Test-MtAnssiAdDelegationToUnregisteredService | Should -BeNullOrEmpty
            Should -Invoke @detail -ParameterFilter {
                $SkippedCustomReason -match 'domains were not read' -and
                $SkippedCustomReason -match 'cross-reference came back without a usable SID'
            }
        }

        It 'passes when sPNMappings returned nothing and every target is held as written' {
            Use-Ad -MappingValue @() -Holder 'cifs/ghost.contoso.com'

            Test-MtAnssiAdDelegationToUnregisteredService | Should -BeTrue
        }

        It 'is skipped, with the reason, when sPNMappings was not read: <Match>' -ForEach @(
            @{ Value = @(); Match = 'returned no value' }
            @{ Value = @('nonsense'); Match = 'no usable' }
        ) {
            Use-Ad -MappingValue $Value

            Test-MtAnssiAdDelegationToUnregisteredService | Should -BeNullOrEmpty
            $script:want = $Match
            Should -Invoke @detail -ParameterFilter {
                $SkippedCustomReason -match 'sPNMappings' -and
                $SkippedCustomReason -match $script:want
            }
        }

        It 'is skipped when a row came back without its targets, and fails with a ghost' -ForEach @(
            @{ Ghost = $false; Expected = $null }
            @{ Ghost = $true; Expected = $false }
        ) {
            $rows = @(Get-Row -Target $null)
            if ($Ghost) { $rows += Get-Row }
            Use-Ad -Row $rows -Holder $(if (-not $Ghost) { 'x/y' } else { @() })

            Test-MtAnssiAdDelegationToUnregisteredService | Should -Be $Expected
            Should -Invoke @detail -ParameterFilter {
                "$Result$SkippedCustomReason" -match '1 accounts were returned without'
            }
        }
    }

    Context 'the list of targets that were not assessed' {
        BeforeAll {
            function Get-Outside {
                param([int] $Count)
                $target = 1..$Count | ForEach-Object { "cifs/h$_.fabrikam.com" }
                if ($Count -eq 0) { $target = @('cifs/held.contoso.com') }
                Get-Row -Target $target
            }
        }

        It 'lists <Count> targets, and says how many more' -ForEach @(
            @{ Count = 0; Lines = 0; More = $false }
            @{ Count = 10; Lines = 10; More = $false }
            @{ Count = 11; Lines = 10; More = $true }
        ) {
            Use-Ad -Row @(Get-Outside -Count $Count) -Holder 'cifs/held.contoso.com'

            $verdict = Test-MtAnssiAdDelegationToUnregisteredService

            if ($Count -eq 0) { $verdict | Should -BeTrue; return }
            $verdict | Should -BeNullOrEmpty
            $script:want = @{ Lines = $Lines; More = $More }
            Should -Invoke @detail -ParameterFilter {
                @([regex]::Matches($SkippedCustomReason, '(?m)^- svc\\_app -> ')).Count -eq
                $script:want.Lines -and
                ($SkippedCustomReason -match '- and 1 more') -eq $script:want.More
            }
        }

        It 'escapes markdown in the target' {
            Use-Ad -Row @(Get-Row -Target 'cifs/[x](evil).fabrikam.com')

            Test-MtAnssiAdDelegationToUnregisteredService | Should -BeNullOrEmpty
            Should -Invoke @detail -ParameterFilter {
                $SkippedCustomReason -match '\\\[x\\\]' -and
                $SkippedCustomReason -notmatch '(?<!\\)\[x\]\(evil'
            }
        }
    }

    Context 'a port or an instance name, and the accounts that are not read' {
        It 'passes when the HOST name has the same <Case>' -ForEach @(
            @{ Case = 'port'; Target = 'cifs/app.contoso.com:445'
                Held = 'host/app.contoso.com:445' }
            @{ Case = 'instance'; Target = 'cifs/app.contoso.com/inst'
                Held = 'host/app.contoso.com/inst' }
        ) {
            Use-Ad -Row @(Get-Row -Target $Target) -Holder $Held

            Test-MtAnssiAdDelegationToUnregisteredService | Should -BeTrue
        }

        It 'is skipped when only the HOST name without the <Case> is held' -ForEach @(
            @{ Case = 'port'; Target = 'cifs/app.contoso.com:445' }
            @{ Case = 'instance'; Target = 'cifs/app.contoso.com/inst' }
        ) {
            Use-Ad -Row @(Get-Row -Target $Target) -Holder 'host/app.contoso.com'

            Test-MtAnssiAdDelegationToUnregisteredService | Should -BeNullOrEmpty
            Should -Invoke @detail -ParameterFilter {
                $SkippedCustomReason -match 'without the port or instance' -and
                $SkippedCustomReason -match 'does not document' -and
                $SkippedCustomReason -notmatch 'were counted as held'
            }
        }

        It 'is skipped for a HOST name with a port when only the name without it is held' {
            Use-Ad -Row @(Get-Row -Target 'HOST/app.contoso.com:445') -Holder 'host/app.contoso.com'

            Test-MtAnssiAdDelegationToUnregisteredService | Should -BeNullOrEmpty
            Should -Invoke @detail -ParameterFilter {
                $SkippedCustomReason -match 'without the port or instance'
            }
        }

        It 'passes for a target with a trailing dot when the same form is held: <Held>' -ForEach @(
            @{ Held = 'cifs/app.contoso.com.' }
            @{ Held = 'host/app.contoso.com.' }
        ) {
            Use-Ad -Row @(Get-Row -Target 'cifs/app.contoso.com.') -Holder $Held

            Test-MtAnssiAdDelegationToUnregisteredService | Should -BeTrue
        }

        It 'is skipped, never a finding, when only the other dot form is held: <Target>' -ForEach @(
            @{ Target = 'cifs/app.contoso.com.'; Held = 'host/app.contoso.com' }
            @{ Target = 'cifs/app.contoso.com.'; Held = 'cifs/app.contoso.com' }
            @{ Target = 'cifs/app.contoso.com'; Held = 'host/app.contoso.com.' }
            @{ Target = 'cifs/app.contoso.com'; Held = 'cifs/app.contoso.com.' }
        ) {
            Use-Ad -Row @(Get-Row -Target $Target) -Holder $Held

            Test-MtAnssiAdDelegationToUnregisteredService | Should -BeNullOrEmpty
            Should -Invoke @detail -ParameterFilter { $SkippedCustomReason -match 'trailing dot' }
        }

        It 'does not turn a value without a service class into a finding' {
            Use-Ad -Row @(Get-Row -Target '/ghost.contoso.com')

            Test-MtAnssiAdDelegationToUnregisteredService | Should -BeNullOrEmpty
            Should -Invoke @detail -ParameterFilter { $SkippedCustomReason -match 'service class' }
        }

        It 'passes for a plain target that is held through HOST' {
            Use-Ad -Row @(Get-Row -Target 'cifs/app.contoso.com') -Holder 'host/app.contoso.com'

            Test-MtAnssiAdDelegationToUnregisteredService | Should -BeTrue
        }

        It 'says in every verdict that accounts of other domains are not read' -ForEach @(
            @{ Holder = 'cifs/ghost.contoso.com' }
            @{ Holder = @() }
        ) {
            Use-Ad -Holder $Holder

            $null = Test-MtAnssiAdDelegationToUnregisteredService
            Should -Invoke @detail -ParameterFilter {
                "$Result$SkippedCustomReason" -match 'Accounts of other domains that delegate'
            }
        }
    }

    Context 'List Object mode and failures' {
        It 'is skipped when the mode is on, and lists the names that were not found' {
            Use-Ad -DsHeuristics '001'

            Test-MtAnssiAdDelegationToUnregisteredService | Should -BeNullOrEmpty
            Should -Invoke @detail -ParameterFilter {
                $SkippedCustomReason -match 'List Object mode is enabled' -and
                $SkippedCustomReason -match 'ghost\.contoso\.com'
            }
        }

        It 'is skipped when the mode is on, even if every target is held' {
            Use-Ad -DsHeuristics '001' -Holder 'cifs/ghost.contoso.com'

            Test-MtAnssiAdDelegationToUnregisteredService | Should -BeNullOrEmpty
            Should -Invoke @detail -ParameterFilter {
                $SkippedCustomReason -match 'List Object mode is enabled'
            }
        }

        It 'is skipped, with the error, when a search fails' -ForEach @(
            @{ Fail = '(msDS-AllowedToDelegateTo' }
            @{ Fail = '(|(servicePrincipalName' }
        ) {
            Use-Ad -Fail $Fail

            Test-MtAnssiAdDelegationToUnregisteredService | Should -BeNullOrEmpty
            Should -Invoke @detail -ParameterFilter {
                $SkippedCustomReason -match 'the search failed' -and
                $SkippedCustomReason -match 'not assessed'
            }
        }

        It 'is skipped, not thrown, when the domain has no DNS name' {
            Use-Ad
            $state = [PSCustomObject]@{
                Domain = [PSCustomObject]@{ DnsRoot = '' }
                RootDSE = [PSCustomObject]@{ ConfigurationNamingContext = $script:config }
                Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
                ProtocolEvidence = $script:evidence
            }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdDelegationToUnregisteredService | Should -BeNullOrEmpty
            Should -Invoke @detail -ParameterFilter { $SkippedCustomReason -match 'DNS name' }
        }

        It 'is skipped when Maester did not return the domain' {
            Use-Ad
            $state = [PSCustomObject]@{ Domain = $null; RootDSE = [PSCustomObject]@{} }
            Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())

            Test-MtAnssiAdDelegationToUnregisteredService | Should -BeNullOrEmpty
            Should -Invoke @detail -ParameterFilter { $SkippedCustomReason -match 'Domain' }
        }
    }
}
