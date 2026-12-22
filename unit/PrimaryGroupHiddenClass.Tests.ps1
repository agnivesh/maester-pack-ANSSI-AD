BeforeDiscovery {
    $script:check = @(
        @{ Check = 'Test-MtAnssiAdPrimaryGroupBelow1000' }
        @{ Check = 'Test-MtAnssiAdPrimaryGroupModified' }
    )
}

BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    Import-AnssiPackFile -Path "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.031.ps1"
    Import-AnssiPackFile -Path "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.061.ps1"

    $script:normal = '805306368'
    $script:machine = '805306369'

    # An entry of the pack's own search. A value that is $null was not returned.
    function Get-Entry {
        param([string] $Name, [object] $Group = 513, [object] $Class, [object] $AccountType,
            [object] $Uac, [switch] $NoName)
        $value = @{}
        if (-not $NoName) { $value['sAMAccountName'] = @($Name) }
        if ($null -ne $Group) { $value['primaryGroupID'] = @([string]$Group) }
        if ($null -ne $Class) { $value['objectClass'] = @($Class) }
        if ($null -ne $AccountType) { $value['sAMAccountType'] = @([string]$AccountType) }
        if ($null -ne $Uac) { $value['userAccountControl'] = @([string]$Uac) }
        [PSCustomObject]@{
            DistinguishedName = "CN=$Name,OU=Any,DC=contoso,DC=com"; Attribute = $value
        }
    }

    function Invoke-Check {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSReviewUnusedParameter', 'Heuristics',
            Justification = 'The state below uses it.')]
        param([string] $Check, [object[]] $Entry = @(), [object] $Heuristics = '0000000001',
            [switch] $NoConfiguration)
        $configuration = [PSCustomObject]@{ DsHeuristics = $Heuristics }
        if ($NoConfiguration) { $configuration = $null }
        $state = [PSCustomObject]@{
            Configuration    = $configuration
            Computers        = @([PSCustomObject]@{
                    DistinguishedName = 'CN=PC1,OU=Any,DC=contoso,DC=com'; Name = 'PC1'
                    Enabled = $true; PrimaryGroupId = 515; UserAccountControl = 4096
                })
            ProtocolEvidence = [PSCustomObject]@{
                ResolvedServer = 'dc1.contoso.com'; TlsMode = 'Ldaps'
                SkipCertificateCheck = $false; DefaultNamingContext = 'DC=contoso,DC=com'
            }
        }
        $rows = @(Get-Entry -Name 'alice' -Class 'top', 'user' -AccountType $normal -Uac 512) +
        $Entry
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith ({ $rows }.GetNewClosure())
        InModuleScope Maester -Parameters @{ Check = $Check } { param($Check) & $Check }
    }
}

Describe '<Check> and accounts that the class does not show' -ForEach $script:check {
    BeforeEach {
        $script:text = $null
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = $null } }
        Mock Add-MtTestResultDetail -ModuleName Maester {
            $script:text = "$Result$SkippedCustomReason" -replace '\\', ''
        }
    }

    It 'reports a user that hides its class and is in Domain Admins' {
        $eve = Get-Entry -Name 'eve' -Group 512 -AccountType $normal

        Invoke-Check -Check $Check -Entry $eve | Should -Be $false

        $script:text | Should -Match '\| eve \| User \|  \| 512 \| Domain Admins \| 513 or 514 \|'
    }

    It 'reports a user that hides its class and is in a computer group: <Group>' -ForEach @(
        @{ Group = 515 }, @{ Group = 516 }, @{ Group = 521 }
    ) {
        $eve = Get-Entry -Name 'eve' -Group $Group -Uac 512

        Invoke-Check -Check $Check -Entry $eve | Should -Be $false

        $script:text | Should -Match "\| eve \| User \| True \| $Group \|"
    }

    It 'reports a computer that hides its class and is in Domain Users' {
        $pc = Get-Entry -Name 'PC2' -Group 513 -AccountType $machine -Uac 4096

        Invoke-Check -Check $Check -Entry $pc | Should -Be $false

        $script:text | Should -Match '\| PC2 \| Computer \| True \| 513 \| Domain Users \| 515 \|'
    }

    It 'reports a domain controller that hides its class and is in Domain Computers' {
        $dc = Get-Entry -Name 'DC9' -Group 515 -Uac 532480

        Invoke-Check -Check $Check -Entry $dc | Should -Be $false

        $script:text | Should -Match '\| DC9 \| DomainController \| True \| 515 \| Domain Computers \| 516 \|'
    }

    It 'reports an account of unknown type in a group that no type has by default' {
        $odd = Get-Entry -Name 'odd' -Group 512 -NoName

        Invoke-Check -Check $Check -Entry $odd | Should -Be $false

        $script:text | Should -Match ('\| CN=odd,OU=Any,DC=contoso,DC=com \| Unknown \|  \| 512 ' +
            '\| Domain Admins \| 513 or 514 or 515 or 516 or 521 \|')
    }

    It 'does not pass for, and names, an account of unknown type in group <Group>' -ForEach @(
        @{ Group = 516 }, @{ Group = 521 }
    ) {
        $odd = Get-Entry -Name 'odd' -Group $Group

        Invoke-Check -Check $Check -Entry $odd | Should -Be $null

        $script:text | Should -Match '^1 of 3 accounts could not be assessed \(odd\)'
    }

    It 'does not pass for, and names, a user that hides its class and its primary group' {
        $eve = Get-Entry -Name 'eve' -Group $null -AccountType $normal

        Invoke-Check -Check $Check -Entry $eve | Should -Be $null

        $script:text | Should -Match '^1 of 3 accounts could not be assessed \(eve\)'
    }

    It 'names at most ten accounts that it could not assess' {
        $entry = 10..21 | ForEach-Object {
            Get-Entry -Name "u$_" -Group $null -Class 'top', 'user' }

        Invoke-Check -Check $Check -Entry $entry | Should -Be $null

        $script:text | Should -Match '\(u10, .*u19 and 2 more\)'
    }

    It 'still reports a finding when an account of unknown type cannot be judged' {
        $entry = @((Get-Entry -Name 'odd' -Group 516)
            (Get-Entry -Name 'eve' -Group 512 -Class 'top', 'user'))

        Invoke-Check -Check $Check -Entry $entry | Should -Be $false

        $script:text | Should -Match '1 of 4 accounts could not be assessed \(odd\)'
    }

    It 'passes for a user that hides its class and has the default group' {
        $bob = Get-Entry -Name 'bob' -Group 513 -AccountType $normal

        Invoke-Check -Check $Check -Entry $bob | Should -Be $true

        $script:text | Should -Match '3 accounts \(1 computer, 2 user\)'
    }

    It 'judges a computer that Maester returned only once' {
        $pc = Get-Entry -Name 'PC1' -Group 516 -Class 'top', 'user', 'computer'

        Invoke-Check -Check $Check -Entry $pc | Should -Be $true

        $script:text | Should -Match '2 accounts \(1 computer, 1 user\)'
    }

    It 'leaves out an object that is neither a user nor a computer' {
        $other = Get-Entry -Name 'thing' -Group 512 -Class 'top', 'contact'

        Invoke-Check -Check $Check -Entry $other | Should -Be $true
    }

    It 'says in a passing result what it cannot see' {
        Invoke-Check -Check $Check | Should -Be $true

        $text = $script:text
        $text | Should -Match 'hides its class and also its primary group or its account type'
        $text | Should -Match 'Objects in a container whose contents the identity may not list'
        $text | Should -Not -Match 'List Object mode'
    }

    It 'does not pass in List Object mode' {
        Invoke-Check -Check $Check -Heuristics '001' | Should -Be $null

        $script:text | Should -Match '^List Object mode is enabled'
    }

    It 'does not pass when Maester did not return the configuration' {
        Invoke-Check -Check $Check -NoConfiguration | Should -Be $null

        $script:text | Should -Match '^Maester did not return the Configuration partition'
    }

    It 'passes without a List Object note when dSHeuristics has no value' {
        Invoke-Check -Check $Check -Heuristics $null | Should -Be $true

        $script:text | Should -Not -Match 'List Object mode'
    }
}
