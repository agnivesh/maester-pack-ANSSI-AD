BeforeDiscovery {
    $script:check = @(
        @{ Check = 'Test-MtAnssiAdServerStalePassword90Day'; Date = 'PasswordLastSet' }
        @{ Check = 'Test-MtAnssiAdServerInactive'; Date = 'LastLogonDate' }
        @{ Check = 'Test-MtAnssiAdServerStalePassword45Day'; Date = 'PasswordLastSet' }
    )
}

BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    foreach ($id in '046', '059', '060') {
        Import-AnssiPackFile -Path "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.$id.ps1"
    }

    # Maester gives an empty text, not $null, for an operatingSystem that it did not read.
    function Get-Computer {
        param([string] $Name, [string] $System = '', [object] $Age = 1, [object] $Enabled = $true,
            [int] $Group = 515, [string[]] $Spn = @())
        $date = $null
        if ($null -ne $Age) { $date = (Get-Date).ToUniversalTime().AddDays(-$Age) }
        [PSCustomObject]@{
            DistinguishedName = "CN=$Name,OU=Any,DC=contoso,DC=com"; Name = $Name
            SamAccountName = "$Name$"; OperatingSystem = $System; ServicePrincipalName = $Spn
            PrimaryGroupId = $Group; Enabled = $Enabled
            PasswordLastSet = $date; LastLogonDate = $date
        }
    }

    # A standalone managed service account, as the pack's own search returns it.
    function Get-ManagedRow {
        param([string] $Name)
        [PSCustomObject]@{
            DistinguishedName = "CN=$Name,OU=Any,DC=contoso,DC=com"
            Attribute         = @{
                sAMAccountName = @("$Name$"); userAccountControl = @('4096')
                objectClass = @('top', 'computer', 'msDS-ManagedServiceAccount')
                pwdLastSet = @('133000000000000000')
            }
        }
    }

    function Invoke-Check {
        param([string] $Check, [object[]] $Computer, [string] $ControllerSystem = 'Windows Server',
            [AllowNull()] [object[]] $ServiceAccount = @(), [object[]] $Row = @(),
            [switch] $FailSearch)
        if ($FailSearch) {
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'bind failed' }
        } else {
            $rows = $Row
            Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith ({ $rows }.GetNewClosure())
        }
        $state = [PSCustomObject]@{
            Configuration = [PSCustomObject]@{ DsHeuristics = '0' }
            ProtocolEvidence = [PSCustomObject]@{
                ResolvedServer = 'dc1.contoso.com'; TlsMode = 'Ldaps'
                SkipCertificateCheck = $false; DefaultNamingContext = 'DC=contoso,DC=com' }
            RootDSE = [PSCustomObject]@{ DefaultNamingContext = 'DC=contoso,DC=com' }
            Computers = @(
                Get-Computer -Name 'DC1' -System $ControllerSystem -Group 516 -Age 500
                $Computer
            )
            DomainControllers = @()
            ServiceAccounts = $ServiceAccount
        }
        Mock Get-MtADDomainState -ModuleName Maester -MockWith ({ $state }.GetNewClosure())
        InModuleScope Maester -Parameters @{ Check = $Check } { param($Check) & $Check }
    }
}

Describe '<Check> and computers without an operating system' -ForEach $script:check {
    BeforeEach {
        $script:text = $null
        Mock Add-MtTestResultDetail -ModuleName Maester {
            $script:text = "$Result$SkippedCustomReason" -replace '\\', ''
            $script:raw = "$Result$SkippedCustomReason"
        }
        $script:good = Get-Computer -Name 'SRV1' -System 'Windows Server 2022'
        Mock Get-MtSession -ModuleName Maester -MockWith { @{ ADCredential = $null } }
        Mock Get-MtAnssiAdCurrentIdentity -ModuleName Maester -MockWith { 'CONTOSO\scanner' }
    }

    It 'passes and names a computer whose date is <Label>' -ForEach @(
        @{ Label = 'too old'; Age = 200 }, @{ Label = 'absent'; Age = $null }
    ) {
        $computer = @($good, (Get-Computer -Name 'HID1' -Age $Age))

        Invoke-Check -Check $Check -Computer $computer | Should -Be $true

        $script:text | Should -Match '(?s)^All 1 enabled servers .* 1 computers .*HID1\$'
        $script:text | Should -Match 'may be servers'
    }

    It 'names a computer whose enabled state was not read either' {
        $computer = @($good, (Get-Computer -Name 'HID1' -Age 200 -Enabled $null))

        Invoke-Check -Check $Check -Computer $computer | Should -Be $true

        $script:text | Should -Match 'HID1\$'
    }

    It 'says nothing of a computer that would be no finding: <Label>' -ForEach @(
        @{ Label = 'recent date'; Given = @{ Age = 5 } }
        @{ Label = 'disabled'; Given = @{ Age = 500; Enabled = $false } }
        @{ Label = 'domain controller'; Given = @{ Age = 500; Group = 521 } }
        @{ Label = 'cluster'; Given = @{ Age = 500; Spn = 'MSClusterVirtualServer/HID1' } }
        @{ Label = 'workstation'; Given = @{ Age = 500; System = 'Windows 11 Pro' } }
    ) {
        $computer = @($good, (Get-Computer -Name 'HID1' @Given))

        Invoke-Check -Check $Check -Computer $computer | Should -Be $true

        $script:text | Should -Match '^All 1 enabled servers [^.]*\.$'
    }

    It 'leaves out a managed service account, whatever the case of its name' {
        $computer = @($good, (Get-Computer -Name 'HID1' -Age 200),
            (Get-Computer -Name 'GMSA1' -Age 200))
        $listed = [PSCustomObject]@{ DistinguishedName = 'cn=gmsa1,ou=any,dc=CONTOSO,dc=com' }

        Invoke-Check -Check $Check -Computer $computer -ServiceAccount $listed | Should -Be $true

        $script:text | Should -Match '(?s) 1 computers .*HID1\$'
        $script:text | Should -Not -Match 'GMSA1'
    }

    It 'leaves out a standalone managed service account that the search finds' {
        $computer = @($good, (Get-Computer -Name 'HID1' -Age 200),
            (Get-Computer -Name 'MSA1' -Age 200))

        Invoke-Check -Check $Check -Computer $computer -Row @(Get-ManagedRow -Name 'MSA1') |
            Should -Be $true

        $script:text | Should -Match '(?s) 1 computers .*HID1\$'
        $script:text | Should -Not -Match 'MSA1'
        Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly
    }

    It 'names no computer and makes no note when every one in doubt is a managed account' {
        $computer = @($good, (Get-Computer -Name 'MSA1' -Age 200))

        Invoke-Check -Check $Check -Computer $computer -Row @(Get-ManagedRow -Name 'MSA1') |
            Should -Be $true

        $script:text | Should -Match '^All 1 enabled servers [^.]*\.$'
    }

    It 'makes no search when no computer is in doubt' {
        Invoke-Check -Check $Check -Computer $good | Should -Be $true

        Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 -Exactly
    }

    It 'lists the computers and says so when the search for managed accounts fails' {
        $computer = @($good, (Get-Computer -Name 'MSA1' -Age 200))

        Invoke-Check -Check $Check -Computer $computer -FailSearch | Should -Be $true

        $script:text | Should -Match 'MSA1\$'
        $script:text | Should -Match 'search for standalone managed service accounts failed'
        $script:text | Should -Match 'bind failed'
    }

    It 'leaves nobody out when the service accounts are <Label>' -ForEach @(
        @{ Label = 'not returned'; Listed = $null }, @{ Label = 'none'; Listed = @() }
    ) {
        $computer = @($good, (Get-Computer -Name 'GMSA1' -Age 200))

        Invoke-Check -Check $Check -Computer $computer -ServiceAccount $Listed | Should -Be $true

        $script:text | Should -Match 'GMSA1\$'
    }

    It 'lists every one in a <Verdict> result, oldest first and without a date on top' -ForEach @(
        @{ Verdict = 'passing'; Age = 1; System = 'Windows Server'; Expected = $true }
        @{ Verdict = 'failing'; Age = 300; System = 'Windows Server'; Expected = $false }
        @{ Verdict = 'skipped'; Age = 1; System = ''; Expected = $null }
    ) {
        $computer = @(
            Get-Computer -Name 'SRV9' -System 'Windows Server 2022' -Age $Age
            1..120 | ForEach-Object { Get-Computer -Name "NEW$_" -Age 100 }
            Get-Computer -Name 'REAL' -Age 400
            Get-Computer -Name 'NODATE' -Age $null -Enabled $null
        )

        Invoke-Check -Check $Check -Computer $computer -ControllerSystem $System |
            Should -Be $Expected

        $script:text | Should -Match 'Not judged: 122 computers '
        $script:text | Should -Match ('(?s)\n\nComputers that may be servers:\n\n\| Domain \|' +
            '.*\| NODATE\$ \| Never or not read \| Not read \|' +
            '.*\| REAL\$ \| \d{4}-\d\d-\d\d \| Yes \|.*\| NEW1\$ \|')
        $script:text | Should -Match '\| NEW120\$ \|'
        $script:text | Should -Not -Match 'and \d+ more|Showing the first'
    }

    It 'escapes the names' {
        $evil = Get-Computer -Name '[x](https://evil.example)' -Age 200

        Invoke-Check -Check $Check -Computer $good, $evil | Should -Be $true

        $script:raw.Contains('[x](https://evil.example)') | Should -Be $false
    }

    It 'is skipped when no domain controller shows an operating system either' {
        $computer = @($good, (Get-Computer -Name 'HID1' -Age 200))

        Invoke-Check -Check $Check -Computer $computer -ControllerSystem '' | Should -Be $null

        $script:text | Should -Match 'HID1\$'
        $script:text | Should -Match 'No domain controller shows an operating system either'
    }

    It 'passes without a system on the domain controllers when no computer is in doubt' {
        Invoke-Check -Check $Check -Computer $good -ControllerSystem '' | Should -Be $true
    }

    It 'still fails for a stale server, and names the others' {
        $computer = @(
            Get-Computer -Name 'OLD1' -System 'Windows Server 2022' -Age 200
            Get-Computer -Name 'HID1' -Age 200
        )

        Invoke-Check -Check $Check -Computer $computer -ControllerSystem '' | Should -Be $false

        $script:text | Should -Match '(?s)may be servers.*\| OLD1 \|.*HID1\$ \|'
    }

    It 'names them when no enabled server is found' {
        $computer = Get-Computer -Name 'HID1' -Age 200

        Invoke-Check -Check $Check -Computer $computer | Should -Be $null

        $script:text | Should -Match '(?s)^No enabled server .*HID1\$'
    }

    It 'names a server whose enabled state was not read, which blocks a pass' {
        $computer = @($good, (Get-Computer -Name 'SRV2' -System 'Windows Server' -Enabled $null))

        Invoke-Check -Check $Check -Computer $computer | Should -Be $null

        $script:text | Should -Match 'could not be assessed \(SRV2\$\)'
    }
}
