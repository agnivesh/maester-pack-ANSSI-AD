BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPermissionFixture.ps1"

    $script:testFile = "$PSScriptRoot/../pack/tests/Test.MP.ANSSI.024.ps1"
    Import-AnssiPackFile -Path $script:testFile

    function Test-MtAnssiAdDfsrSysvolPermission {
        InModuleScope Maester { Test-MtAnssiAdDfsrSysvolPermission }
    }

    $script:dc = Get-FixtureController -Name 'DC1' -Rid '1001'
    $script:rodc = Get-FixtureController -Name 'RODC1' -Rid '1002' -ReadOnly

    $script:groupDn = "CN=Domain System Volume,CN=DFSR-GlobalSettings,CN=System,$script:root"

    # The objects of the replication group, and the settings of a controller, made by its creator.
    function Get-DfsrObject {
        param([string] $Dn, [string] $Class, [hashtable[]] $Ace = @(), [string] $Creator,
            [switch] $HideClass)
        if (-not $Creator) { $Creator = "$script:domainSid-512" }
        $made = ConvertFrom-FixtureSddl -RootSid $script:rootSid -Creator $Creator `
            -Sddl $script:defaultSddl['msDFSR-ReplicationGroup']
        Get-DirectoryObject -Dn $Dn -Class $(if (-not $HideClass) { $Class }) -Default 'none' `
            -Owner $Creator -Ace (@($made) + $Ace)
    }

    # The settings of both controllers: Ace is added to the object named On of the writable one.
    function Get-Setting {
        param([hashtable[]] $Ace, [string] $On, [string] $RodcCreator)
        foreach ($item in $script:dc, $script:rodc) {
            $dn = "CN=DFSR-LocalSettings,$($item.Computer.DistinguishedName)"
            $rid = if ($item -eq $script:dc) { '1001' } else { $RodcCreator }
            $volume = "CN=Domain System Volume,$dn"
            $tree = [ordered]@{ $dn = 'msDFSR-LocalSettings'; $volume = 'msDFSR-Subscriber'
                "CN=SYSVOL Subscription,$volume" = 'msDFSR-Subscription' }
            foreach ($name in $tree.Keys) {
                $extra = @(if ($name -like "$On,*" -and $item -eq $script:dc) { $Ace })
                Get-DfsrObject -Dn $name -Class $tree[$name] -Ace $extra `
                    -Creator "$script:domainSid-$rid"
            }
        }
    }

    function Get-ChildGuid {
        param([string] $Class)
        InModuleScope Maester -Parameters @{ Class = $Class } {
            param($Class)
            Get-MtAnssiAdClassGuid -ObjectClass $Class
        }
    }

    function Use-Target {
        param([hashtable[]] $Ace = @(), [hashtable] $Privileged = @{}, [switch] $NoGroup,
            [switch] $NoSettings, [switch] $HideClass, [string] $RodcCreator = '1002',
            [switch] $HideRodc, [hashtable] $State = @{}, [object[]] $Other = @(),
            [hashtable[]] $SettingAce = @(), [string] $OnSetting = 'CN=SYSVOL Subscription',
            [object[]] $ExtraComputer = @())
        $given = $Privileged.Clone()
        $given.Computer = @($script:dc.Computer; if (-not $HideRodc) { $script:rodc.Computer }) +
            @($ExtraComputer)
        $more = @{ DomainControllers = @($script:dc.Entry, $script:rodc.Entry) }
        foreach ($key in $State.Keys) { $more[$key] = $State[$key] }
        $settings = Get-Setting -Ace $SettingAce -On $OnSetting -RodcCreator $RodcCreator
        $computers = @($script:dc.Computer, $script:rodc.Computer) + @($ExtraComputer)
        Use-PermissionAd -Privileged $given -State $more -Object @(
            Get-DirectoryObject -Dn "CN=DFSR-GlobalSettings,CN=System,$script:root" `
                -Class 'msDFSR-GlobalSettings'
            $computers | ForEach-Object {
                Get-DirectoryObject -Dn $_.DistinguishedName -Class 'user', 'computer' }
            if (-not $NoGroup) {
                Get-DfsrObject -Dn $script:groupDn -Class 'msDFSR-ReplicationGroup'
                Get-DfsrObject -Dn "CN=Topology,$script:groupDn" -Class 'msDFSR-Topology' `
                    -Ace $Ace -HideClass:$HideClass
            }
            if (-not $NoSettings) { $settings }
            $Other
        )
    }
}

Describe 'Test-MtAnssiAdDfsrSysvolPermission' {
    BeforeEach { Initialize-PrivilegedTest }

    It 'passes in a child domain, although the administrators of the root are not collected' {
        Use-ChildState
        Use-Target

        Test-MtAnssiAdDfsrSysvolPermission | Should -Be $true

        Assert-Detail -Without 'may be incomplete'
    }

    It 'passes with the default descriptors, each controller having made its own settings' {
        Use-Target

        Test-MtAnssiAdDfsrSysvolPermission | Should -Be $true

        Assert-Detail -Result 'on the 8 DFSR objects of SYSVOL' -Severity 'Critical'
    }

    It 'fails for <Name> held by an account that is not privileged' -ForEach @(
        @{ Name = 'full control'; Mask = 0xF01FF; Right = 'GenericAll'; Level = 'Critical' }
        @{ Name = 'adding a member'; Mask = 0x1; Right = 'CreateChild'; Level = 'High' }
    ) {
        Use-Target -Ace (Get-StrangerAce -Mask $Mask)

        Test-MtAnssiAdDfsrSysvolPermission | Should -Be $false

        Assert-Detail -Result "\| $Right \| $Level \|" -Severity $Level
    }

    It 'passes for the right to create only <Class> objects' -ForEach @(
        foreach ($class in 'user', 'inetOrgPerson', 'computer', 'group', 'contact',
            'organizationalUnit') { @{ Class = $class } }
    ) {
        Use-Target -Ace (Get-StrangerAce -Mask 0x1 -ObjectType (Get-ChildGuid $Class))

        Test-MtAnssiAdDfsrSysvolPermission | Should -Be $true
    }

    It 'fails for the right to create only <Class> objects' -ForEach @(
        @{ Class = 'msDFSR-Member' }
        @{ Class = 'container' }
    ) {
        Use-Target -Ace (Get-StrangerAce -Mask 0x1 -ObjectType (Get-ChildGuid $Class))

        Test-MtAnssiAdDfsrSysvolPermission | Should -Be $false

        Assert-Detail -Result '\| CreateChild \|'
    }

    It 'does not accept a read-only domain controller on the settings of others' {
        Use-Target -RodcCreator '1500'

        Test-MtAnssiAdDfsrSysvolPermission | Should -Be $false
    }

    It 'does not accept an RODC on the settings of another controller' {
        Use-Target -SettingAce (Get-StrangerAce -Sid "$script:domainSid-1002")

        Test-MtAnssiAdDfsrSysvolPermission | Should -Be $false

        Assert-Detail -Result (
            '^\*\*1 non-privileged permission\(s\) found\*\*[\s\S]*' +
            'CN=DC1,[^|]*\| RODC1\$ \| GenericAll \|')
    }

    It 'fails for writing <Name> on <On>, at level 2' -ForEach @(
        @{ Name = 'msDFSR-Enabled'; On = 'CN=SYSVOL Subscription'
            Type = '03726ae7-8e7d-4446-8aae-a91657c00993' }
        @{ Name = 'msDFSR-Options'; On = 'CN=SYSVOL Subscription'
            Type = 'd6d67084-c720-417d-8647-b696237a114c' }
        @{ Name = 'msDFSR-RootPath'; On = 'CN=SYSVOL Subscription'
            Type = 'd7d5e8c1-e61f-464f-9fcf-20bbe0a2ec54' }
        @{ Name = 'msDFSR-MemberReference'; On = 'CN=Domain System Volume'
            Type = '261337aa-f1c3-44b2-bbea-c88d49e6f0c7' }
    ) {
        Use-Target -OnSetting $On -SettingAce (Get-StrangerAce -Mask 0x20 -ObjectType $Type)

        Test-MtAnssiAdDfsrSysvolPermission | Should -Be $false

        Assert-Detail -Result '\| WriteReplicationSetting \| High \|' -Severity 'High'
    }

    It 'accepts writing <Name> on <On>, which does not control the replication' -ForEach @(
        @{ Name = 'msDFSR-DeletedSizeInMb'; On = 'CN=SYSVOL Subscription'
            Type = '53ed9ad1-9975-41f4-83f5-0c061a12553a' }
        @{ Name = 'msDFSR-RootPath, which it does not have,'; On = 'CN=Domain System Volume'
            Type = 'd7d5e8c1-e61f-464f-9fcf-20bbe0a2ec54' }
    ) {
        Use-Target -OnSetting $On -SettingAce (Get-StrangerAce -Mask 0x20 -ObjectType $Type)

        Test-MtAnssiAdDfsrSysvolPermission | Should -Be $true
    }

    It 'leaves out the settings of another replication group' {
        $files = "CN=Files,CN=DFSR-LocalSettings,$($script:dc.Computer.DistinguishedName)"
        Use-Target -Other @(
            Get-DfsrObject -Dn $files -Class 'msDFSR-Subscriber' -Ace (Get-StrangerAce)
            Get-DfsrObject -Dn "CN=Data,$files" -Class 'msDFSR-Subscription' -Ace (Get-StrangerAce))

        Test-MtAnssiAdDfsrSysvolPermission | Should -Be $true

        Assert-Detail -Result 'on the 8 DFSR objects'
    }

    It 'does not accept a read-only domain controller on the replication group' {
        Use-Target -Ace (Get-StrangerAce -Sid "$script:domainSid-1002")

        Test-MtAnssiAdDfsrSysvolPermission | Should -Be $false
    }

    It 'is skipped when <Name>' -ForEach @(
        @{ Name = 'the replication group is not found'; Set = @{ NoGroup = $true }
            Like = 'replication group .* was not found' }
        @{ Name = 'the controllers show no settings'; Set = @{ NoSettings = $true }
            Like = 'SYSVOL were not found in full below 2 domain controllers: CN=DC1' }
        @{ Name = 'the computer object of a controller is hidden'; Set = @{ HideRodc = $true }
            Like = 'SYSVOL were not found in full below 1 domain controllers: CN=RODC1' }
        @{ Name = 'a domain controller entry names no account'
            Like = '1 domain controller entries .*CN=DC2'
            Set = @{ State = @{ DomainControllers = @(
                    @{ ServerReference = 'CN=DC1,OU=Domain Controllers,DC=contoso,DC=com'
                        DistinguishedName = 'CN=NTDS Settings,CN=DC1,CN=Servers,CN=Paris,' +
                        'CN=Sites,CN=Configuration,DC=contoso,DC=com' }
                    @{ ServerReference = ''; DistinguishedName = 'CN=NTDS Settings,CN=DC2' }) } } }
        @{ Name = 'no domain controller was returned'; Like = 'No DomainControllers returned'
            Set = @{ State = @{ DomainControllers = @() } } }
        @{ Name = 'an object hides its class'; Set = @{ HideClass = $true }
            Like = '1 of 8 DFSR objects' }
    ) {
        Use-Target @Set

        Test-MtAnssiAdDfsrSysvolPermission | Should -BeNullOrEmpty

        Assert-Detail -Skipped $Like
    }

    Context 'List Object mode' {
        It 'is skipped when dSHeuristics turns the mode on' {
            Use-Target
            $script:fixtureState.Configuration.DsHeuristics = '001'

            Test-MtAnssiAdDfsrSysvolPermission | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'List Object mode is enabled'
            Should -Invoke Get-MtADDomainState -ModuleName Maester -ParameterFilter {
                $Categories -contains 'Configuration' }
        }

        It 'passes without a List Object note when dSHeuristics returned no value' {
            Use-Target
            $script:fixtureState.Configuration.DsHeuristics = $null

            Test-MtAnssiAdDfsrSysvolPermission | Should -Be $true

            Assert-Detail -Without 'List Object mode'
        }

        It 'fails for a right all the same' {
            Use-Target -Ace (Get-StrangerAce)
            $script:fixtureState.Configuration.DsHeuristics = '001'

            Test-MtAnssiAdDfsrSysvolPermission | Should -Be $false

            Assert-Detail -Result 'List Object mode is enabled'
        }
    }

    Context 'data that could not be read' {
        It 'is skipped when the privileged accounts cannot be listed' {
            Use-PermissionAd -Privileged @{ User = @() }

            Test-MtAnssiAdDfsrSysvolPermission | Should -BeNullOrEmpty
        }

        It 'is skipped with the error when the directory cannot be read' {
            Use-Target
            Mock Search-MtAnssiAdObjectSecurity -ModuleName Maester -MockWith { throw 'Down.' }

            Test-MtAnssiAdDfsrSysvolPermission | Should -BeNullOrEmpty

            Assert-Detail -Skipped 'Down\.'
        }

        It 'names a right that may be legitimate, and is skipped, with an incomplete list' {
            $privileged = @{ Member = @{ 'Domain Admins' = @('alice', 'CN=x,DC=other,DC=com') } }
            Use-Target -Ace (
                Get-StrangerAce -Sid "$script:otherDomain-1105") -Privileged $privileged

            Test-MtAnssiAdDfsrSysvolPermission | Should -BeNullOrEmpty

            Assert-Detail `
                -Skipped "may be legitimate[\s\S]*\| $script:otherDomain-1105 \| GenericAll \|"
        }

        It 'fails for <Name> even with an incomplete list' -ForEach @(
            @{ Name = 'everyone'; Sid = 'S-1-5-11' }
            @{ Name = 'an account of the domain'; Sid = 'S-1-5-21-1-2-3-1500' }
        ) {
            $privileged = @{ Member = @{ 'Domain Admins' = @('alice', 'CN=x,DC=other,DC=com') } }
            Use-Target -Ace (Get-StrangerAce -Sid $Sid) -Privileged $privileged

            Test-MtAnssiAdDfsrSysvolPermission | Should -Be $false
        }
    }

    Context 'Microsoft Entra Kerberos server object' {
        BeforeEach {
            $script:entra = Get-FixtureController -Name 'AzureADKerberos' -Rid '1105' -ReadOnly
            $script:entraPoint = Get-DirectoryObject `
                -Dn "CN=900274c4-b7d2-43c8-90ee-00a9f650e335,CN=AzureAD,CN=System,$script:root" `
                -Class 'serviceConnectionPoint' -Attribute @{
                    keywords = @("{`"ComputerAccountSid`":`"$script:domainSid-1105`"}")
                }
        }

        It 'passes with note and no gap for a SID-verified Entra object beside DC and RODC' {
            Use-Target -ExtraComputer @($script:entra.Computer) -Other @($script:entraPoint)

            Test-MtAnssiAdDfsrSysvolPermission | Should -Be $true

            Assert-Detail -Result (
                'on the 8 DFSR objects[\s\S]*AzureADKerberos.*Microsoft Entra Kerberos server')
        }

        It 'still judges a rogue DC named AzureADKerberos without a matching SCP' {
            Use-Target -ExtraComputer @($script:entra.Computer)

            Test-MtAnssiAdDfsrSysvolPermission | Should -BeNullOrEmpty

            Assert-Detail -Skipped (
                'SYSVOL were not found in full below 1 domain controllers: CN=AzureADKerberos')
        }

        It 'names the SID-verified Entra object when a finding makes the test fail' {
            Use-Target -ExtraComputer @($script:entra.Computer) -Other @($script:entraPoint) `
                -Ace (Get-StrangerAce)

            Test-MtAnssiAdDfsrSysvolPermission | Should -Be $false

            Assert-Detail -Result 'AzureADKerberos.*Microsoft Entra Kerberos server object'
        }

        It 'names the SID-verified Entra object when another gap skips the test' {
            Use-Target -ExtraComputer @($script:entra.Computer) -Other @($script:entraPoint) `
                -NoGroup

            Test-MtAnssiAdDfsrSysvolPermission | Should -BeNullOrEmpty

            Assert-Detail -Skipped (
                'replication group.*[\s\S]*AzureADKerberos.*Microsoft Entra Kerberos server object')
        }

        It 'names the SID-verified Entra object when the DFSR read fails' {
            Use-Target -ExtraComputer @($script:entra.Computer) -Other @($script:entraPoint)
            Mock Search-MtAnssiAdObjectSecurity -ModuleName Maester -MockWith { throw 'Down.' }

            Test-MtAnssiAdDfsrSysvolPermission | Should -BeNullOrEmpty

            Assert-Detail -Skipped (
                'Down\.[\s\S]*AzureADKerberos.*Microsoft Entra Kerberos server object')
        }
    }
}
