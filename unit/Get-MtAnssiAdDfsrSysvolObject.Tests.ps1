BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/AnssiDescriptorFixture.ps1"

    $script:groupDn = 'CN=Domain System Volume,CN=DFSR-GlobalSettings,CN=System,DC=contoso,DC=com'
    $script:dcDn = 'CN=DC1,OU=Domain Controllers,DC=contoso,DC=com'
    $script:groupClass = 'msDFSR-ReplicationGroup'
    $script:settingsDn = "CN=DFSR-LocalSettings,$script:dcDn"
    $script:volumeDn = "CN=Domain System Volume,$script:settingsDn"
    $script:folderDn = "CN=SYSVOL Subscription,$script:volumeDn"

    function Get-Row {
        param([string] $Dn, [AllowNull()] [string] $Class)
        $attribute = @{
            name = @('x'); nTSecurityDescriptor = @(, (ConvertTo-BinaryDescriptor))
        }
        if ($Class) { $attribute['objectClass'] = @('top', $Class) }
        [PSCustomObject]@{
            DistinguishedName = $Dn
            Attribute         = $attribute
        }
    }

    function Use-Directory {
        param([switch] $NoGroup, [object[]] $Below,
            [AllowNull()] [string] $GroupClass = $script:groupClass)
        $group = @(); $members = @()
        if ($null -eq $Below) {
            $Below = @((Get-Row -Dn $script:settingsDn -Class 'msDFSR-LocalSettings'),
                (Get-Row -Dn $script:volumeDn -Class 'msDFSR-Subscriber'),
                (Get-Row -Dn $script:folderDn -Class 'msDFSR-Subscription'))
        }
        $settings = $Below
        if (-not $NoGroup) {
            $group = @(Get-Row -Dn $script:groupDn -Class $GroupClass)
            $members = @((Get-Row -Dn $script:groupDn -Class $GroupClass),
                (Get-Row -Dn "CN=Topology,$script:groupDn" -Class 'msDFSR-Topology'))
        }
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { }
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $Filter -like '*Domain System Volume*'
        } -MockWith ({ $group }.GetNewClosure())
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $SearchBase -eq $script:groupDn
        } -MockWith ({ $members }.GetNewClosure())
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $SearchBase -eq $script:dcDn
        } -MockWith ({ $settings }.GetNewClosure())
    }

    function Get-Dfsr {
        $computer = @([PSCustomObject]@{
                DistinguishedName = $script:dcDn; Name = 'DC1'; UserAccountControl = 532480
                PrimaryGroupId = 516
            })
        $controller = @([PSCustomObject]@{
                ServerReference = $script:dcDn; IsReadOnly = $false; Name = 'DC1'
            })
        $parameters = @{ Computer = $computer; Controller = $controller }
        InModuleScope Maester -Parameters $parameters {
            param($Computer, $Controller)
            $evidence = [PSCustomObject]@{ ResolvedServer = 'dc1'; DefaultNamingContext = 'DC=x' }
            Get-MtAnssiAdDfsrSysvolObject -DomainDn 'DC=contoso,DC=com' -Computer $Computer `
                -DomainController $Controller -Evidence $evidence
        }
    }
}

Describe 'Get-MtAnssiAdDfsrSysvolObject' {
    It 'reads the SYSVOL replication group and the DFSR settings below each domain controller' {
        Use-Directory

        $result = Get-Dfsr

        $result.ReplicationGroupFound | Should -Be $true
        @($result.Object.DistinguishedName) | Should -Be @(
            $script:groupDn, "CN=Topology,$script:groupDn", $script:settingsDn, $script:volumeDn,
            $script:folderDn)
        @($result.ControllerWithoutSettings).Count | Should -Be 0
        Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly -ParameterFilter {
            $SearchBase -eq 'CN=System,DC=contoso,DC=com' -and $SecurityDescriptorFlags -eq 7 -and
            $Filter -eq '(cn=Domain System Volume)'
        }
        Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly -ParameterFilter {
            $SearchBase -eq $script:dcDn -and $Scope -eq 'Subtree' -and
            $Filter -eq '(objectClass=*)'
        }
    }

    It 'says the replication group was not found, without reading its objects' {
        Use-Directory -NoGroup

        $result = Get-Dfsr

        $result.ReplicationGroupFound | Should -Be $false
        Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 -Exactly -ParameterFilter {
            $SearchBase -eq $script:groupDn
        }
    }

    It 'finds a replication group that hides its class, and marks it' {
        Use-Directory -GroupClass $null

        $result = Get-Dfsr

        $result.ReplicationGroupFound | Should -Be $true
        $result.Object[0].Problem | Should -BeLike '*objectClass*'
    }

    It 'does not take another object of that name for the replication group' {
        Use-Directory -GroupClass 'container'

        (Get-Dfsr).ReplicationGroupFound | Should -Be $false
    }

    It 'keeps a DFSR setting that hides its class, not the other objects of the controller' {
        Use-Directory -Below @(
            Get-Row -Dn $script:settingsDn -Class 'msDFSR-LocalSettings'
            Get-Row -Dn $script:volumeDn -Class 'msDFSR-Subscriber'
            Get-Row -Dn "CN=SYSVOL Subscription,$script:volumeDn"
            Get-Row -Dn "CN=Files,$script:settingsDn" -Class 'msDFSR-Subscriber'
            Get-Row -Dn "CN=Other,$script:settingsDn"
            Get-Row -Dn "CN=key{A},$script:dcDn"
            Get-Row -Dn "CN=RID Set,$script:dcDn" -Class 'rIDSet'
        )

        $found = @((Get-Dfsr).Object | Select-Object -Skip 2)

        @($found.DistinguishedName) | Should -Be @(
            $script:settingsDn, $script:volumeDn, "CN=SYSVOL Subscription,$script:volumeDn")
        $found[2].Problem | Should -BeLike '*objectClass*'
    }

    It 'keeps the local settings object that hides its own class' {
        Use-Directory -Below @((Get-Row -Dn $script:settingsDn), (Get-Row -Dn $script:volumeDn),
            (Get-Row -Dn $script:folderDn))

        $result = Get-Dfsr

        @($result.Object.DistinguishedName)[-3] | Should -BeExactly $script:settingsDn
        @($result.ControllerWithoutSettings).Count | Should -Be 0
    }

    It 'names a domain controller without the SYSVOL settings, other settings: <Other>' -ForEach @(
        @{ Other = $false }, @{ Other = $true }
    ) {
        Use-Directory -Below @(if ($Other) {
                Get-Row -Dn $script:settingsDn -Class 'msDFSR-LocalSettings'
                Get-Row -Dn "CN=Files,$script:settingsDn" -Class 'msDFSR-Subscriber' })

        @((Get-Dfsr).ControllerWithoutSettings) | Should -Be @($script:dcDn)
    }

    It 'names a domain controller whose SYSVOL subscription was not returned, and keeps the rest' {
        Use-Directory -Below @((Get-Row -Dn $script:settingsDn -Class 'msDFSR-LocalSettings'),
            (Get-Row -Dn $script:volumeDn -Class 'msDFSR-Subscriber'))

        $result = Get-Dfsr

        @($result.ControllerWithoutSettings) | Should -Be @($script:dcDn)
        @($result.Object.DistinguishedName) | Should -Contain $script:volumeDn
    }

    It 'lets a failed search throw' {
        Use-Directory
        Mock Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $Filter -like '*Domain System Volume*'
        } -MockWith { throw 'Server down.' }

        { Get-Dfsr } | Should -Throw 'Server down.'
    }

    It 'reads local settings only for pre-resolved controllers when -Controller is passed' {
        $extraDn = 'CN=AzureADKerberos,OU=Domain Controllers,DC=contoso,DC=com'
        Use-Directory
        $preResolved = @([PSCustomObject]@{
                Computer = [PSCustomObject]@{
                    DistinguishedName = $script:dcDn; Name = 'DC1'; UserAccountControl = 532480
                    PrimaryGroupId = 516
                }
                Type = 'Writable'
            })
        $result = InModuleScope Maester -Parameters @{
            Resolved = $preResolved; ExtraDn = $extraDn
        } {
            param($Resolved, $ExtraDn)
            $evidence = [PSCustomObject]@{ ResolvedServer = 'dc1'; DefaultNamingContext = 'DC=x' }
            $extraComputer = [PSCustomObject]@{
                DistinguishedName = $ExtraDn; Name = 'AzureADKerberos'
                UserAccountControl = 83890176; PrimaryGroupId = 521
            }
            Get-MtAnssiAdDfsrSysvolObject -DomainDn 'DC=contoso,DC=com' `
                -Computer @($Resolved[0].Computer, $extraComputer) -DomainController @() `
                -Controller $Resolved -Evidence $evidence
        }

        @($result.ControllerWithoutSettings).Count | Should -Be 0
        Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly -ParameterFilter {
            $SearchBase -eq $script:dcDn -and $Scope -eq 'Subtree'
        }
        Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 0 -Exactly -ParameterFilter {
            $SearchBase -eq $extraDn
        }
    }
}
