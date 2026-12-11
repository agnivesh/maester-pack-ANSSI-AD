BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    # A domain controller as Get-MtAnssiAdDomainController returns it.
    function Get-Controller {
        param([string] $Name = 'DC1', [AllowEmptyString()] [string] $DnsName = 'dc1.contoso.com')
        [PSCustomObject]@{
            Type     = 'Writable'
            Computer = [PSCustomObject]@{ Name = $Name; DnsHostName = $DnsName }
        }
    }

    # An account as the pack's own search returns it; $null for Uac leaves it out.
    function Get-Row {
        param(
            [string] $Name = 'svc_app',
            [string[]] $Target = @('cifs/dc1.contoso.com'),
            [AllowNull()] [object] $Uac = '512',
            [string[]] $Class = @('top', 'person', 'organizationalPerson', 'user')
        )
        $values = @{
            sAMAccountName             = @($Name)
            objectClass                = $Class
            'msDS-AllowedToDelegateTo' = $Target
        }
        if ($null -ne $Uac) { $values['userAccountControl'] = @([string]$Uac) }
        [PSCustomObject]@{
            DistinguishedName = "CN=$Name,OU=Apps,DC=contoso,DC=com"
            Attribute         = $values
        }
    }

    function Get-Delegation {
        param([object[]] $Row, [object[]] $Controller = @(Get-Controller))
        InModuleScope Maester -Parameters @{ Row = $Row; Controller = $Controller } {
            param($Row, $Controller)
            @(Get-MtAnssiAdPrivilegedDelegation -Row $Row -Controller $Controller)
        }
    }
}

Describe 'Get-MtAnssiAdPrivilegedDelegation' {
    It 'finds a service on a domain controller named by <Label>' -ForEach @(
        @{ Label = 'its DNS name'; Spn = 'cifs/dc1.contoso.com' }
        @{ Label = 'its short name'; Spn = 'cifs/DC1' }
    ) {
        $found = Get-Delegation -Row @(Get-Row -Target @($Spn))

        $found.Count | Should -Be 1
        $found[0].Target | Should -Be @($Spn)
    }

    It 'finds the krbtgt service' {
        (Get-Delegation -Row @(Get-Row -Target @('krbtgt/CONTOSO.COM'))).Count | Should -Be 1
    }

    It 'ignores services on other servers' {
        (Get-Delegation -Row @(Get-Row -Target @('cifs/app1.contoso.com'))).Count | Should -Be 0
    }

    It 'keeps only the privileged targets of an account' {
        $found = Get-Delegation -Row @(Get-Row -Target @('http/web1', 'ldap/DC1', 'cifs/app1'))

        $found[0].Target | Should -Be @('ldap/DC1')
    }

    It 'does not take an empty host for a controller without DNS name' {
        $found = Get-Delegation -Row @(Get-Row -Target @('cifs/')) `
            -Controller @(Get-Controller -DnsName '')

        $found.Count | Should -Be 0
    }

    It 'tells protocol transition: <Label>' -ForEach @(
        @{ Label = 'set'; Uac = [string](512 + 0x1000000); Expected = $true }
        @{ Label = 'not set'; Uac = '512'; Expected = $false }
        @{ Label = 'not read'; Uac = $null; Expected = $null }
    ) {
        $found = Get-Delegation -Row @(Get-Row -Uac $Uac)

        $found[0].ProtocolTransition | Should -Be $Expected
    }

    It 'tells the enabled state: <Label>' -ForEach @(
        @{ Label = 'enabled'; Uac = '512'; Expected = $true }
        @{ Label = 'disabled'; Uac = '514'; Expected = $false }
        @{ Label = 'not read'; Uac = $null; Expected = $null }
    ) {
        (Get-Delegation -Row @(Get-Row -Uac $Uac))[0].Enabled | Should -Be $Expected
    }

    It 'labels a computer account' {
        $row = Get-Row -Name 'APP1$' -Class @('top', 'person', 'user', 'computer')

        (Get-Delegation -Row @($row))[0].Type | Should -Be 'Computer'
        (Get-Delegation -Row @(Get-Row))[0].Type | Should -Be 'User'
    }

    It 'returns the name and DN of the account' {
        $found = Get-Delegation -Row @(Get-Row)

        $found[0].Name | Should -Be 'svc_app'
        $found[0].DistinguishedName | Should -Be 'CN=svc_app,OU=Apps,DC=contoso,DC=com'
    }

    It 'returns nothing without accounts' {
        (Get-Delegation -Row @()).Count | Should -Be 0
    }
}
