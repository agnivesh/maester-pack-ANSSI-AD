BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-Status {
        param(
            [string] $Spn,
            [hashtable] $Registered = @{},
            [AllowNull()] [hashtable] $Mapping = @{ cifs = 'host' },
            [bool] $Single = $true
        )
        InModuleScope Maester -Parameters @{
            Spn = $Spn; Registered = $Registered; Mapping = $Mapping; Single = $Single
        } {
            param($Spn, $Registered, $Mapping, $Single)
            Get-MtAnssiAdDelegationTargetStatus -ServicePrincipalName $Spn `
                -Registered $Registered -Mapping $Mapping -DnsRoot 'contoso.com' `
                -SingleDomain $Single
        }
    }
}

Describe 'Get-MtAnssiAdDelegationTargetStatus' {
    It 'is Registered when the SPN itself is held, in any forest layout' {
        $held = @{ 'cifs/a.contoso.com' = $true }
        $status = Get-Status -Spn 'cifs/a.contoso.com' -Registered $held -Single $false `
            -Mapping $null

        $status.Status | Should -Be 'Registered'
    }

    It 'is Registered when the HOST name of the class is held' {
        $held = @{ 'host/a.contoso.com' = $true }
        (Get-Status -Spn 'cifs/a.contoso.com' -Registered $held).Status | Should -Be 'Registered'
    }

    It 'is Unregistered when nobody holds it in a one-domain forest' -ForEach @(
        @{ Spn = 'cifs/ghost.contoso.com' }
        @{ Spn = 'cifs/ghost.CONTOSO.com.' }
        @{ Spn = 'cifs/contoso.com' }
        @{ Spn = 'cifs/ghost' }
        @{ Spn = 'MSSQLSvc/ghost.contoso.com:1433' }
    ) {
        (Get-Status -Spn $Spn).Status | Should -Be 'Unregistered'
    }

    It 'is not assessed when the forest has other domains, and says why' {
        $status = Get-Status -Spn 'cifs/ghost.contoso.com' -Single $false

        $status.Status | Should -Be 'NotAssessed'
        $status.Reason | Should -Match 'other domain'
    }

    It 'is not assessed when the mapping of service classes was not read' {
        $status = Get-Status -Spn 'cifs/ghost.contoso.com' -Mapping $null

        $status.Status | Should -Be 'NotAssessed'
        $status.Reason | Should -Match 'sPNMappings'
    }

    It 'is not assessed for a host outside the namespace of the domain' -ForEach @(
        @{ Spn = 'cifs/ghost.fabrikam.com' }
        @{ Spn = 'cifs/notcontoso.com' }
    ) {
        $status = Get-Status -Spn $Spn

        $status.Status | Should -Be 'NotAssessed'
        $status.Reason | Should -Match 'outside'
    }

    It 'is not assessed for a host that is an IP address' {
        $status = Get-Status -Spn 'cifs/10.0.0.5'

        $status.Status | Should -Be 'NotAssessed'
        $status.Reason | Should -Match 'IP address'
    }

    It 'marks a target with <Case> that is held only through HOST as assumed' -ForEach @(
        @{ Case = 'a port'; Spn = 'cifs/a.contoso.com:445' }
        @{ Case = 'an instance name'; Spn = 'cifs/a.contoso.com/inst' }
    ) {
        $status = Get-Status -Spn $Spn -Registered @{ 'host/a.contoso.com' = $true }

        $status.Status | Should -Be 'Registered'
        $status.Assumed | Should -BeTrue
    }

    It 'does not mark a held target as assumed: <Case>' -ForEach @(
        @{ Case = 'plain target through HOST'; Spn = 'cifs/a.contoso.com'
            Held = 'host/a.contoso.com' }
        @{ Case = 'port held exactly'; Spn = 'cifs/a.contoso.com:445'
            Held = 'cifs/a.contoso.com:445' }
    ) {
        $status = Get-Status -Spn $Spn -Registered @{ $Held = $true }

        $status.Status | Should -Be 'Registered'
        $status.Assumed | Should -BeFalse
    }

    It 'is not assessed for a host that is an IPv6 address: <Spn>' -ForEach @(
        @{ Spn = 'cifs/[fe80::1]:445' }
        @{ Spn = 'cifs/fe80::1' }
    ) {
        $status = Get-Status -Spn $Spn

        $status.Status | Should -Be 'NotAssessed'
        $status.Reason | Should -Match 'IPv6'
    }

    It 'is not assessed for a value that is not a service principal name' {
        (Get-Status -Spn 'ghost').Status | Should -Be 'NotAssessed'
    }
}
