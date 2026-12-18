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

    It 'is Registered for a target with <Case> when the HOST name has the same one' -ForEach @(
        @{ Case = 'a port'; Spn = 'cifs/a.contoso.com:445'; Held = 'host/a.contoso.com:445' }
        @{ Case = 'an instance'; Spn = 'cifs/a.contoso.com/inst'
            Held = 'host/a.contoso.com/inst' }
        @{ Case = 'a port held exactly'; Spn = 'cifs/a.contoso.com:445'
            Held = 'cifs/a.contoso.com:445' }
        @{ Case = 'no port, held through HOST'; Spn = 'cifs/a.contoso.com'
            Held = 'host/a.contoso.com' }
    ) {
        (Get-Status -Spn $Spn -Registered @{ $Held = $true }).Status | Should -Be 'Registered'
    }

    It 'is not assessed for <Case> when only the HOST name without it is held' -ForEach @(
        @{ Case = 'a port'; Spn = 'cifs/a.contoso.com:445' }
        @{ Case = 'an instance'; Spn = 'cifs/a.contoso.com/inst' }
    ) {
        $status = Get-Status -Spn $Spn -Registered @{ 'host/a.contoso.com' = $true }

        $status.Status | Should -Be 'NotAssessed'
        $status.Reason | Should -Match 'without the port or instance'
        $status.Reason | Should -Match 'does not document'
    }

    It 'is Unregistered for a target with a port that nobody holds in any form' {
        (Get-Status -Spn 'cifs/a.contoso.com:445').Status | Should -Be 'Unregistered'
    }

    It 'is Registered for a host that is an IPv6 address when its exact name is held' -ForEach @(
        @{ Spn = 'cifs/[fe80::1]:445' }
        @{ Spn = 'cifs/fe80::1' }
    ) {
        $status = Get-Status -Spn $Spn -Registered @{ $Spn.ToLowerInvariant() = $true }

        $status.Status | Should -Be 'Registered'
    }

    It 'is Registered for a host that is an IPv4 address when its exact name is held' {
        $status = Get-Status -Spn 'cifs/10.0.0.5' -Registered @{ 'cifs/10.0.0.5' = $true }

        $status.Status | Should -Be 'Registered'
    }

    It 'is not assessed for an unheld host that is an IPv6 address: <Spn>' -ForEach @(
        @{ Spn = 'cifs/[fe80::1]:445' }
        @{ Spn = 'cifs/fe80::1' }
    ) {
        $status = Get-Status -Spn $Spn

        $status.Status | Should -Be 'NotAssessed'
        $status.Reason | Should -Match 'IPv6'
    }

    It 'is not assessed for a value without a service class: <Spn>' -ForEach @(
        @{ Spn = '/ghost.contoso.com' }
        @{ Spn = ' /ghost.contoso.com' }
        @{ Spn = 'ghost.contoso.com' }
    ) {
        $status = Get-Status -Spn $Spn

        $status.Status | Should -Be 'NotAssessed'
        $status.Reason | Should -Match 'service class'
    }

    It 'compares the exact name of <Spn> before it gives up on an empty host' -ForEach @(
        @{ Spn = 'cifs/::1' }
        @{ Spn = 'cifs/[::1]' }
    ) {
        (Get-Status -Spn $Spn -Registered @{ $Spn = $true }).Status | Should -Be 'Registered'
        (Get-Status -Spn $Spn).Reason | Should -Match 'IPv6'
    }

    It 'is not assessed for HOST/app:445 when only HOST/app, the alias itself, is held' {
        $held = @{ 'host/a.contoso.com' = $true }

        (Get-Status -Spn 'host/a.contoso.com:445' -Registered $held).Status |
            Should -Be 'NotAssessed'
    }

    It 'is Registered for a dotted target when the same form is held: <Held>' -ForEach @(
        @{ Held = 'cifs/a.contoso.com.' }
        @{ Held = 'host/a.contoso.com.' }
    ) {
        $status = Get-Status -Spn 'cifs/a.contoso.com.' -Registered @{ $Held = $true }

        $status.Status | Should -Be 'Registered'
    }

    It 'is not assessed when only the other dot form is held: <Spn> with <Held>' -ForEach @(
        @{ Spn = 'cifs/a.contoso.com.'; Held = 'cifs/a.contoso.com' }
        @{ Spn = 'cifs/a.contoso.com.'; Held = 'host/a.contoso.com' }
        @{ Spn = 'cifs/a.contoso.com'; Held = 'cifs/a.contoso.com.' }
        @{ Spn = 'cifs/a.contoso.com'; Held = 'host/a.contoso.com.' }
        @{ Spn = 'cifs/a.contoso.com:445'; Held = 'host/a.contoso.com.:445' }
    ) {
        $status = Get-Status -Spn $Spn -Registered @{ $Held = $true }

        $status.Status | Should -Be 'NotAssessed'
        $status.Reason | Should -Match 'trailing dot'
        $status.Reason | Should -Match 'does not document'
    }

    It 'is not assessed, with a reason, when the mapping was not read and another form is held' {
        $held = @{ 'cifs/a.contoso.com' = $true }
        $status = Get-Status -Spn 'cifs/a.contoso.com.' -Registered $held -Mapping $null

        $status.Status | Should -Be 'NotAssessed'
        $status.Reason | Should -Match 'trailing dot'
    }

    It 'is not assessed for a value that is not a service principal name' {
        (Get-Status -Spn 'ghost').Status | Should -Be 'NotAssessed'
    }
}
