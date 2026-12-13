BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-Request {
        param([int] $Flag = 0, [byte[]] $Cookie = @())
        InModuleScope Maester -Parameters @{ Flag = $Flag; Cookie = $Cookie } {
            param($Flag, $Cookie)
            Get-MtAnssiAdSearchRequest -SearchBase 'DC=x' -Filter '(objectClass=*)' -Scope Base `
                -Name @('nTSecurityDescriptor') -Cookie $Cookie -SecurityDescriptorFlags $Flag
        }
    }
}

Describe 'Get-MtAnssiAdSearchRequest' {
    It 'takes its parameters by name only, and so does <_>' -ForEach @(
        'Get-MtAnssiAdSearchRequest', 'Search-MtAnssiAdLdap') {
        $position = InModuleScope Maester -Parameters @{ Name = $_ } {
            param($Name)
            (Get-Command -Name $Name).ParameterSets[0].Parameters.Position
        }

        @($position | Where-Object { $_ -ge 0 }).Count | Should -Be 0
    }

    It 'builds the request with a paging control of 1000 and the cookie' {
        $request = Get-Request -Cookie ([byte[]](4, 2))

        $request.DistinguishedName | Should -Be 'DC=x'
        [string]$request.Scope | Should -Be 'Base'
        @($request.Attributes) | Should -Be @('nTSecurityDescriptor')
        $paging = @($request.Controls).Where({
                $_ -is [System.DirectoryServices.Protocols.PageResultRequestControl] })
        $paging[0].PageSize | Should -Be 1000
        @($paging[0].Cookie) | Should -Be @(4, 2)
    }

    It 'adds the SD flags control with the flags <Flag>' -ForEach @(
        @{ Flag = 7 }
        @{ Flag = 1 }
    ) {
        $control = @((Get-Request -Flag $Flag).Controls).Where({
                $_ -is [System.DirectoryServices.Protocols.SecurityDescriptorFlagControl] })

        $control.Count | Should -Be 1
        [int]$control[0].SecurityMasks | Should -Be $Flag
    }

    It 'adds no SD flags control for 0' {
        @((Get-Request).Controls).Where({
                $_ -is [System.DirectoryServices.Protocols.SecurityDescriptorFlagControl]
            }).Count | Should -Be 0
    }
}
