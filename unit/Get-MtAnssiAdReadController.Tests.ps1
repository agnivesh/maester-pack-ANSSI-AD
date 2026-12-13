BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-ReadController {
        param([hashtable] $Collected, [AllowNull()] [hashtable] $Read)
        $parameters = @{
            Computer = @(if ($Collected) {
                    [PSCustomObject](@{ DistinguishedName = 'CN=R,DC=x'; Name = 'R' } + $Collected)
                })
            Object   = @([PSCustomObject]@{
                    DistinguishedName = 'cn=r,DC=x'; Name = 'R'; Attribute = $Read })
            Entry    = @([PSCustomObject]@{ ServerReference = 'CN=R,DC=x'; IsReadOnly = $false })
        }
        InModuleScope Maester -Parameters $parameters {
            param($Computer, $Object, $Entry)
            @(Get-MtAnssiAdReadController -Object $Object -Computer $Computer `
                    -DomainController $Entry)
        }
    }
}

Describe 'Get-MtAnssiAdReadController' {
    BeforeAll {
        $script:read = @{ userAccountControl = @('83890176'); managedBy = @('CN=pack,DC=x') }
    }

    It 'takes the value of <Name>' -ForEach @(
        @{ Name = 'Maester when it has one'; Type = 'Writable'; ManagedBy = 'CN=maester,DC=x'
            Collected = @{ UserAccountControl = 532480; ManagedBy = 'CN=maester,DC=x' } }
        @{ Name = 'the pack when Maester has none'; Type = 'ReadOnly'; ManagedBy = 'CN=pack,DC=x'
            Collected = @{ UserAccountControl = $null; ManagedBy = '' } }
        @{ Name = 'the pack when Maester did not return the account'; Type = 'ReadOnly'
            ManagedBy = 'CN=pack,DC=x'; Collected = $null }
    ) {
        $found = Get-ReadController -Collected $Collected -Read $script:read

        $found.Count | Should -Be 1
        $found[0].Type | Should -BeExactly $Type
        $found[0].Computer.ManagedBy | Should -BeExactly $ManagedBy
    }

    It 'keeps a collected controller that the pack could not read' {
        $found = Get-ReadController -Read $null `
            -Collected @{ UserAccountControl = 83890176; ManagedBy = 'CN=maester,DC=x' }

        $found[0].Computer.ManagedBy | Should -BeExactly 'CN=maester,DC=x'
    }

    It 'returns nothing for an account that neither could read' {
        (Get-ReadController -Collected $null -Read $null).Count | Should -Be 0
    }
}
