BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-ClassRow {
        param([string] $Name, [string] $Sub = 'top', [string[]] $Poss = @())
        [PSCustomObject]@{
            DistinguishedName = "CN=$Name,CN=Schema"
            Attribute         = @{
                lDAPDisplayName = @($Name); subClassOf = @($Sub); possSuperiors = $Poss
                systemPossSuperiors = @(); objectClassCategory = @('1')
            }
        }
    }

    function Get-Next {
        param([object[]] $Row, [string] $Target)
        InModuleScope Maester -Parameters @{ Row = $Row; Target = $Target } {
            param($Row, $Target)
            $model = ConvertTo-MtAnssiAdSchemaClassModel -SchemaClass $Row
            Get-MtAnssiAdSchemaClassBackward -Model $model -Target $Target
        }
    }
}

Describe 'Get-MtAnssiAdSchemaClassBackward' {
    BeforeAll {
        $script:rows = @(
            Get-ClassRow -Name 'top' -Sub 'top'
            Get-ClassRow -Name 'user' -Poss 'container'
            Get-ClassRow -Name 'container' -Poss 'container'
            Get-ClassRow -Name 'a' -Sub 'container' -Poss 'computer'
            Get-ClassRow -Name 'b' -Sub 'container'
            Get-ClassRow -Name 'leaf' -Poss 'b'
            Get-ClassRow -Name 'alone'
        )
    }

    It 'gives the next step of every class that can reach the target' {
        $next = Get-Next -Row $rows -Target 'user'

        $next['a'] | Should -Be 'user'
        $next['b'] | Should -Be 'user'
        $next['container'] | Should -Be 'user'
    }

    It 'follows a longer way, and leaves out what cannot reach the target' {
        $next = Get-Next -Row $rows -Target 'leaf'

        $next['b'] | Should -Be 'leaf'
        $next['a'] | Should -Be 'b'
        $next.ContainsKey('alone') | Should -BeFalse
        $next.ContainsKey('user') | Should -BeFalse
    }

    It 'gives the same way on every run' {
        $first = Get-Next -Row $rows -Target 'user'
        $second = Get-Next -Row $rows -Target 'user'

        $text = { param($Table) ($Table.Keys | Sort-Object | ForEach-Object {
                    "$_>$($Table[$_])" }) -join ',' }

        & $text $first | Should -Be (& $text $second)
    }
}
