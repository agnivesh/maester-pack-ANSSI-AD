BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
}

Describe 'Get-MtAnssiAdIncompleteObject' {
    It 'returns nothing when every object carries every property' {
        $result = InModuleScope Maester {
            $objects = @(
                [PSCustomObject]@{ Name = 'a'; Enabled = $true }
                [PSCustomObject]@{ Name = 'b'; Enabled = $false }
            )
            @(Get-MtAnssiAdIncompleteObject -InputObject $objects -Property 'Name', 'Enabled')
        }

        $result.Count | Should -Be 0
    }

    It 'keeps a property whose value is false, zero or empty text as complete' {
        $result = InModuleScope Maester {
            $objects = @([PSCustomObject]@{ Enabled = $false; Count = 0; Text = '' })
            $names = 'Enabled', 'Count', 'Text'
            @(Get-MtAnssiAdIncompleteObject -InputObject $objects -Property $names)
        }

        $result.Count | Should -Be 0
    }

    It 'returns the object whose property is null' {
        $result = InModuleScope Maester {
            $objects = @(
                [PSCustomObject]@{ Name = 'a'; Enabled = $true }
                [PSCustomObject]@{ Name = 'b'; Enabled = $null }
            )
            @(Get-MtAnssiAdIncompleteObject -InputObject $objects -Property 'Enabled')
        }

        $result.Count | Should -Be 1
        $result[0].Name | Should -Be 'b'
    }

    It 'returns the object that does not have the property' {
        $result = InModuleScope Maester {
            $objects = @(
                [PSCustomObject]@{ Name = 'a'; Enabled = $true }
                [PSCustomObject]@{ Name = 'b' }
            )
            @(Get-MtAnssiAdIncompleteObject -InputObject $objects -Property 'Enabled')
        }

        $result.Count | Should -Be 1
        $result[0].Name | Should -Be 'b'
    }

    It 'returns the object that does not have the property under strict mode' {
        $result = InModuleScope Maester {
            Set-StrictMode -Version Latest
            $objects = @([PSCustomObject]@{ Name = 'b' })
            @(Get-MtAnssiAdIncompleteObject -InputObject $objects -Property 'Enabled')
        }

        $result.Count | Should -Be 1
    }

    It 'returns a null element of the collection' {
        $result = InModuleScope Maester {
            $objects = @([PSCustomObject]@{ Name = 'a' }, $null)
            , @(Get-MtAnssiAdIncompleteObject -InputObject $objects -Property 'Name')
        }

        $result.Count | Should -Be 1
        $result[0] | Should -Be $null
    }

    It 'returns an object once when several properties are missing' {
        $result = InModuleScope Maester {
            $objects = @([PSCustomObject]@{ Name = 'a'; Enabled = $null })
            @(Get-MtAnssiAdIncompleteObject -InputObject $objects -Property 'Enabled', 'Other')
        }

        $result.Count | Should -Be 1
    }

    It 'checks every named property, not only the first' {
        $result = InModuleScope Maester {
            $objects = @([PSCustomObject]@{ Name = 'a'; Enabled = $true; Other = $null })
            @(Get-MtAnssiAdIncompleteObject -InputObject $objects -Property 'Enabled', 'Other')
        }

        $result.Count | Should -Be 1
    }

    It 'returns nothing for an empty collection' {
        $result = InModuleScope Maester {
            @(Get-MtAnssiAdIncompleteObject -InputObject @() -Property 'Name')
        }

        $result.Count | Should -Be 0
    }

    It 'keeps the order of the input' {
        $result = InModuleScope Maester {
            $objects = @(
                [PSCustomObject]@{ Name = 'c'; Enabled = $null }
                [PSCustomObject]@{ Name = 'a'; Enabled = $true }
                [PSCustomObject]@{ Name = 'b' }
            )
            @(Get-MtAnssiAdIncompleteObject -InputObject $objects -Property 'Enabled')
        }

        ($result | ForEach-Object Name) -join ',' | Should -Be 'c,b'
    }
}
