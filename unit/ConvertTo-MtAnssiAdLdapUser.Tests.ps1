BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function ConvertTo-Row {
        param(
            [AllowNull()] [string] $Dn = 'CN=alice,OU=Users,DC=contoso,DC=com',
            [object] $Attribute
        )
        InModuleScope Maester -Parameters @{ Dn = $Dn; Attribute = $Attribute } {
            param($Dn, $Attribute)
            ConvertTo-MtAnssiAdLdapUser -DistinguishedName $Dn -Attribute $Attribute
        }
    }

    function Get-Attribute {
        @{
            sAMAccountName     = @('alice')
            userAccountControl = @('512')
            primaryGroupID     = @('513')
        }
    }
}

Describe 'ConvertTo-MtAnssiAdLdapUser' {
    Context 'values read' {
        It 'returns the distinguished name, the account name and typed numbers' {
            $row = ConvertTo-Row -Attribute (Get-Attribute)

            $row.DistinguishedName | Should -Be 'CN=alice,OU=Users,DC=contoso,DC=com'
            $row.Name | Should -Be 'alice'
            $row.UserAccountControl | Should -BeOfType [int]
            $row.UserAccountControl | Should -Be 512
            $row.PrimaryGroupId | Should -BeOfType [int]
            $row.PrimaryGroupId | Should -Be 513
        }

        It 'reads a userAccountControl with the top bit set, stored as a negative number' {
            $attribute = Get-Attribute
            $attribute.userAccountControl = @('-2147483136')

            (ConvertTo-Row -Attribute $attribute).UserAccountControl | Should -Be (-2147483136)
        }

        It 'matches the attribute names whatever their case' {
            $attribute = [System.Collections.Generic.Dictionary[string, object]]::new()
            $attribute['samaccountname'] = @('bob')
            $attribute['USERACCOUNTCONTROL'] = @('514')
            $attribute['PrimaryGroupId'] = @('512')

            $row = ConvertTo-Row -Attribute $attribute

            $row.Name | Should -Be 'bob'
            $row.UserAccountControl | Should -Be 514
            $row.PrimaryGroupId | Should -Be 512
        }

        It 'reads a value given as a single string, not in an array' {
            $attribute = Get-Attribute
            $attribute.primaryGroupID = '512'

            (ConvertTo-Row -Attribute $attribute).PrimaryGroupId | Should -Be 512
        }
    }

    Context 'values not read are null, never 0' {
        It 'returns null for <Name> when it is <Label>' -ForEach @(
            foreach ($name in 'userAccountControl', 'primaryGroupID') {
                @{ Name = $name; Label = 'absent'; Value = 'absent' }
                @{ Name = $name; Label = 'empty'; Value = @() }
                @{ Name = $name; Label = 'an empty string'; Value = @('') }
                @{ Name = $name; Label = 'not a number'; Value = @('x') }
                @{ Name = $name; Label = 'a decimal'; Value = @('513.5') }
                @{ Name = $name; Label = 'out of range'; Value = @('4294967296') }
                @{ Name = $name; Label = 'several values'; Value = @('513', '512') }
            }
        ) {
            $attribute = Get-Attribute
            if ($Value -eq 'absent') { $attribute.Remove($Name) }
            else { $attribute[$Name] = $Value }

            $row = ConvertTo-Row -Attribute $attribute
            $property = @{
                primaryGroupID     = 'PrimaryGroupId'
                userAccountControl = 'UserAccountControl'
            }[$Name]

            $row.$property | Should -Be $null
        }

        It 'returns a null name when sAMAccountName is <Label>' -ForEach @(
            @{ Label = 'absent'; Value = 'absent' }
            @{ Label = 'several values'; Value = @('a', 'b') }
        ) {
            $attribute = Get-Attribute
            if ($Value -eq 'absent') { $attribute.Remove('sAMAccountName') } else {
                $attribute.sAMAccountName = $Value
            }

            (ConvertTo-Row -Attribute $attribute).Name | Should -Be $null
        }

        It 'returns null values when no attribute was returned' {
            $row = ConvertTo-Row -Attribute @{}

            $row.Name | Should -Be $null
            $row.UserAccountControl | Should -Be $null
            $row.PrimaryGroupId | Should -Be $null
        }

        It 'returns null values when the attributes are null' {
            $row = ConvertTo-Row -Attribute $null

            $row.DistinguishedName | Should -Be 'CN=alice,OU=Users,DC=contoso,DC=com'
            $row.PrimaryGroupId | Should -Be $null
        }
    }
}
