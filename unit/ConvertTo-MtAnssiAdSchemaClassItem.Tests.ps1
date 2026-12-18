BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function ConvertTo-Item {
        param([hashtable] $Attribute)
        $row = [PSCustomObject]@{
            DistinguishedName = 'CN=x,CN=Schema,DC=x'; Attribute = $Attribute }
        InModuleScope Maester -Parameters @{ Row = $row } {
            param($Row)
            ConvertTo-MtAnssiAdSchemaClassItem -Row $Row
        }
    }
}

Describe 'ConvertTo-MtAnssiAdSchemaClassItem' {
    It 'reads the name, the superclass and the possible superiors in lower case' {
        $item = ConvertTo-Item -Attribute @{
            lDAPDisplayName = @('Ms-Exch'); subClassOf = @('Container')
            possSuperiors = @('Computer'); systemPossSuperiors = @('organizationalUnit', '')
            objectClassCategory = @('1')
        }

        $item.Name | Should -Be 'Ms-Exch'
        $item.Parent | Should -Be 'container'
        $item.Superior | Should -Be @('computer', 'organizationalunit')
        $item.Instantiable | Should -BeTrue
        $item.Chain | Should -BeNullOrEmpty
    }

    It 'returns nothing for an object without a name' {
        ConvertTo-Item -Attribute @{ subClassOf = @('top') } | Should -BeNullOrEmpty
    }

    It 'takes a class with <Name> as one that cannot have an object' -ForEach @(
        @{ Name = 'category 2'; Attribute = @{ objectClassCategory = @('2') } }
        @{ Name = 'category 3'; Attribute = @{ objectClassCategory = @('3') } }
        @{ Name = 'isDefunct TRUE'; Attribute = @{ isDefunct = @('TRUE') } }
    ) {
        $Attribute['lDAPDisplayName'] = @('x')

        (ConvertTo-Item -Attribute $Attribute).Instantiable | Should -BeFalse
    }

    It 'says whether the class is defunct' -ForEach @(
        @{ Value = 'TRUE'; Expected = $true }, @{ Value = 'FALSE'; Expected = $false }
    ) {
        $item = ConvertTo-Item -Attribute @{ lDAPDisplayName = @('x'); isDefunct = @($Value) }

        $item.Defunct | Should -Be $Expected
    }

    It 'keeps a class whose category was not returned' {
        (ConvertTo-Item -Attribute @{ lDAPDisplayName = @('x') }).Instantiable | Should -BeTrue
    }
}
