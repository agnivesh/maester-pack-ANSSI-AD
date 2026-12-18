BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-ClassRow {
        param([string] $Name, [string] $Sub = 'top', [string[]] $Poss = @(),
            [string] $Defunct = 'FALSE', [string] $Category = '1')
        [PSCustomObject]@{
            DistinguishedName = "CN=$Name,CN=Schema"
            Attribute         = @{
                lDAPDisplayName = @($Name); subClassOf = @($Sub); possSuperiors = $Poss
                systemPossSuperiors = @(); objectClassCategory = @($Category)
                isDefunct = @($Defunct)
            }
        }
    }

    function Get-Parent {
        param([object[]] $Row)
        InModuleScope Maester -Parameters @{ Row = $Row } {
            param($Row)
            Get-MtAnssiAdDmsaParent -Model (ConvertTo-MtAnssiAdSchemaClassModel -SchemaClass $Row)
        }
    }

    $script:chain = @(
        Get-ClassRow -Name 'top' -Sub 'top'
        Get-ClassRow -Name 'computer' -Poss 'container', 'organizationalUnit'
        Get-ClassRow -Name 'msDS-ManagedServiceAccount' -Sub 'computer' -Poss 'domainDNS'
        Get-ClassRow -Name 'msDS-GroupManagedServiceAccount' -Sub 'msDS-ManagedServiceAccount'
    )
}

Describe 'Get-MtAnssiAdDmsaParent' {
    It 'collects the possible superiors along the chain of superclasses' {
        $rows = $chain + (Get-ClassRow -Name 'msDS-DelegatedManagedServiceAccount' `
                -Sub 'msDS-GroupManagedServiceAccount')

        $parent = Get-Parent -Row $rows

        $parent.Status | Should -Be 'Found'
        $parent.Parent | Should -Be @('container', 'domaindns', 'organizationalunit') -Because (
            'the names come back in lower case, sorted')
    }

    It 'adds the superiors of the class itself' {
        $rows = $chain + (Get-ClassRow -Name 'msDS-DelegatedManagedServiceAccount' `
                -Sub 'msDS-GroupManagedServiceAccount' -Poss 'msDS-Own')

        (Get-Parent -Row $rows).Parent | Should -Contain 'msds-own'
    }

    It 'says Absent when the schema has no such class' {
        (Get-Parent -Row $chain).Status | Should -Be 'Absent'
    }

    It 'says Absent for a defunct class, which cannot have an object' {
        $rows = $chain + (Get-ClassRow -Name 'msDS-DelegatedManagedServiceAccount' `
                -Sub 'msDS-GroupManagedServiceAccount' -Defunct 'TRUE')

        (Get-Parent -Row $rows).Status | Should -Be 'Absent'
    }

    It 'says Unknown when a superclass is missing, never Absent' {
        $rows = @(Get-ClassRow -Name 'top' -Sub 'top') + (Get-ClassRow `
                -Name 'msDS-DelegatedManagedServiceAccount' -Sub 'msDS-Gone')

        $parent = Get-Parent -Row $rows

        $parent.Status | Should -Be 'Unknown'
        $parent.Parent.Count | Should -Be 0
    }
}
