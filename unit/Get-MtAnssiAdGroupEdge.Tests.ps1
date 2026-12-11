BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-Group {
        param([string] $Name, [string[]] $Member, [string[]] $MemberOf)
        $values = @{}
        if ($Member) { $values['member'] = [string[]]@($Member | ForEach-Object { "CN=$_,DC=x" }) }
        if ($MemberOf) {
            $values['memberOf'] = [string[]]@($MemberOf | ForEach-Object { "CN=$_,DC=x" })
        }
        [PSCustomObject]@{ DistinguishedName = "CN=$Name,DC=x"; Attribute = $values }
    }

    function Get-Edge {
        param([object[]] $Group)
        $lookup = @{}
        foreach ($item in $Group) { $lookup[$item.DistinguishedName] = $true }
        InModuleScope Maester -Parameters @{ Group = $Group; Lookup = $lookup } {
            param($Group, $Lookup)
            Get-MtAnssiAdGroupEdge -Group $Group -Lookup $Lookup
        }
    }
}

Describe 'Get-MtAnssiAdGroupEdge' {
    It 'takes an edge from the member attribute of the group that holds' {
        $edge = Get-Edge -Group @((Get-Group -Name 'A' -Member 'B'), (Get-Group -Name 'B'))

        @($edge.Forward['CN=A,DC=x']) | Should -Be @('CN=B,DC=x')
        @($edge.Reverse['CN=B,DC=x']) | Should -Be @('CN=A,DC=x')
    }

    It 'takes an edge from the memberOf attribute of the group that is held' {
        $edge = Get-Edge -Group @((Get-Group -Name 'A'), (Get-Group -Name 'B' -MemberOf 'A'))

        @($edge.Forward['CN=A,DC=x']) | Should -Be @('CN=B,DC=x')
        @($edge.Reverse['CN=B,DC=x']) | Should -Be @('CN=A,DC=x')
    }

    It 'keeps an edge seen on both sides once, whatever the case' {
        $edge = Get-Edge -Group @(
            (Get-Group -Name 'A' -Member 'b'), (Get-Group -Name 'B' -MemberOf 'A'))

        @($edge.Forward['CN=A,DC=x']).Count | Should -Be 1
        @($edge.Reverse['CN=B,DC=x']).Count | Should -Be 1
    }

    It 'leaves out members and memberships that are not groups of the lookup' {
        $edge = Get-Edge -Group @(Get-Group -Name 'A' -Member 'alice' -MemberOf 'Outside')

        @($edge.Forward['CN=A,DC=x']).Count | Should -Be 0
        @($edge.Reverse['CN=A,DC=x']).Count | Should -Be 0
    }

    It 'skips a row that is not a group of the lookup' {
        $group = @((Get-Group -Name 'A' -Member 'B'), (Get-Group -Name 'B' -MemberOf 'A'))
        $outside = Get-Group -Name 'Outside' -Member 'A' -MemberOf 'B'
        $edge = InModuleScope Maester -Parameters @{ Group = $group + $outside } {
            param($Group)
            Get-MtAnssiAdGroupEdge -Group $Group -Lookup @{ 'CN=A,DC=x' = 1; 'CN=B,DC=x' = 1 }
        }

        @($edge.Forward.Keys | Sort-Object) | Should -Be @('CN=A,DC=x', 'CN=B,DC=x')
        @($edge.Forward['CN=A,DC=x']) | Should -Be @('CN=B,DC=x')
        @($edge.Reverse['CN=A,DC=x']).Count | Should -Be 0
    }

    It 'gives every group of the lookup a key, with or without edges' {
        $edge = Get-Edge -Group @((Get-Group -Name 'A'), (Get-Group -Name 'B'))

        @($edge.Forward.Keys | Sort-Object) | Should -Be @('CN=A,DC=x', 'CN=B,DC=x')
        @($edge.Reverse.Keys | Sort-Object) | Should -Be @('CN=A,DC=x', 'CN=B,DC=x')
    }
}
