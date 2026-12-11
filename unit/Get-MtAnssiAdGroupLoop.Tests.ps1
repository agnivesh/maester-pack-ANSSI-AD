BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    # A group as the pack's own search returns it, with the groups and users it holds and,
    # when given, the groups it is a member of.
    function Get-Group {
        param([string] $Name, [string[]] $Member = @(), [string[]] $MemberOf)
        $values = @{
            name   = @($Name)
            member = [string[]]@($Member | ForEach-Object { "CN=$_,DC=x" })
        }
        if ($MemberOf) {
            $values['memberOf'] = [string[]]@($MemberOf | ForEach-Object { "CN=$_,DC=x" })
        }
        [PSCustomObject]@{ DistinguishedName = "CN=$Name,DC=x"; Attribute = $values }
    }

    function Get-Loop {
        param([object[]] $Group)
        InModuleScope Maester -Parameters @{ Group = $Group } {
            param($Group)
            @(Get-MtAnssiAdGroupLoop -Group $Group)
        }
    }

    function Get-LoopName {
        param([object[]] $Loop)
        @($Loop | ForEach-Object { @($_.Group | ForEach-Object { $_.Name }) -join ',' })
    }
}

Describe 'Get-MtAnssiAdGroupLoop' {
    It 'finds two groups that hold each other, sorted by name' {
        $loops = Get-Loop -Group @(
            Get-Group -Name 'Ops' -Member 'Admins'
            Get-Group -Name 'Admins' -Member 'Ops'
        )

        Get-LoopName -Loop $loops | Should -Be @('Admins,Ops')
    }

    It 'finds a longer loop and leaves out a group that only leads into it' {
        $loops = Get-Loop -Group @(
            Get-Group -Name 'A' -Member 'C', 'Outside'
            Get-Group -Name 'B' -Member 'A'
            Get-Group -Name 'C' -Member 'B'
            Get-Group -Name 'Outside'
        )

        Get-LoopName -Loop $loops | Should -Be @('A,B,C')
    }

    It 'finds a group that is a member of itself' {
        Get-LoopName -Loop (Get-Loop -Group @(Get-Group -Name 'Self' -Member 'Self')) |
            Should -Be @('Self')
    }

    It 'returns the loops sorted by the name of their first group' {
        $loops = Get-Loop -Group @(
            Get-Group -Name 'Y' -Member 'Z'; Get-Group -Name 'Z' -Member 'Y'
            Get-Group -Name 'B' -Member 'A'; Get-Group -Name 'A' -Member 'B'
        )

        Get-LoopName -Loop $loops | Should -Be @('A,B', 'Y,Z')
    }

    It 'follows a member name written in another case' {
        $loops = Get-Loop -Group @(
            Get-Group -Name 'A' -Member 'b'
            Get-Group -Name 'B' -Member 'A'
        )

        Get-LoopName -Loop $loops | Should -Be @('A,B')
    }

    It 'finds no loop in nesting without a cycle, or through members that are not groups' {
        $loops = Get-Loop -Group @(
            Get-Group -Name 'A' -Member 'alice', 'B'
            Get-Group -Name 'B' -Member 'C', 'bob'
            Get-Group -Name 'C' -Member 'alice'
        )

        $loops.Count | Should -Be 0
    }

    It 'names a group by its distinguished name when its name was not read' {
        $group = Get-Group -Name 'Self' -Member 'Self'
        $group.Attribute.Remove('name')

        Get-LoopName -Loop (Get-Loop -Group @($group)) | Should -Be @('CN=Self,DC=x')
    }

    It 'finds a loop through memberOf when the member attribute of a group was not read' {
        $hidden = Get-Group -Name 'A'
        $hidden.Attribute.Remove('member')
        $loops = Get-Loop -Group @($hidden, (Get-Group -Name 'B' -Member 'A' -MemberOf 'A'))

        Get-LoopName -Loop $loops | Should -Be @('A,B')
    }

    It 'lists a loop seen through both member and memberOf once' {
        $loops = Get-Loop -Group @(
            Get-Group -Name 'A' -Member 'B' -MemberOf 'B'
            Get-Group -Name 'B' -Member 'A' -MemberOf 'A'
            Get-Group -Name 'Self' -Member 'Self' -MemberOf 'Self'
        )

        Get-LoopName -Loop $loops | Should -Be @('A,B', 'Self')
    }

    It 'ignores memberOf values that are not groups of the input' {
        $loops = Get-Loop -Group @(
            Get-Group -Name 'A' -Member 'B' -MemberOf 'Outside'
            Get-Group -Name 'B' -MemberOf 'A'
        )

        $loops.Count | Should -Be 0
    }

    It 'returns nothing for no group' {
        (Get-Loop -Group @()).Count | Should -Be 0
    }
}
