BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:domainSid = 'S-1-5-21-1-2-3'

    function Get-Dn {
        param([string] $Name)
        "CN=$Name,CN=Users,DC=contoso,DC=com"
    }

    function Get-Object {
        param([string] $Name, [string] $Rid, [object] $PrimaryGroupId = $null)
        $sid = if ($Rid -like 'S-*') { $Rid } else { "$script:domainSid-$Rid" }
        [PSCustomObject]@{
            DistinguishedName = Get-Dn $Name
            Name              = $Name
            SamAccountName    = $Name
            Sid               = [PSCustomObject]@{ Value = $sid }
            PrimaryGroupId    = $PrimaryGroupId
        }
    }

    # Builds the index and resolves the closure of the given root groups, by name.
    function Resolve-Closure {
        param(
            [object[]] $User = @(),
            [object[]] $Computer = @(),
            [object[]] $Group = @(),
            [hashtable] $PrimaryGroup = @{},
            [hashtable] $Member = @{},
            [string[]] $Root = @('Domain Admins')
        )
        $parameters = @{
            User = $User; Computer = $Computer; Group = $Group; PrimaryGroup = $PrimaryGroup
            Member = $Member; Root = $Root; DomainSid = $script:domainSid
        }
        InModuleScope Maester -Parameters $parameters {
            param($User, $Computer, $Group, $PrimaryGroup, $Member, $Root, $DomainSid)
            $index = Get-MtAnssiAdDirectoryIndex -User $User -Computer $Computer -Group $Group `
                -PrimaryGroup $PrimaryGroup -DomainSid $DomainSid
            $rootGroup = @($Group | Where-Object { $Root -contains $_.Name })
            Resolve-MtAnssiAdPrivilegedClosure -RootGroup $rootGroup -MemberMap $Member `
                -Index $index
        }
    }

    # The names of the accounts found. (Account.Item would call the indexer of the array.)
    function Get-Name {
        param([object] $Closure)
        @($Closure.Account | ForEach-Object { $_.Item.Name })
    }

    $script:admins = Get-Object -Name 'Domain Admins' -Rid '512'
    $script:ops = Get-Object -Name 'Ops' -Rid '1200'
}

Describe 'Resolve-MtAnssiAdPrivilegedClosure' {
    It 'finds a direct member, with the root group and the link' {
        $closure = Resolve-Closure -User @(Get-Object -Name 'alice' -Rid '1100') `
            -Group @($admins) -Member @{ (Get-Dn 'Domain Admins') = @(Get-Dn 'alice') }

        $closure.Account.Count | Should -Be 1
        $closure.Account[0].Item.Name | Should -Be 'alice'
        $closure.Account[0].Kind | Should -Be 'User'
        $closure.Account[0].Group | Should -Be @('Domain Admins')
        $closure.Account[0].Link | Should -Be @('Member')
        $closure.Unresolved.Count | Should -Be 0
    }

    It 'finds a member of a nested group and names the root group' {
        $closure = Resolve-Closure -User @(Get-Object -Name 'bob' -Rid '1101') `
            -Group @($admins, $ops) -Member @{
            (Get-Dn 'Domain Admins') = @(Get-Dn 'Ops'); (Get-Dn 'Ops') = @(Get-Dn 'bob')
        }

        Get-Name $closure | Should -Be @('bob')
        $closure.Account[0].Group | Should -Be @('Domain Admins')
    }

    It 'finds a user and a computer whose primary group is the root group' {
        $closure = Resolve-Closure -User @(Get-Object -Name 'carol' -Rid '1102') `
            -Computer @(Get-Object -Name 'PC1' -Rid '1103' -PrimaryGroupId 512) `
            -Group @($admins) -PrimaryGroup @{ (Get-Dn 'carol') = 512 } `
            -Member @{ (Get-Dn 'Domain Admins') = @() }

        Get-Name $closure | Sort-Object | Should -Be @('carol', 'PC1')
        @($closure.Account.Link | Sort-Object -Unique) | Should -Be @('PrimaryGroup')
        ($closure.Account | Where-Object { $_.Item.Name -eq 'PC1' }).Kind | Should -Be 'Computer'
    }

    It 'lists a member outside the collected data as unresolved, with its root group' {
        $fsp = 'CN=S-1-5-21-9-9-9-1105,CN=ForeignSecurityPrincipals,DC=contoso,DC=com'
        $closure = Resolve-Closure -Group @($admins) -Member @{ (Get-Dn 'Domain Admins') = @($fsp) }

        $closure.Account.Count | Should -Be 0
        $closure.Unresolved.Count | Should -Be 1
        $closure.Unresolved[0].DistinguishedName | Should -Be $fsp
        $closure.Unresolved[0].Group | Should -Be @('Domain Admins')
    }

    It 'lists a nested group whose members were not read as unresolved' {
        $closure = Resolve-Closure -Group @($admins, $ops) -Member @{
            (Get-Dn 'Domain Admins') = @(Get-Dn 'Ops')
        }

        $closure.Unresolved.DistinguishedName | Should -Be @(Get-Dn 'Ops')
    }

    It 'stops on a loop in the nesting' {
        $closure = Resolve-Closure -User @(Get-Object -Name 'dave' -Rid '1104') `
            -Group @($admins, $ops) -Member @{
            (Get-Dn 'Domain Admins') = @(Get-Dn 'Ops')
            (Get-Dn 'Ops')           = @((Get-Dn 'Domain Admins'), (Get-Dn 'dave'))
        }

        Get-Name $closure | Should -Be @('dave')
    }

    It 'lists an account reached through two roots once, with both groups and links' {
        $closure = Resolve-Closure -User @(Get-Object -Name 'erin' -Rid '1105') `
            -Group @($admins, $ops) -PrimaryGroup @{ (Get-Dn 'erin') = 1200 } `
            -Root 'Domain Admins', 'Ops' -Member @{
            (Get-Dn 'Domain Admins') = @(Get-Dn 'erin'); (Get-Dn 'Ops') = @()
        }

        $closure.Account.Count | Should -Be 1
        $closure.Account[0].Group | Should -Be @('Domain Admins', 'Ops')
        $closure.Account[0].Link | Should -Be @('Member', 'PrimaryGroup')
    }

    It 'matches distinguished names without regard to case' {
        $closure = Resolve-Closure -User @(Get-Object -Name 'fay' -Rid '1106') -Group @($admins) `
            -Member @{ (Get-Dn 'Domain Admins').ToUpperInvariant() = @((Get-Dn 'fay').ToLower()) }

        Get-Name $closure | Should -Be @('fay')
    }

    It 'counts the users and computers whose primary group was not read' {
        $closure = Resolve-Closure -User @(Get-Object -Name 'gil' -Rid '1107') `
            -Computer @(Get-Object -Name 'PC2' -Rid '1108') -Group @($admins) `
            -Member @{ (Get-Dn 'Domain Admins') = @() }

        $closure.UnknownPrimaryGroup | Should -Be 2
    }
}
