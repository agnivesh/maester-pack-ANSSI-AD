BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    # A classSchema object as the pack's search returns it.
    function Get-ClassRow {
        param([string] $Name, [string] $Sub = 'top', [string[]] $Poss = @(),
            [string[]] $System = @(), [int] $Category = 1, [string] $Defunct)
        $attribute = @{
            lDAPDisplayName = @($Name); subClassOf = @($Sub); possSuperiors = $Poss
            systemPossSuperiors = $System; objectClassCategory = @("$Category")
        }
        if ($Defunct) { $attribute['isDefunct'] = @($Defunct) }
        [PSCustomObject]@{
            DistinguishedName = "CN=$Name,CN=Schema,CN=Configuration,DC=x"; Attribute = $attribute
        }
    }

    # The classes of a clean schema that matter here, as Microsoft documents them.
    function Get-CleanSchema {
        @(
            Get-ClassRow -Name 'top' -Sub 'top' -Category 2
            Get-ClassRow -Name 'person' -Category 0 -System 'container', 'organizationalUnit'
            Get-ClassRow -Name 'organizationalPerson' -Sub 'person' -Category 0 `
                -System 'organizationalUnit', 'container'
            Get-ClassRow -Name 'user' -Sub 'organizationalPerson' `
                -System 'organizationalUnit', 'domainDNS', 'builtinDomain', 'container'
            Get-ClassRow -Name 'computer' -Sub 'user'
            Get-ClassRow -Name 'groupPolicyContainer' -Sub 'container' -System 'container'
            Get-ClassRow -Name 'container' `
                -System 'organizationalUnit', 'container', 'domainDNS', 'server', 'subnet'
            Get-ClassRow -Name 'organizationalUnit' -System 'domainDNS', 'organizationalUnit'
            Get-ClassRow -Name 'domainDNS' -System 'domainDNS'
            Get-ClassRow -Name 'builtinDomain' -System 'domainDNS'
            Get-ClassRow -Name 'serviceConnectionPoint' -Sub 'connectionPoint' `
                -System 'computer', 'container'
            Get-ClassRow -Name 'connectionPoint' -Category 2 -System 'computer', 'container'
            Get-ClassRow -Name 'msDFSR-LocalSettings' -System 'computer'
            Get-ClassRow -Name 'printQueue' -Sub 'connectionPoint' -System 'computer'
            # The classes derived from computer or user that Windows Server ships, with the
            # possible superiors of Microsoft's schema reference (Windows Server 2012).
            Get-ClassRow -Name 'msDS-ManagedServiceAccount' -Sub 'computer' `
                -System 'container', 'organizationalUnit', 'domainDNS'
            Get-ClassRow -Name 'msDS-GroupManagedServiceAccount' -Sub 'computer' `
                -System 'domainDNS', 'organizationalUnit', 'container', 'computer'
            Get-ClassRow -Name 'inetOrgPerson' -Sub 'user' `
                -System 'container', 'organizationalUnit', 'domainDNS'
        )
    }

    function Find-Below {
        param([object[]] $Add = @(), [string[]] $Without = @())
        $rows = @(Get-CleanSchema | Where-Object {
                $_.Attribute['lDAPDisplayName'][0] -notin $Without }) + $Add
        InModuleScope Maester -Parameters @{ Rows = $rows } {
            param($Rows)
            Find-MtAnssiAdSchemaClassBelowComputer -SchemaClass $Rows
        }
    }
}

Describe 'Find-MtAnssiAdSchemaClassBelowComputer' {
    It 'finds nothing in the classes of a clean schema' {
        $result = Find-Below

        $result.Reason | Should -BeNullOrEmpty
        @($result.Finding).Count | Should -Be 0
        @($result.Unassessed).Count | Should -Be 0
    }

    It 'sets the group managed service account of Windows apart, with one row' {
        $result = Find-Below

        @($result.Default).Count | Should -Be 1
        $result.Default[0].Class | Should -Be 'msDS-GroupManagedServiceAccount'
        $result.Default[0].Path | Should -Be 'computer > msDS-GroupManagedServiceAccount'
    }

    It 'sets nothing apart when the schema lacks the class' {
        $result = Find-Below -Without 'msDS-GroupManagedServiceAccount'

        @($result.Default).Count | Should -Be 0
        @($result.Finding).Count | Should -Be 0
    }

    It 'sets it apart whatever the case of its name' {
        $result = Find-Below -Without 'msDS-GroupManagedServiceAccount' -Add (
            Get-ClassRow -Name 'MSDS-groupmanagedserviceaccount' -Sub 'computer' -Poss 'computer')

        @($result.Default).Count | Should -Be 1
        @($result.Finding).Count | Should -Be 0
    }

    It 'reports a class that can hold a user and is allowed below the account class only' {
        $result = Find-Below -Add (Get-ClassRow -Name 'x' -Sub 'container' `
                -Poss 'msDS-GroupManagedServiceAccount')

        @($result.Default.Class) | Should -Be @('msDS-GroupManagedServiceAccount')
        @($result.Finding.Class) | Should -Be @('x')
        $result.Finding[0].Path | Should -Be 'msDS-GroupManagedServiceAccount > x > computer'
    }

    It 'reports a class that is not derived from computer and can hold the account' {
        $result = Find-Below -Without 'msDS-GroupManagedServiceAccount' -Add (
            Get-ClassRow -Name 'x' -System 'computer'), (Get-ClassRow `
                -Name 'msDS-GroupManagedServiceAccount' -Sub 'computer' -System 'x', 'computer')

        @($result.Default.Class) | Should -Be @('msDS-GroupManagedServiceAccount')
        @($result.Finding.Class) | Should -Be @('x')
    }

    It 'reports a user object that can be created below the account class' {
        $result = Find-Below -Without 'user' -Add (Get-ClassRow -Name 'user' `
                -Sub 'organizationalPerson' -System 'msDS-GroupManagedServiceAccount')

        @($result.Default.Class) | Should -Be @('msDS-GroupManagedServiceAccount')
        $result.Finding.Class | Should -Contain 'user'
    }

    It 'reports a class derived from the account class, and another derived from computer' {
        $result = Find-Below -Add (Get-ClassRow -Name 'derived' `
                -Sub 'msDS-GroupManagedServiceAccount' -Poss 'computer'),
        (Get-ClassRow -Name 'other' -Sub 'computer' -Poss 'computer')

        @($result.Default.Class) | Should -Be @('msDS-GroupManagedServiceAccount')
        @($result.Finding.Class | Sort-Object) | Should -Be @('derived', 'other')
    }

    It 'passes for a class derived from computer by a third party, with nothing dangerous' {
        $result = Find-Below -Add (Get-ClassRow -Name 'vendorAccount' -Sub 'computer' `
                -System 'container')

        @($result.Finding).Count | Should -Be 0
        @($result.Default.Class) | Should -Be @('msDS-GroupManagedServiceAccount')
    }

    It 'reports a dangerous class once, and not the default class with it' {
        $result = Find-Below -Add (Get-ClassRow -Name 'ms-Exch-Storage-Group' -Sub 'container' `
                -Poss 'computer')

        @($result.Default.Class) | Should -Be @('msDS-GroupManagedServiceAccount')
        @($result.Finding.Class) | Should -Be @('ms-Exch-Storage-Group')
    }

    It 'reports the class when computer is no possible superior, its own or inherited' {
        $result = Find-Below -Without 'msDS-GroupManagedServiceAccount' -Add (Get-ClassRow `
                -Name 'msDS-GroupManagedServiceAccount' -Sub 'computer' `
                -System 'msDS-ManagedServiceAccount')

        @($result.Default).Count | Should -Be 0
        @($result.Finding.Class) | Should -Be @('msDS-GroupManagedServiceAccount')
    }

    It 'sets nothing apart when computer is no possible superior and nothing allows it below' {
        $result = Find-Below -Without 'msDS-GroupManagedServiceAccount' -Add (Get-ClassRow `
                -Name 'msDS-GroupManagedServiceAccount' -Sub 'computer' `
                -System 'container', 'organizationalUnit')

        @($result.Default).Count | Should -Be 0
        @($result.Finding).Count | Should -Be 0
    }

    It 'finds a class derived from container that is allowed below computer' {
        $result = Find-Below -Add (Get-ClassRow -Name 'ms-Exch-Storage-Group' -Sub 'container' `
                -Poss 'computer')

        @($result.Finding).Count | Should -Be 1
        $result.Finding[0].Class | Should -Be 'ms-Exch-Storage-Group'
        $result.Finding[0].Target | Should -Be ('computer, groupPolicyContainer, inetOrgPerson, ' +
            'msDS-GroupManagedServiceAccount, msDS-ManagedServiceAccount, user')
        $result.Finding[0].Path | Should -Be 'computer > ms-Exch-Storage-Group > computer'
    }

    It 'compares class names without regard to case' {
        $result = Find-Below -Add (Get-ClassRow -Name 'x' -Sub 'CONTAINER' -Poss 'Computer')

        @($result.Finding).Count | Should -Be 1
    }

    It 'takes the possible superiors of a superclass, which a class inherits' {
        $result = Find-Below -Add (
            Get-ClassRow -Name 'base' -Sub 'container' -Poss 'computer'),
        (Get-ClassRow -Name 'derived' -Sub 'base')

        @($result.Finding.Class | Sort-Object) | Should -Be @('base', 'derived')
    }

    It 'finds a class allowed below user, the superclass of computer' {
        $result = Find-Below -Add (Get-ClassRow -Name 'x' -Sub 'container' -Poss 'user')

        @($result.Finding).Count | Should -Be 1
    }

    It 'finds a class that can hold a user although it is not derived from container' {
        $result = Find-Below -Without 'inetOrgPerson' -Add (
            Get-ClassRow -Name 'x' -Poss 'computer'),
        (Get-ClassRow -Name 'inetOrgPerson' -Sub 'user' -Poss 'x')

        @($result.Finding).Count | Should -Be 1
        $result.Finding[0].Class | Should -Be 'x'
        $result.Finding[0].Path | Should -Be 'computer > x > inetOrgPerson'
    }

    It 'finds a class that can hold a subclass of groupPolicyContainer' {
        $result = Find-Below -Add (Get-ClassRow -Name 'x' -Poss 'computer'),
        (Get-ClassRow -Name 'gpoHolder' -Sub 'groupPolicyContainer' -Poss 'x')

        $result.Finding[0].Class | Should -Be 'x'
        $result.Finding[0].Target | Should -Match 'gpoHolder'
    }

    It 'finds a user class that is allowed below computer itself' {
        $result = Find-Below -Without 'inetOrgPerson' -Add (
            Get-ClassRow -Name 'inetOrgPerson' -Sub 'user' -Poss 'computer')

        $result.Finding[0].Path | Should -Be 'computer > inetOrgPerson'
        $result.Finding[0].Class | Should -Be 'inetOrgPerson'
    }

    It 'follows a chain of classes, and reports the class below computer' {
        $result = Find-Below -Add (Get-ClassRow -Name 'a' -Poss 'computer'),
        (Get-ClassRow -Name 'b' -Poss 'a'), (Get-ClassRow -Name 'c' -Sub 'container' -Poss 'b')

        $result.Finding[0].Class | Should -Be 'a'
        $result.Finding[0].Path | Should -Be 'computer > a > b > c > computer'
    }

    It 'ignores a <Kind> class' -ForEach @(
        @{ Kind = 'auxiliary'; Row = @{ Category = 3 } }
        @{ Kind = 'abstract'; Row = @{ Category = 2 } }
        @{ Kind = 'defunct'; Row = @{ Defunct = 'TRUE' } }
    ) {
        $result = Find-Below -Add (Get-ClassRow -Name 'x' -Sub 'container' -Poss 'computer' @Row)

        @($result.Finding).Count | Should -Be 0
    }

    It 'keeps a class that is not defunct' {
        $result = Find-Below -Add (Get-ClassRow -Name 'x' -Sub 'container' -Poss 'computer' `
                -Defunct 'FALSE')

        @($result.Finding).Count | Should -Be 1
    }

    It 'counts a class whose superclass was not returned as not assessed' {
        $result = Find-Below -Add (Get-ClassRow -Name 'x' -Sub 'missing' -Poss 'computer')

        @($result.Finding).Count | Should -Be 0
        @($result.Unassessed) | Should -Be @('x')
    }

    It 'counts a class with a loop in its superclasses as not assessed, and ends' {
        $result = Find-Below -Add (Get-ClassRow -Name 'p' -Sub 'q'),
        (Get-ClassRow -Name 'q' -Sub 'p')

        @($result.Unassessed | Sort-Object) | Should -Be @('p', 'q')
    }

    It 'counts an object without a name as not assessed' {
        $nameless = [PSCustomObject]@{
            DistinguishedName = 'CN=odd,CN=Schema,CN=Configuration,DC=x'; Attribute = @{} }

        $result = Find-Below -Add $nameless

        @($result.Unassessed) | Should -Be @('CN=odd,CN=Schema,CN=Configuration,DC=x')
    }

    It 'finds a class allowed below a subclass of computer, whose objects are computers too' {
        $result = Find-Below -Add (Get-ClassRow -Name 'x' -Sub 'container' `
                -Poss 'msDS-ManagedServiceAccount')

        @($result.Finding).Count | Should -Be 1
        $result.Finding[0].Class | Should -Be 'x'
        $result.Finding[0].Path | Should -Be 'msDS-ManagedServiceAccount > x > computer'
    }

    It 'reports a class that is allowed below computer and below its subclass once' {
        $result = Find-Below -Add (Get-ClassRow -Name 'x' -Sub 'container' -Poss 'computer')

        @($result.Finding).Count | Should -Be 1
        $result.Finding[0].Path | Should -Be 'computer > x > computer'
    }

    It 'keeps the class that is in use when a defunct class has the same name, in either order' `
        -ForEach @(@{ Order = 'defunct first' }, @{ Order = 'defunct last' }) {
        $active = Get-ClassRow -Name 'x' -Sub 'container' -Poss 'computer'
        $defunct = Get-ClassRow -Name 'X' -Sub 'top' -Defunct 'TRUE'
        $rows = @($active, $defunct)
        if ($Order -eq 'defunct first') { $rows = @($defunct, $active) }

        $result = Find-Below -Add $rows

        @($result.Finding).Count | Should -Be 1
        @($result.Unassessed).Count | Should -Be 0
    }

    It 'judges nothing by two classes in use with the same name, <Order>' -ForEach @(
        @{ Order = 'dangerous first' }
        @{ Order = 'dangerous last' }
    ) {
        $rows = @((Get-ClassRow -Name 'x' -Sub 'container' -Poss 'computer'),
            (Get-ClassRow -Name 'x' -Sub 'top'))
        if ($Order -eq 'dangerous last') { [array]::Reverse($rows) }

        $result = Find-Below -Add ($rows + (Get-ClassRow -Name 'y' -Sub 'x' -Poss 'computer') +
            (Get-ClassRow -Name 'sure' -Sub 'container' -Poss 'computer'))

        @($result.Unassessed | Sort-Object) | Should -Be @('x', 'y')
        @($result.Finding.Class) | Should -Be @('sure')
    }

    It 'gives a reason when the computer class was not returned' {
        $result = Find-Below -Without 'computer'

        $result.Reason | Should -Match 'computer class'
        @($result.Finding).Count | Should -Be 0
    }
}
