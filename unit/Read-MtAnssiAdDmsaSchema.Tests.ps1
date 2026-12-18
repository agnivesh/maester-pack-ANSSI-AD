BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:classGuid = '0feb936f-47b3-49f2-9386-1dedc2c23765'
    $script:linkGuid = '11111111-1111-1111-1111-111111111111'
    $script:stateGuid = '22222222-2222-2222-2222-222222222222'
    $script:state = [PSCustomObject]@{
        RootDSE = [PSCustomObject]@{ SchemaNamingContext = 'CN=Schema,CN=Configuration,DC=x' }
    }

    function Get-ClassRow {
        param([string] $Name, [string] $Sub = 'top', [string[]] $Poss = @(), [string] $Guid)
        $attribute = @{
            lDAPDisplayName = @($Name); subClassOf = @($Sub); possSuperiors = $Poss
            systemPossSuperiors = @(); objectClassCategory = @('1')
            objectClass = @('top', 'classSchema')
        }
        if ($Guid) { $attribute['schemaIDGUID'] = @(, ([guid]$Guid).ToByteArray()) }
        [PSCustomObject]@{ DistinguishedName = "CN=$Name,CN=Schema"; Attribute = $attribute }
    }

    function Get-AttributeRow {
        param([string] $Name, [string] $Guid)
        [PSCustomObject]@{
            DistinguishedName = "CN=$Name,CN=Schema"
            Attribute         = @{
                lDAPDisplayName = @($Name); objectClass = @('top', 'attributeSchema')
                schemaIDGUID    = @(, ([guid]$Guid).ToByteArray())
            }
        }
    }

    function Get-SchemaRow {
        param([switch] $NoClass, [switch] $NoLink)
        @(Get-ClassRow -Name 'top' -Sub 'top'
            Get-ClassRow -Name 'computer' -Poss 'container', 'organizationalUnit'
            Get-ClassRow -Name 'msDS-GroupManagedServiceAccount' -Sub 'computer' -Poss 'domainDNS'
            if (-not $NoClass) {
                Get-ClassRow -Name 'msDS-DelegatedManagedServiceAccount' `
                    -Sub 'msDS-GroupManagedServiceAccount' -Guid $script:classGuid
            }
            if (-not $NoLink) {
                Get-AttributeRow -Name 'msDS-ManagedAccountPrecededByLink' -Guid $script:linkGuid
            }
            Get-AttributeRow -Name 'msDS-DelegatedMSAState' -Guid $script:stateGuid)
    }

    function Read-Schema {
        param([object[]] $Row = (Get-SchemaRow), [string] $Reason, [object[]] $Hidden = @())
        $answer = [PSCustomObject]@{
            Row = $Row; Hidden = $Hidden; Note = 'read note'; Reason = $Reason
        }
        Mock Read-MtAnssiAdObject -ModuleName Maester -MockWith ({ $answer }.GetNewClosure())
        InModuleScope Maester -Parameters @{ State = $script:state } {
            param($State)
            Read-MtAnssiAdDmsaSchema -State $State
        }
    }
}

Describe 'Read-MtAnssiAdDmsaSchema' {
    It 'finds the class, the places it can be created in and the three GUIDs' {
        $schema = Read-Schema

        $schema.Reason | Should -BeNullOrEmpty
        $schema.Present | Should -BeTrue
        $schema.Parent | Should -Be @('container', 'domaindns', 'organizationalunit')
        $schema.ClassGuid | Should -Be $classGuid
        $schema.LinkGuid | Should -Be $linkGuid
        $schema.StateGuid | Should -Be $stateGuid
        $schema.Gap.Count | Should -Be 0
    }

    It 'says the class is not there, with the schema as the reason, when it is absent' {
        $schema = Read-Schema -Row (Get-SchemaRow -NoClass)

        $schema.Reason | Should -BeNullOrEmpty
        $schema.Present | Should -BeFalse
        $schema.Note | Should -Match 'read note'
    }

    It 'does not call the class absent when an object hides its class' {
        $schema = Read-Schema -Row (Get-SchemaRow -NoClass) -Hidden @([PSCustomObject]@{})

        $schema.Reason | Should -Match 'hide'
    }

    It 'passes on the reason of a failed read' {
        (Read-Schema -Row $null -Reason 'The schema could not be read.').Reason |
            Should -Be 'The schema could not be read.'
    }

    It 'asks for a reason when a superclass is missing, instead of calling the class absent' {
        $rows = @(Get-ClassRow -Name 'top' -Sub 'top') + (Get-ClassRow `
                -Name 'msDS-DelegatedManagedServiceAccount' -Sub 'msDS-Gone' -Guid $classGuid)

        (Read-Schema -Row $rows).Reason | Should -Match 'superclass'
    }

    It 'keeps judging, and says what is not judged, when an attribute is missing' {
        $schema = Read-Schema -Row (Get-SchemaRow -NoLink)

        $schema.Present | Should -BeTrue
        $schema.LinkGuid | Should -BeNullOrEmpty
        $schema.Gap -join ' ' | Should -Match 'msDS-ManagedAccountPrecededByLink'
    }

    It 'gives a reason when the class has no schemaIDGUID, since its rights cannot be told' {
        $rows = Get-SchemaRow
        $rows[3].Attribute.Remove('schemaIDGUID')

        (Read-Schema -Row $rows).Reason | Should -Match 'schemaIDGUID'
    }

    It 'does not call the class absent when a class row came back without a name' {
        $rows = @(Get-SchemaRow -NoClass) + [PSCustomObject]@{
            DistinguishedName = 'CN=x,CN=Schema'
            Attribute         = @{ objectClass = @('top', 'classSchema'); subClassOf = @('top') }
        }

        $schema = Read-Schema -Row $rows

        $schema.Present | Should -BeFalse
        $schema.Reason | Should -Match 'without a name'
    }

    It 'calls the class absent for a schema in which every class has a name' {
        (Read-Schema -Row (Get-SchemaRow -NoClass)).Reason | Should -BeNullOrEmpty
    }

    It 'asks for a reason when the name of the class appears twice' {
        $rows = @(Get-SchemaRow) + (Get-ClassRow -Name 'msDS-DelegatedManagedServiceAccount' `
                -Sub 'msDS-GroupManagedServiceAccount' -Guid $classGuid)

        (Read-Schema -Row $rows).Reason | Should -Match 'more than once|ambiguous'
    }
}
