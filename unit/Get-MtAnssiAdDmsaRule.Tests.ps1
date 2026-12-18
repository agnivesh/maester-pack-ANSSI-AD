BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:guid = @{
        Class = '0feb936f-47b3-49f2-9386-1dedc2c23765'
        Link  = '11111111-1111-1111-1111-111111111111'
        State = '22222222-2222-2222-2222-222222222222'
    }

    function Get-Rule {
        param([string] $For, [hashtable] $Guid = $script:guid)
        InModuleScope Maester -Parameters @{ For = $For; Guid = $Guid } {
            param($For, $Guid)
            Get-MtAnssiAdDmsaRule -For $For -ClassGuid $Guid.Class -LinkGuid $Guid.Link `
                -StateGuid $Guid.State -Parent 'container', 'organizationalunit', 'domaindns'
        }
    }
}

Describe 'Get-MtAnssiAdDmsaRule' {
    It 'for a container: creating any child, creating the dMSA class, and control of the object' {
        $rule = @(Get-Rule -For 'Container')

        ($rule | Where-Object Control -EQ 'CreateAnyChild').ObjectType | Should -Be ''
        ($rule | Where-Object Control -EQ 'CreateAnyChild').Mask | Should -Be 1
        ($rule | Where-Object Control -EQ 'CreateDmsa').ObjectType | Should -Be $guid.Class
        $rule.Control | Should -Contain 'GenericAll'
        $rule.Control | Should -Contain 'WriteDacl'
        $rule.Control | Should -Contain 'WriteOwner'
    }

    It 'names full control before the right to create, which full control also holds' {
        $names = @(Get-Rule -For 'Container').Control

        [array]::IndexOf($names, 'GenericAll') | Should -BeLessThan (
            [array]::IndexOf($names, 'CreateAnyChild'))
    }

    It 'for a container: no write of one attribute and no entry for another class' {
        $rule = @(Get-Rule -For 'Container')

        $rule.Control | Should -Not -Contain 'WriteDmsaLink'
        @($rule | Where-Object {
                $_.Control -like 'Create*' -and $_.ObjectType -notin @('', $guid.Class)
            }).Count | Should -Be 0
    }

    It 'for a dMSA: control of the object, writing everything, and the two attributes' {
        $rule = @(Get-Rule -For 'Dmsa')

        ($rule | Where-Object Control -EQ 'WriteDmsaLink').ObjectType | Should -Be $guid.Link
        ($rule | Where-Object Control -EQ 'WriteDmsaState').ObjectType | Should -Be $guid.State
        ($rule | Where-Object Control -EQ 'WriteDmsaLink').Mask | Should -Be 0x20
        $rule.Control | Should -Contain 'GenericWrite'
        $rule.Control | Should -Contain 'WriteDacl'
        $rule.Control | Should -Not -Contain 'CreateAnyChild'
    }

    It 'leaves out the row of an attribute whose GUID is not known' {
        $none = @{ Class = $guid.Class; Link = ''; State = $guid.State }
        $rule = @(Get-Rule -For 'Dmsa' -Guid $none)

        $rule.Control | Should -Not -Contain 'WriteDmsaLink'
        $rule.Control | Should -Contain 'WriteDmsaState'
    }

    It 'limits the rows of a container to the classes that can hold a dMSA, whatever the case' {
        foreach ($row in @(Get-Rule -For 'Container')) {
            $row.Class.Contains('organizationalUnit') | Should -BeTrue
            $row.Class.Contains('domainDNS') | Should -BeTrue
            $row.Class.Contains('user') | Should -BeFalse
            $row.Class.Contains('groupPolicyContainer') | Should -BeFalse
        }
    }

    It 'does not limit the rows of a dMSA by class' {
        @(Get-Rule -For 'Dmsa' | Where-Object { $null -ne $_.Class }).Count | Should -Be 0
    }

    It 'gives every row level 2, so that a finding is High' {
        @(Get-Rule -For 'Container' | Where-Object Level -NE 2).Count | Should -Be 0
        @(Get-Rule -For 'Dmsa' | Where-Object Level -NE 2).Count | Should -Be 0
    }
}
