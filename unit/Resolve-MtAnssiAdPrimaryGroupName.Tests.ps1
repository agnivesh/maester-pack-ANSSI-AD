BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Resolve-GroupName {
        param(
            [AllowNull()] [object] $PrimaryGroupId,
            [AllowNull()] [hashtable] $GroupMap
        )
        InModuleScope Maester -Parameters @{
            PrimaryGroupId = $PrimaryGroupId
            GroupMap       = $GroupMap
        } {
            param($PrimaryGroupId, $GroupMap)
            Resolve-MtAnssiAdPrimaryGroupName -PrimaryGroupId $PrimaryGroupId -GroupMap $GroupMap
        }
    }

    function Get-GroupMap {
        param([AllowNull()] [object] $State)
        InModuleScope Maester -Parameters @{ State = $State } {
            param($State)
            Get-MtAnssiAdPrimaryGroupMap -State $State
        }
    }
}

Describe 'Resolve-MtAnssiAdPrimaryGroupName' {
    It 'returns Unknown for non-numeric ID <Value>' -ForEach @(
        @{ Value = 'abc' }
        @{ Value = $null }
        @{ Value = '' }
    ) {
        $map = @{ DomainSid = 'S-1-5-21-1-2-3'; BySid = @{}; IsForestRoot = $true }
        Resolve-GroupName -PrimaryGroupId $Value -GroupMap $map | Should -BeExactly 'Unknown'
    }

    It 'resolves domain-local well-known RID 512 when GroupMap is null' {
        Resolve-GroupName -PrimaryGroupId 512 -GroupMap $null | Should -BeExactly 'Domain Admins'
    }

    It 'returns Unknown for forest-root RID <Rid> when GroupMap is null' -ForEach @(
        @{ Rid = 498 }
        @{ Rid = 518 }
        @{ Rid = 519 }
    ) {
        Resolve-GroupName -PrimaryGroupId $Rid -GroupMap $null | Should -BeExactly 'Unknown'
    }

    It 'handles missing DomainSid without throwing and resolves domain-local well-known RID' {
        $map = @{
            DomainSid    = $null
            BySid        = @{ 'S-1-5-21-1-2-3-513' = 'Custom' }
            IsForestRoot = $false
        }
        Resolve-GroupName -PrimaryGroupId 513 -GroupMap $map | Should -BeExactly 'Domain Users'
    }

    It 'returns Unknown for unresolved RID <Rid> when IsForestRoot is false' -ForEach @(
        @{ Rid = 498 }
        @{ Rid = 518 }
        @{ Rid = 519 }
    ) {
        $map = @{ DomainSid = 'S-1-5-21-1-2-3'; BySid = @{}; IsForestRoot = $false }
        Resolve-GroupName -PrimaryGroupId $Rid -GroupMap $map | Should -BeExactly 'Unknown'
    }

    It 'resolves well-known RID <Rid> to <Expected> when IsForestRoot is true' -ForEach @(
        @{ Rid = 498; Expected = 'Enterprise Read-only Domain Controllers' }
        @{ Rid = 518; Expected = 'Schema Admins' }
        @{ Rid = 519; Expected = 'Enterprise Admins' }
    ) {
        $map = @{ DomainSid = 'S-1-5-21-1-2-3'; BySid = @{}; IsForestRoot = $true }
        Resolve-GroupName -PrimaryGroupId $Rid -GroupMap $map | Should -BeExactly $Expected
    }

    It 'resolves custom group from BySid even when IsForestRoot is false' {
        $map = @{
            DomainSid    = 'S-1-5-21-1-2-3'
            BySid        = @{ 'S-1-5-21-1-2-3-1101' = 'Custom Group' }
            IsForestRoot = $false
        }
        Resolve-GroupName -PrimaryGroupId 1101 -GroupMap $map | Should -BeExactly 'Custom Group'
    }
}

Describe 'Get-MtAnssiAdPrimaryGroupMap' {
    # The shape Maester returns for a scoped Domain request: the forest root DNS name is
    # Domain.Forest, and the separate Forest category (State.Forest) was not requested.
    It 'sets IsForestRoot to true when Domain.Forest matches Domain.DNSRoot' {
        $state = [PSCustomObject]@{
            Forest = $null
            Domain = [PSCustomObject]@{
                DNSRoot   = 'contoso.com'
                Forest    = 'contoso.com'
                DomainSID = 'S-1-5-21-1-2-3'
            }
            Groups = @()
        }
        $map = Get-GroupMap -State $state
        $map.IsForestRoot | Should -BeTrue
    }

    It 'sets IsForestRoot to false when Domain.Forest differs from Domain.DNSRoot' {
        $state = [PSCustomObject]@{
            Forest = $null
            Domain = [PSCustomObject]@{
                DNSRoot   = 'child.contoso.com'
                Forest    = 'contoso.com'
                DomainSID = 'S-1-5-21-4-5-6'
            }
            Groups = @()
        }
        $map = Get-GroupMap -State $state
        $map.IsForestRoot | Should -BeFalse
    }

    It 'sets IsForestRoot to false when Forest or Domain DNS names are missing' {
        $state = [PSCustomObject]@{
            Forest = $null
            Domain = [PSCustomObject]@{ DomainSID = 'S-1-5-21-1-2-3' }
            Groups = @()
        }
        $map = Get-GroupMap -State $state
        $map.IsForestRoot | Should -BeFalse
    }

    It 'resolves forest-root RID <Rid> from a scoped root state when Groups is absent' -ForEach @(
        @{ Rid = 498; Expected = 'Enterprise Read-only Domain Controllers' }
        @{ Rid = 518; Expected = 'Schema Admins' }
        @{ Rid = 519; Expected = 'Enterprise Admins' }
    ) {
        $state = [PSCustomObject]@{
            Forest = $null
            Domain = [PSCustomObject]@{
                DNSRoot   = 'contoso.com'
                Forest    = 'contoso.com'
                DomainSID = 'S-1-5-21-1-2-3'
            }
            Groups = $null
        }
        $map = Get-GroupMap -State $state

        Resolve-GroupName -PrimaryGroupId $Rid -GroupMap $map | Should -BeExactly $Expected
    }

    It 'does not resolve forest-root RID 519 from a scoped child state' {
        $state = [PSCustomObject]@{
            Forest = $null
            Domain = [PSCustomObject]@{
                DNSRoot   = 'child.contoso.com'
                Forest    = 'contoso.com'
                DomainSID = 'S-1-5-21-4-5-6'
            }
            Groups = $null
        }
        $map = Get-GroupMap -State $state

        Resolve-GroupName -PrimaryGroupId 519 -GroupMap $map | Should -BeExactly 'Unknown'
    }
}
