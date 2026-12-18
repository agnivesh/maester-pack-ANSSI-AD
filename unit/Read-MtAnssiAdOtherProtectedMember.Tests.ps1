BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    $script:evidence = [PSCustomObject]@{ ResolvedServer = 'dc1.contoso.com' }
    $script:replicator = 'CN=Replicator,CN=Builtin,DC=contoso,DC=com'
    $script:rodc = 'CN=Read-only Domain Controllers,CN=Users,DC=contoso,DC=com'

    # The privileged result, with the groups of Index that Names gives (replicator, rodc).
    function New-Privileged {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
            'PSUseShouldProcessForStateChangingFunctions', '',
            Justification = 'Builds a test object in memory and changes no system state.')]
        param([string[]] $Name = @('replicator', 'rodc'))
        $bySid = @{}
        if ($Name -contains 'replicator') {
            $bySid['S-1-5-32-552'] = [PSCustomObject]@{
                Item = [PSCustomObject]@{ DistinguishedName = $script:replicator } }
        }
        if ($Name -contains 'rodc') {
            $bySid['S-1-5-21-1-2-3-521'] = [PSCustomObject]@{
                Item = [PSCustomObject]@{ DistinguishedName = $script:rodc } }
        }
        [PSCustomObject]@{ DomainSid = 'S-1-5-21-1-2-3'; Index = @{ BySid = $bySid } }
    }

    function Read-Other {
        param([object] $Privileged = (New-Privileged))
        InModuleScope Maester -Parameters @{
            Privileged = $Privileged; Evidence = $script:evidence
        } {
            Read-MtAnssiAdOtherProtectedMember -Evidence $Evidence -Privileged $Privileged `
                -SafeIdentity 'CONTOSO\\scanner'
        }
    }
}

Describe 'Read-MtAnssiAdOtherProtectedMember' {
    It 'returns the accounts that the two groups reach, through nested groups' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith {
            @([PSCustomObject]@{
                    DistinguishedName = 'CN=svc,CN=Users,DC=contoso,DC=com'; Attribute = @{} })
        }

        $read = Read-Other

        $read.Member | Should -Be @('CN=svc,CN=Users,DC=contoso,DC=com')
        $read.Unread | Should -BeFalse
        $read.Reason | Should -BeNullOrEmpty
        Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly -ParameterFilter {
            $Filter -like '(&(objectClass=user)(adminCount=1)(|*' -and
            $Filter.Contains('(memberOf:1.2.840.113556.1.4.1941:=CN=Replicator,CN=Builtin,') -and
            $Filter.Contains('=CN=Read-only Domain Controllers,') -and
            $Filter.Contains('(primaryGroupID=521)')
        }
    }

    It 'escapes the group names in the filter' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { @() }
        $privileged = New-Privileged
        $privileged.Index.BySid['S-1-5-32-552'].Item.DistinguishedName = 'CN=Rep(1)*,DC=x'

        $null = Read-Other -Privileged $privileged

        Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -ParameterFilter {
            $Filter.Contains('(memberOf:1.2.840.113556.1.4.1941:=CN=Rep\281\29\2a,DC=x)')
        }
    }

    It 'returns no member when the groups are empty' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { @() }

        $read = Read-Other

        @($read.Member).Count | Should -Be 0
        $read.Unread | Should -BeFalse
    }

    It 'is unread, with the error and the identity, when the search fails' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { throw 'size limit exceeded' }

        $read = Read-Other

        $read.Unread | Should -BeTrue
        @($read.Member).Count | Should -Be 0
        $read.Reason | Should -Match 'Replicator'
        $read.Reason | Should -Match 'size limit exceeded'
        $read.Reason | Should -Match 'scanner'
    }

    It 'is unread when <Missing> was not collected, and searches the other one' -ForEach @(
        @{ Missing = 'Replicator'; Name = @('rodc') }
        @{ Missing = 'Read-only Domain Controllers'; Name = @('replicator') }
    ) {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { @() }

        $read = Read-Other -Privileged (New-Privileged -Name $Name)

        $read.Unread | Should -BeTrue
        $read.Reason | Should -Match ([regex]::Escape($Missing))
        Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly
    }

    It 'still finds the accounts of the primary group 521 when neither group was collected' {
        Mock Search-MtAnssiAdLdap -ModuleName Maester -MockWith { @() }

        $read = Read-Other -Privileged (New-Privileged -Name @())

        $read.Unread | Should -BeTrue
        Should -Invoke Search-MtAnssiAdLdap -ModuleName Maester -Times 1 -Exactly -ParameterFilter {
            $Filter -eq '(&(objectClass=user)(adminCount=1)(|(primaryGroupID=521)))' }
    }
}
