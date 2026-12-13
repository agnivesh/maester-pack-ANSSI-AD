BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPrivilegedFixture.ps1"

    $script:renamed = 'CN=Organisations-Admins,OU=T0,DC=root,DC=com'
    $script:sibling = 'CN=Enterprise Admins,CN=Users,DC=other,DC=root,DC=com'
    $script:foreign = 'CN=S-1-5-21-9-9-9-519,CN=ForeignSecurityPrincipals,DC=contoso,DC=com'

    function Get-Privileged {
        InModuleScope Maester -Parameters @{ State = $script:fixtureState } {
            param($State)
            $found = Get-MtAnssiAdPrivilegedAccount -State $State
            $found | Add-Member -NotePropertyName Note -NotePropertyValue (
                Format-MtAnssiAdUnresolvedNote -Privileged $found) -PassThru
        }
    }

    # The privileged accounts of a child domain whose Administrators group has these members.
    function Get-ChildPrivileged {
        param([string[]] $Administrators = @('Domain Admins', $script:enterpriseAdmins))
        Use-ChildAd -Privileged @{ Member = @{
                'Domain Admins' = @('alice'); 'Administrators' = $Administrators } }
        Get-Privileged
    }
}

Describe 'Get-MtAnssiAdKnownRootGroup' {
    BeforeEach { Initialize-PrivilegedTest }

    It 'accepts Enterprise Admins of the forest root, and the note names the limit' {
        $privileged = Get-ChildPrivileged

        $privileged.Complete | Should -BeTrue
        $privileged.Unresolved.Count | Should -Be 0
        @($privileged.Account | ForEach-Object { $_.Item.Name }) | Should -Be @('alice')
        $privileged.ReadNote |
            Should -Match 'Enterprise Admins of the forest root domain root\\?\.com.*not checked'
    }

    It 'recognises it by its SID under another name' {
        $script:outsideSid = @{ $script:renamed = "$script:forestSid-519" }

        (Get-ChildPrivileged 'Domain Admins', $script:renamed).Complete | Should -BeTrue
    }

    It 'accepts it in a nested group too' {
        Use-ChildAd -Privileged @{
            Group  = @(Get-FixtureGroup) + @(Get-FixtureObject -Name 'Local' -Rid '1700')
            Member = @{ 'Domain Admins' = @('alice'); 'Administrators' = @('Domain Admins', 'Local')
                'Local' = @($script:enterpriseAdmins) }
        }

        (Get-Privileged).Complete | Should -BeTrue
    }

    It 'stays incomplete when the member with its name has <Name>' -ForEach @(
        @{ Name = 'the SID of another group of the root'; Sid = 'S-1-5-21-7-8-9-1105' }
        @{ Name = 'RID 519 of another domain'; Sid = 'S-1-5-21-5-5-5-519' }
        @{ Name = 'a SID that only ends like it'; Sid = 'S-1-5-21-7-8-9-1-519' }
        @{ Name = 'no SID'; Sid = '' }
    ) {
        $script:outsideSid = @{ $script:enterpriseAdmins = $Sid }

        $privileged = Get-ChildPrivileged

        $privileged.Complete | Should -BeFalse
        $privileged.Unresolved.DistinguishedName | Should -Be @($script:enterpriseAdmins)
    }

    It 'stays incomplete for <Name>, next to Enterprise Admins of the root' -ForEach @(
        @{ Name = 'a member of another child domain'; Which = 'sibling' }
        @{ Name = 'a foreign security principal of another forest'; Which = 'foreign' }
    ) {
        $other = Get-Variable -Name $Which -Scope Script -ValueOnly
        $script:outsideSid[$other] = 'S-1-5-21-9-9-9-519'

        $privileged = Get-ChildPrivileged 'Domain Admins', $script:enterpriseAdmins, $other

        $privileged.Complete | Should -BeFalse
        $privileged.Unresolved.DistinguishedName | Should -Be @($other)
    }

    It 'stays incomplete, with the reason, when the SID of the root is not known' {
        $script:partitionSid = ''

        $privileged = Get-ChildPrivileged

        $privileged.Unresolved.DistinguishedName | Should -Be @($script:enterpriseAdmins)
        $privileged.Note | Should -Match 'SID of the forest root is not known'
        $privileged.ReadNote | Should -Match 'not checked'
    }

    It 'stays incomplete, with the error, when the SIDs cannot be read' {
        Use-ChildAd
        Mock Search-MtAnssiAdDnReference -ModuleName Maester -ParameterFilter {
            $Attribute -eq 'member' } -MockWith { throw 'Down.' }

        $privileged = Get-Privileged

        $privileged.Complete | Should -BeFalse
        $privileged.Note | Should -Match 'other domains could not be read \(Down\\?\.\)'
    }

    It 'stays incomplete, with the reason, when the name of the domain is not known' {
        Use-ChildAd
        $unnamed = $script:evidence.PSObject.Copy()
        $unnamed.DefaultNamingContext = ''
        $script:fixtureState.ProtocolEvidence = $unnamed

        $privileged = Get-Privileged

        $privileged.Unresolved.DistinguishedName | Should -Be @($script:enterpriseAdmins)
        $privileged.Note | Should -Match 'the name of the domain is not known'
    }

    It 'reads SIDs only for a group with a member of another domain' {
        $null = Get-ChildPrivileged 'Domain Admins'
        Should -Invoke Search-MtAnssiAdDnReference -ModuleName Maester -Times 0 -Exactly

        Initialize-PrivilegedTest
        $null = Get-ChildPrivileged
        Should -Invoke Search-MtAnssiAdDnReference -ModuleName Maester -Times 1 -Exactly `
            -ParameterFilter {
            $Attribute -eq 'member' -and $Scope -eq 'Base' -and $SearchBase -like 'CN=Admin*' }
    }

    It 'changes nothing in the forest root: a member of a child domain stays unresolved' {
        $child = 'CN=bob,CN=Users,DC=child,DC=contoso,DC=com'
        Use-PrivilegedAd -Member @{ 'Domain Admins' = @('alice'); 'Enterprise Admins' = @($child) }

        $privileged = Get-Privileged

        $privileged.Unresolved.DistinguishedName | Should -Be @($child)
        $privileged.ReadNote | Should -Not -Match 'forest root'
        Should -Invoke Search-MtAnssiAdDnReference -ModuleName Maester -Times 0 -Exactly
    }
}
