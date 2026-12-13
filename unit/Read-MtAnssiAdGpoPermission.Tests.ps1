BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"
    . "$PSScriptRoot/Initialize-AnssiPermissionFixture.ps1"

    function Read-Gpo {
        param([hashtable] $Found)
        $script:found = [PSCustomObject]@{
            Gpo = @(); OutsideAccount = @(); OutsideGpoCount = 0; UnreadLink = @()
            NoLink = @(); MissingContainer = @() }
        foreach ($name in $Found.Keys) { $script:found.$name = $Found[$name] }
        Mock Get-MtAnssiAdPrivilegedGpo -ModuleName Maester -MockWith { $script:found }
        $parameters = @{
            State   = [PSCustomObject]@{ Computers = @(); DomainControllers = @()
                Configuration    = [PSCustomObject]@{ DsHeuristics = '000' }
                ProtocolEvidence = [PSCustomObject]@{ ResolvedServer = 'dc1' } }
            Context = [PSCustomObject]@{
                NamingContext = [PSCustomObject]@{ Domain = $script:root }
                Privileged    = [PSCustomObject]@{ Account = @() }
            }
        }
        InModuleScope Maester -Parameters $parameters {
            param($State, $Context)
            Read-MtAnssiAdGpoPermission -State $State -Context $Context
        }
    }
}

Describe 'Read-MtAnssiAdGpoPermission' {
    BeforeEach { Initialize-PrivilegedTest }

    It 'has no gap when every GPO was found' {
        Read-Gpo -Found @{} | Select-Object -ExpandProperty Gap | Should -BeNullOrEmpty
    }

    It 'gives the accounts whose GPOs were not looked up as a gap' {
        (Read-Gpo -Found @{ OutsideAccount = @('CN=x,DC=other') }).Gap |
            Should -Be 'The GPOs of 1 accounts of another domain were not assessed.'
    }

    It 'names the first three containers whose links were not read, escaped' {
        $links = 1..4 | ForEach-Object { "OU=a_$_,DC=contoso,DC=com" }

        $gap = (Read-Gpo -Found @{ UnreadLink = $links }).Gap

        $gap | Should -BeLike 'The gPLink of 4 *OU=a\_1,*OU=a\_3,*'
        $gap | Should -Not -Match 'a\\_4'
    }
}
