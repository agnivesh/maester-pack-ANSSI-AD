BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Invoke-ListPass {
        param([AllowNull()] [string] $DsHeuristics, [hashtable] $Extra = @{})
        $state = [PSCustomObject]@{
            Configuration = [PSCustomObject]@{ DsHeuristics = $DsHeuristics }
        }
        InModuleScope Maester -Parameters @{ State = $state; Extra = $Extra } {
            param($State, $Extra)
            Write-MtAnssiAdListPass -State $State -Result 'All is well.' @Extra
        }
    }
}

Describe 'Write-MtAnssiAdListPass' {
    BeforeEach {
        Mock Add-MtTestResultDetail -ModuleName Maester { }
    }

    It 'writes the table after the result, so that no text follows a row' {
        Invoke-ListPass -DsHeuristics '' -Extra @{ Table = "`n`n| a |`n| --- |`n| 1 |" } |
            Should -BeTrue
        Should -Invoke Add-MtTestResultDetail -ModuleName Maester -Times 1 -Exactly -ParameterFilter {
            $Result -match '(?s)^All is well\..*\| 1 \|$'
        }
    }

    It 'keeps the table last in the reason to skip as well' {
        Invoke-ListPass -DsHeuristics '001' -Extra @{ Table = "`n`n| 1 |" } |
            Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -ModuleName Maester -Times 1 -Exactly -ParameterFilter {
            $SkippedCustomReason -match ('(?s)^Based only on the objects returned by the ' +
                'search: All is well\. List Object mode is enabled.*\| 1 \|$')
        }
    }

    It 'reports the severity with a pass when the check gives one' {
        Invoke-ListPass -DsHeuristics '0' -Extra @{ Severity = 'High' } | Should -BeTrue
        Should -Invoke Add-MtTestResultDetail -ModuleName Maester -Times 1 -Exactly -ParameterFilter {
            $Severity -eq 'High' -and $Result -eq 'All is well.'
        }
    }

    It 'leaves the severity of the check alone when none is given' {
        Invoke-ListPass -DsHeuristics '0' | Should -BeTrue
        Should -Invoke Add-MtTestResultDetail -ModuleName Maester -Times 1 -Exactly -ParameterFilter {
            -not $PesterBoundParameters.ContainsKey('Severity')
        }
    }
}
