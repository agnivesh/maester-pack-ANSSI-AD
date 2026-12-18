BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Get-UnknownRow {
        param([string[]] $Unpublished = @(), [string[]] $Held = @(), [string[]] $Published = @(),
            [string[]] $NotRead = @())
        $row = @(
            foreach ($name in $Unpublished) { [PSCustomObject]@{
                    DistinguishedName = "CN=$name,CN=x"; Name = $name; Published = $false
                    ApprovalRequired = $false } }
            foreach ($name in $Held) { [PSCustomObject]@{
                    DistinguishedName = "CN=$name,CN=x"; Name = $name; Published = $false
                    ApprovalRequired = $true } }
            foreach ($name in $Published) { [PSCustomObject]@{
                    DistinguishedName = "CN=$name,CN=x"; Name = $name; Published = $true
                    ApprovalRequired = $false } })
        $unread = @(foreach ($name in $NotRead) { [PSCustomObject]@{
                    DistinguishedName = "CN=$name,CN=x"; Name = $name; Problem = 'p' } })
        InModuleScope Maester -Parameters @{ Row = $row; Unread = $unread } {
            param($Row, $Unread)
            @(Get-MtAnssiAdUnknownPublicationRow -Row $Row -NotPublished $Unread)
        }
    }
}

Describe 'Get-MtAnssiAdUnknownPublicationRow' {
    It 'names a template that an ordinary account may enroll in and no list publishes' {
        $result = Get-UnknownRow -Unpublished 'A'

        $result.Count | Should -Be 1
        $result[0].Name | Should -Be 'A'
        $result[0].Problem | Should -Match 'may be published'
    }

    It 'names an unread template that no list publishes' {
        (Get-UnknownRow -NotRead 'U').Name | Should -Be 'U'
    }

    It 'leaves out templates that need an approval or that a CA publishes' {
        (Get-UnknownRow -Held 'H' -Published 'P').Count | Should -Be 0
    }

    It 'names each template once' {
        (Get-UnknownRow -Unpublished 'A', 'A' -NotRead 'A').Count | Should -Be 1
    }

    It 'names at most ten templates and counts the others' {
        $result = Get-UnknownRow -Unpublished (1..13 | ForEach-Object { "T$_" })

        $result.Count | Should -Be 11
        $result[10].Problem | Should -Match '3 more'
    }
}
