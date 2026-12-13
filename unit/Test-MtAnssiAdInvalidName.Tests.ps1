BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    # An error as a failed SendRequest raises it: the response carries the result code.
    function Get-LdapError {
        param([string] $ResultCode, [switch] $Wrapped)
        $type = [System.DirectoryServices.Protocols.SearchResponse]
        $flags = [System.Reflection.BindingFlags]'NonPublic, Instance'
        $constructor = $type.GetConstructors($flags) |
            Where-Object { $_.GetParameters().Count -eq 5 }
        $controls = [System.DirectoryServices.Protocols.DirectoryControl[]]@()
        $code = [System.DirectoryServices.Protocols.ResultCode]$ResultCode
        $response = $constructor.Invoke(@('CN=System,DC=x', $controls, $code, 'error', [uri[]]@()))
        $exception = [System.DirectoryServices.Protocols.DirectoryOperationException]::new(
            $response, 'The object does not exist.')
        if ($Wrapped) {
            $exception = [System.Management.Automation.MethodInvocationException]::new(
                'Exception calling "SendRequest"', $exception)
        }
        try { throw $exception } catch { $_ }
    }

    function Test-InvalidName {
        param([object] $ErrorRecord)
        InModuleScope Maester -Parameters @{ Record = $ErrorRecord } {
            param($Record)
            Test-MtAnssiAdInvalidName -ErrorRecord $Record
        }
    }
}

Describe 'Test-MtAnssiAdInvalidName' {
    It 'is <Want> for the result <Code>, wrapped: <Wrapped>' -ForEach @(
        @{ Code = 'InvalidDNSyntax'; Wrapped = $false; Want = $true }
        @{ Code = 'InvalidDNSyntax'; Wrapped = $true; Want = $true }
        @{ Code = 'NoSuchObject'; Wrapped = $true; Want = $false }
    ) {
        $record = Get-LdapError -ResultCode $Code -Wrapped:$Wrapped

        Test-InvalidName -ErrorRecord $record | Should -Be $Want
    }

    It 'is <Want> for the error <Code> of the client library' -ForEach @(
        @{ Code = 34; Want = $true }, @{ Code = 81; Want = $false }
    ) {
        $record = try {
            throw [System.DirectoryServices.Protocols.LdapException]::new($Code, 'error')
        } catch { $_ }

        Test-InvalidName -ErrorRecord $record | Should -Be $Want
    }

    It 'is <Want> for the message "<Message>"' -ForEach @(
        @{ Message = 'The search under x ended with InvalidDNSyntax.'; Want = $true }
        @{ Message = 'The search under InvalidDNSyntax ended with Busy.'; Want = $false }
    ) {
        $record = try { throw $Message } catch { $_ }

        Test-InvalidName -ErrorRecord $record | Should -Be $Want
    }
}
