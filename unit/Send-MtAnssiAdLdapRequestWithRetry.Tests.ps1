BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function Send-WithRetry {
        InModuleScope Maester {
            $endpoint = [PSCustomObject]@{ Server = 'dc1.contoso.com'; Port = 636 }
            Send-MtAnssiAdLdapRequestWithRetry -Endpoint $endpoint -Evidence $null `
                -Request 'request'
        }
    }
}

Describe 'Send-MtAnssiAdLdapRequestWithRetry' {
    BeforeEach {
        $script:sends = 0
        Mock Get-MtAnssiAdSharedLdapConnection -ModuleName Maester -MockWith { 'connection' }
        Mock Close-MtAnssiAdSharedLdapConnection -ModuleName Maester { }
    }

    It 'returns the response of the first request' {
        Mock Test-MtAnssiAdLdapTransportError -ModuleName Maester -MockWith { $false }
        Mock Send-MtAnssiAdLdapRequest -ModuleName Maester -MockWith { 'response' }

        Send-WithRetry | Should -Be 'response'

        Should -Invoke Send-MtAnssiAdLdapRequest -ModuleName Maester -Times 1 -Exactly
        Should -Invoke Close-MtAnssiAdSharedLdapConnection -ModuleName Maester -Times 0 -Exactly
    }

    It 'drops the connection and sends again once after a transport failure' {
        Mock Test-MtAnssiAdLdapTransportError -ModuleName Maester -MockWith { $true }
        Mock Send-MtAnssiAdLdapRequest -ModuleName Maester -MockWith {
            $script:sends++
            if ($script:sends -eq 1) { throw 'server down' }
            'response'
        }

        Send-WithRetry | Should -Be 'response'

        Should -Invoke Send-MtAnssiAdLdapRequest -ModuleName Maester -Times 2 -Exactly
        Should -Invoke Get-MtAnssiAdSharedLdapConnection -ModuleName Maester -Times 2 -Exactly
        Should -Invoke Close-MtAnssiAdSharedLdapConnection -ModuleName Maester -Times 1 -Exactly
    }

    It 'throws after a second transport failure, without a third request' {
        Mock Test-MtAnssiAdLdapTransportError -ModuleName Maester -MockWith { $true }
        Mock Send-MtAnssiAdLdapRequest -ModuleName Maester -MockWith { throw 'server down' }

        { Send-WithRetry } | Should -Throw 'server down'

        Should -Invoke Send-MtAnssiAdLdapRequest -ModuleName Maester -Times 2 -Exactly
    }

    It 'does not retry an error that the directory answered' {
        Mock Test-MtAnssiAdLdapTransportError -ModuleName Maester -MockWith { $false }
        Mock Send-MtAnssiAdLdapRequest -ModuleName Maester -MockWith { throw 'access denied' }

        { Send-WithRetry } | Should -Throw 'access denied'

        Should -Invoke Send-MtAnssiAdLdapRequest -ModuleName Maester -Times 1 -Exactly
        Should -Invoke Close-MtAnssiAdSharedLdapConnection -ModuleName Maester -Times 0 -Exactly
    }

    It 'does not retry when the connection itself cannot be opened for another reason' {
        Mock Test-MtAnssiAdLdapTransportError -ModuleName Maester -MockWith { $false }
        Mock Get-MtAnssiAdSharedLdapConnection -ModuleName Maester -MockWith {
            throw 'bad evidence' }
        Mock Send-MtAnssiAdLdapRequest -ModuleName Maester -MockWith { 'response' }

        { Send-WithRetry } | Should -Throw 'bad evidence'

        Should -Invoke Send-MtAnssiAdLdapRequest -ModuleName Maester -Times 0 -Exactly
    }
}
