BeforeAll {
    . "$PSScriptRoot/Initialize-AnssiPackTest.ps1"

    function ConvertTo-OneLine {
        param([AllowEmptyString()] [string] $Text)
        InModuleScope Maester -Parameters @{ Text = $Text } {
            param($Text)
            ConvertTo-MtAnssiAdOneLine -Text $Text -MaxLength 10
        }
    }
}

Describe 'ConvertTo-MtAnssiAdOneLine' {
    It 'turns <Name>' -ForEach @(
        @{ Name = 'line breaks and runs of spaces into single spaces'
            Text = " a`r`n b`t c  "; Expected = 'a b c' }
        @{ Name = 'a text longer than the limit into its start and an ellipsis'
            Text = '0123456789AB'; Expected = '0123456789...' }
        @{ Name = 'a text at the limit into itself'; Text = '0123456789'; Expected = '0123456789' }
        @{ Name = 'an empty text into an empty text'; Text = ''; Expected = '' }
    ) {
        ConvertTo-OneLine -Text $Text | Should -BeExactly $Expected
    }
}
