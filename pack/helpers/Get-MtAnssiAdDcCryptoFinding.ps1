function Get-MtAnssiAdDcCryptoFinding {
    <#
    .SYNOPSIS
    Judges the Kerberos encryption types of each domain controller against ANSSI's thresholds.

    .DESCRIPTION
    Joins each domain controller to the row the pack read for it, by distinguished name without
    regard to case, and returns one object per controller with Name, DistinguishedName, Type,
    Types (the value of msDS-SupportedEncryptionTypes), Grade (the most severe grade found, or
    $null), Condition (the findings as text) and Assessed. A controller without a row, with a
    value that is not a number or with userAccountControl not read is not assessed, even when a
    finding is made anyway: the value not read could add a more severe finding.

    .PARAMETER Controller
    The domain controllers, as returned by Get-MtAnssiAdDomainController.

    .PARAMETER Row
    The rows returned by Search-MtAnssiAdLdap with msDS-SupportedEncryptionTypes and
    userAccountControl.

    .EXAMPLE
    Get-MtAnssiAdDcCryptoFinding -Controller $controllers -Row $rows

    Returns one object per domain controller.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Controller,

        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Row
    )

    # A hashtable compares its string keys without regard to case, as the directory does.
    $rowByDn = @{}
    foreach ($item in $Row) { $rowByDn[[string]$item.DistinguishedName] = $item }

    foreach ($item in $Controller) {
        $read = $rowByDn[[string]$item.DistinguishedName]
        $types = $null
        $result = [pscustomobject]@{ Condition = @(); Complete = $false }
        if ($null -ne $read) {
            $types = @($read.Attribute['msDS-SupportedEncryptionTypes'])[0]
            $result = Get-MtAnssiAdDcCryptoCondition -Types $types `
                -AccountControl (@($read.Attribute['userAccountControl'])[0])
        }
        $grades = @($result.Condition | ForEach-Object { $_.Grade })
        [pscustomobject]@{
            Name              = $item.Computer.Name
            DistinguishedName = $item.DistinguishedName
            Type              = $item.Type
            Types             = $types
            Grade             = ($grades | Measure-Object -Minimum).Minimum
            Condition         = @($result.Condition | ForEach-Object { $_.Text }) -join ', '
            Assessed          = $result.Complete
        }
    }
}
