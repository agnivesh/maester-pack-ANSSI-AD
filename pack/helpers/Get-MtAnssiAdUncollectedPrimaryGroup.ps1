function Get-MtAnssiAdUncollectedPrimaryGroup {
    <#
    .SYNOPSIS
    Assesses the primary group of computers, and of accounts of unknown type, that only the pack
    read.

    .DESCRIPTION
    Maester collects the computers by their class, so it misses one that hides its class. Returns
    for each account that is not among the collected computers its Assessment
    (Get-MtAnssiAdPrimaryGroupAssessment), and Untyped, true when nothing shows whether it is a
    user or a computer.

    .PARAMETER Account
    The rows in Other of Get-MtAnssiAdDirectUser, with Type Computer or Unknown.

    .PARAMETER Collected
    The computer accounts, as collected for the Computers category.

    .EXAMPLE
    Get-MtAnssiAdUncollectedPrimaryGroup -Account $read.Other -Collected $adState.Computers

    Returns nothing in a domain where no account hides its class.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [object[]] $Account,

        [Parameter(Mandatory)] [AllowEmptyCollection()]
        [object[]] $Collected
    )

    $known = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($computer in $Collected) { $null = $known.Add([string]$computer.DistinguishedName) }

    $computerDefault = 515, 516, 521
    foreach ($item in $Account) {
        if ($known.Contains([string]$item.DistinguishedName)) { continue }
        $untyped = $item.Type -eq 'Unknown'
        $flags = ConvertTo-MtAnssiAdUserAccountControl -Value $item.UserAccountControl
        $row = [pscustomobject]@{
            DistinguishedName  = $item.DistinguishedName
            Name               = @($item.Name, $item.DistinguishedName).Where({ $_ }, 'First')[0]
            Enabled            = if ($null -eq $flags) { $null } else { ($flags -band 0x2) -eq 0 }
            PrimaryGroupId     = $item.PrimaryGroupId
            UserAccountControl = $flags
        }
        # Without a type, the flags say nothing either: the assessment must not read them as a
        # computer.
        $default = $computerDefault
        if ($untyped) {
            $row.UserAccountControl = $null
            $default = @(513, 514) + $computerDefault
        }
        [pscustomobject]@{
            Untyped    = $untyped
            Assessment = Get-MtAnssiAdPrimaryGroupAssessment -Computer $row -UnknownDefault $default
        }
    }
}
