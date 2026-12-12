function Select-MtAnssiAdRodcRevealedAccount {
    <#
    .SYNOPSIS
    Finds the privileged accounts whose secrets read-only domain controllers have cached.

    .DESCRIPTION
    The msDS-RevealedList attribute of a read-only domain controller (RODC) lists the accounts
    whose current secrets it holds, one DN-with-string value per secret attribute. Active
    Directory builds it from msDS-RevealedUsers, which keeps every secret ever sent, and leaves
    out those changed since (MS-ADTS 3.1.1.4.5.34). Joins each RODC to the row the pack read for
    it, by distinguished name without regard to case, and returns Finding (the privileged accounts
    revealed on at least one RODC, each with a Rodc property: the names of those RODCs) and
    Unassessed (the number of RODCs the read did not return, returned without msDS-RevealedList,
    or returned with a value of an unknown form: an RODC normally holds the secrets of its own
    account and of its krbtgt account, so no value points to an attribute the identity cannot
    read).

    .PARAMETER Controller
    The read-only domain controllers, as returned by Get-MtAnssiAdDomainController.

    .PARAMETER Row
    The rows returned by Search-MtAnssiAdRodc with msDS-RevealedList.

    .PARAMETER Account
    The privileged accounts of Get-MtAnssiAdPrivilegedAccount.

    .EXAMPLE
    Select-MtAnssiAdRodcRevealedAccount -Controller $rodcs -Row $rows -Account $accounts

    Returns Finding and Unassessed.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Controller,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Row,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Account
    )

    $rowByDn = @{}
    foreach ($item in $Row) { $rowByDn[[string]$item.DistinguishedName] = $item }
    $revealedOn = @{}
    $unassessed = 0
    foreach ($rodc in $Controller) {
        $read = $rowByDn[[string]$rodc.DistinguishedName]
        $values = @($read.Attribute.'msDS-RevealedList' | Where-Object { $_ })
        if (-not (Add-MtAnssiAdRevealedValue -Table $revealedOn -Value $values `
                    -Rodc ([string]$rodc.Computer.Name))) { $unassessed++ }
    }

    $finding = foreach ($item in $Account) {
        $names = $revealedOn[[string]$item.DistinguishedName]
        if ($null -eq $names) { continue }
        $item | Select-Object -Property * |
            Add-Member -NotePropertyName Rodc -NotePropertyValue ([string[]]@($names)) -PassThru
    }
    return [pscustomobject]@{ Finding = @($finding); Unassessed = $unassessed }
}
