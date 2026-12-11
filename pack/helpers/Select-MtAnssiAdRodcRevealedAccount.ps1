function Select-MtAnssiAdRodcRevealedAccount {
    <#
    .SYNOPSIS
    Finds the privileged accounts whose secrets read-only domain controllers have cached.

    .DESCRIPTION
    The msDS-RevealedUsers attribute of a read-only domain controller (RODC) lists the accounts
    whose secrets were replicated to it, one DN-with-binary value (B:<length>:<hex>:<DN>) per
    cached secret attribute. Joins each RODC to the row the pack read for it, by distinguished
    name without regard to case, and returns Finding (the privileged accounts revealed on at
    least one RODC, each with a Rodc property: the names of those RODCs) and Unassessed (the
    number of RODCs the read did not return, or returned without msDS-RevealedUsers: an RODC
    always holds the secrets of its own account and of its krbtgt account, so an empty answer
    points to an attribute the identity cannot read).

    .PARAMETER Controller
    The read-only domain controllers, as returned by Get-MtAnssiAdDomainController.

    .PARAMETER Row
    The rows returned by Search-MtAnssiAdRodc with msDS-RevealedUsers.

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
        $values = @()
        if ($null -ne $read) { $values = @($read.Attribute['msDS-RevealedUsers']) }
        if ($values.Count -eq 0 -or $null -eq $values[0]) {
            $unassessed++
            continue
        }
        Add-MtAnssiAdRevealedValue -Table $revealedOn -Value $values `
            -Rodc ([string]$rodc.Computer.Name)
    }

    $finding = foreach ($item in $Account) {
        $names = $revealedOn[[string]$item.DistinguishedName]
        if ($null -eq $names) { continue }
        $item | Select-Object -Property * |
            Add-Member -NotePropertyName Rodc -NotePropertyValue ([string[]]@($names)) -PassThru
    }
    return [pscustomobject]@{ Finding = @($finding); Unassessed = $unassessed }
}
