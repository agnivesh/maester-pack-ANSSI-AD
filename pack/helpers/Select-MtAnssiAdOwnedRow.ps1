function Select-MtAnssiAdOwnedRow {
    <#
    .SYNOPSIS
    Keeps the rows of a search that are, or may be, objects whose owner ANSSI judges.

    .DESCRIPTION
    Keeps the users (computers and managed service accounts have that class too), groups,
    organizational units and GPOs, and the objects without objectClass that may be one of them
    (Test-MtAnssiAdHiddenClassRelevant). Returns Row, these objects, and BitLockerCount, the number
    of objects without objectClass left out because they are named like the BitLocker recovery
    data of a computer: the name is no proof.

    .PARAMETER Row
    The objects, as Search-MtAnssiAdLdap returns them with objectClass and objectSid.

    .PARAMETER DomainDn
    The distinguished name of the domain root.

    .EXAMPLE
    Select-MtAnssiAdOwnedRow -Row $rows -DomainDn 'DC=contoso,DC=com'

    Returns the rows to judge and the number left out.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Row,

        [Parameter(Mandatory)]
        [string] $DomainDn
    )

    $ignoreCase = [System.StringComparer]::OrdinalIgnoreCase
    $judged = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@('user', 'group', 'organizationalUnit', 'groupPolicyContainer'), $ignoreCase)
    $computer = [System.Collections.Generic.HashSet[string]]::new($ignoreCase)
    $hidden = [System.Collections.Generic.List[object]]::new()
    $kept = [System.Collections.Generic.List[object]]::new()
    $bitLocker = 0
    foreach ($item in $Row) {
        $class = [string[]]@($item.Attribute['objectClass'] | Where-Object { $_ })
        if ($class.Count -eq 0) { $hidden.Add($item); continue }
        if ($class -contains 'computer') { $null = $computer.Add($item.DistinguishedName) }
        if ($judged.Overlaps($class)) { $kept.Add($item) }
    }
    foreach ($item in $hidden) {
        $hasSid = $null -ne @($item.Attribute['objectSid'])[0]
        if (Test-MtAnssiAdHiddenClassRelevant -DistinguishedName $item.DistinguishedName `
                -DomainDn $DomainDn -ComputerDn $computer -HasSid:$hasSid) {
            $kept.Add($item)
        } elseif (Test-MtAnssiAdBitLockerName -DistinguishedName $item.DistinguishedName `
                -ComputerDn $computer) { $bitLocker++ }
    }
    return [pscustomobject]@{ Row = $kept.ToArray(); BitLockerCount = $bitLocker }
}
