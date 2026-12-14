function Get-MtAnssiAdMaesterManagedType {
    <#
    .SYNOPSIS
    Says what kind of managed service account Maester's data shows a computer to be.

    .DESCRIPTION
    A computer whose distinguished name is a key of Listed is a gMSA (Maester's ServiceAccounts
    category), even when its object classes were not returned. Else its object classes decide,
    in any case. Returns gMSA, dMSA or MSA, or an empty text when Maester's data does not show
    the computer to be a managed service account.

    .PARAMETER Computer
    The entry of the Computers category, or $null.

    .PARAMETER DistinguishedName
    The distinguished name of the account.

    .PARAMETER Listed
    A hashtable whose keys are the distinguished names of the ServiceAccounts category.

    .EXAMPLE
    Get-MtAnssiAdMaesterManagedType -Computer $entry -DistinguishedName $dn -Listed $listed

    Returns 'gMSA' when $dn is a key of $listed.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()] [object] $Computer,
        [AllowEmptyString()] [string] $DistinguishedName,
        [Parameter(Mandatory)] [hashtable] $Listed
    )

    if ($DistinguishedName -and $Listed.ContainsKey($DistinguishedName)) { return 'gMSA' }
    $types = [ordered]@{
        'msDS-GroupManagedServiceAccount'     = 'gMSA'
        'msDS-DelegatedManagedServiceAccount' = 'dMSA'
        'msDS-ManagedServiceAccount'          = 'MSA'
    }
    foreach ($class in $types.Keys) {
        if ($Computer.ObjectClass -contains $class) { return $types[$class] }
    }
    return ''
}
