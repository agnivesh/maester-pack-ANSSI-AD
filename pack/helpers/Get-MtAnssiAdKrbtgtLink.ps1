function Get-MtAnssiAdKrbtgtLink {
    <#
    .SYNOPSIS
    Tells for each linked krbtgt account whether a read-only domain controller links to it.

    .DESCRIPTION
    The account of a read-only domain controller (RODC) has PARTIAL_SECRETS_ACCOUNT (0x4000000)
    in userAccountControl (MS-ADTS 6.1.1.3.2), and setting this flag needs the right
    DS-Install-Replica on the domain (MS-SAMR 3.1.1.8.10). No such check protects
    msDS-KrbTgtLink: whoever can write a computer account can point it to an orphan. So only the
    link of an account with the flag counts.

    Returns a table by distinguished name, without regard to case. Each value has Rodc (an RODC
    links to the account), Unread (an account whose flags were not read links to it) and Other
    (the distinguished names of the holders that are not an RODC).

    .PARAMETER Row
    The rows of Search-MtAnssiAdLdap with msDS-KrbTgtLink and userAccountControl.

    .EXAMPLE
    Get-MtAnssiAdKrbtgtLink -Row $rows

    Returns the table of the linked accounts.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [AllowNull()] [AllowEmptyCollection()]
        [object[]] $Row
    )

    # A hashtable compares its string keys without regard to case, as the directory does.
    $table = @{}
    foreach ($item in $Row) {
        $flags = ConvertTo-MtAnssiAdUserAccountControl `
            -Value @($item.Attribute['userAccountControl'])[0]
        foreach ($dn in $item.Attribute['msDS-KrbTgtLink']) {
            if (-not $dn) { continue }
            if (-not $table.ContainsKey($dn)) {
                $table[$dn] = [pscustomobject]@{ Rodc = $false; Unread = $false; Other = @() }
            }
            if ($null -eq $flags) {
                $table[$dn].Unread = $true
            } elseif (($flags -band 0x04000000) -ne 0) {
                $table[$dn].Rodc = $true
            } else {
                $table[$dn].Other += [string]$item.DistinguishedName
            }
        }
    }
    return $table
}
