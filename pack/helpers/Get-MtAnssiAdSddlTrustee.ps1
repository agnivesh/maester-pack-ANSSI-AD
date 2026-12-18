function Get-MtAnssiAdSddlTrustee {
    <#
    .SYNOPSIS
    Writes the trustee field of an ACE in SDDL in one form that can be compared.

    .DESCRIPTION
    A SID is returned in upper case. An alias with a fixed SID is replaced by it: BA, BU, BG, PU,
    AO, SO, PO, BO, RE, RU, RD, NO, MU, LU, IS, CY, ER, CD, RA, ES, MS, HA, AA, HO (the built-in
    groups), WD, CO, CG, OW, AN, SY, LS, NS, NU, PS, ED, RC, IU, SU, AU, WR, AC, SS, UD (the SID
    strings of Microsoft Learn, "SID Strings"). An alias that depends on the domain is returned
    as it is, in upper case: DA, DU, DG, DC, DD, CA, SA, EA, RO, PA, CN, AP, KA, EK, RS. Throws
    for anything else.

    .PARAMETER Trustee
    The trustee field.

    .EXAMPLE
    Get-MtAnssiAdSddlTrustee -Trustee 'ba'

    Returns 'S-1-5-32-544'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $Trustee
    )

    $name = $Trustee.ToUpperInvariant()
    if ($name -match '^S-1-[0-9]+(-[0-9]+)+$') { return $name }
    $fixed = @{
        BA = 'S-1-5-32-544'; BU = 'S-1-5-32-545'; BG = 'S-1-5-32-546'; PU = 'S-1-5-32-547'
        AO = 'S-1-5-32-548'; SO = 'S-1-5-32-549'; PO = 'S-1-5-32-550'; BO = 'S-1-5-32-551'
        RE = 'S-1-5-32-552'; RU = 'S-1-5-32-554'; RD = 'S-1-5-32-555'; NO = 'S-1-5-32-556'
        MU = 'S-1-5-32-558'; LU = 'S-1-5-32-559'; WD = 'S-1-1-0'; CO = 'S-1-3-0'; CG = 'S-1-3-1'
        AN = 'S-1-5-7'; SY = 'S-1-5-18'; LS = 'S-1-5-19'; NS = 'S-1-5-20'; NU = 'S-1-5-2'
        PS = 'S-1-5-10'; ED = 'S-1-5-9'; RC = 'S-1-5-12'; IU = 'S-1-5-4'; AU = 'S-1-5-11'
        OW = 'S-1-3-4'; WR = 'S-1-5-33'; SU = 'S-1-5-6'; IS = 'S-1-5-32-568'
        CY = 'S-1-5-32-569'; ER = 'S-1-5-32-573'; CD = 'S-1-5-32-574'; RA = 'S-1-5-32-575'
        ES = 'S-1-5-32-576'; MS = 'S-1-5-32-577'; HA = 'S-1-5-32-578'; AA = 'S-1-5-32-579'
        HO = 'S-1-5-32-584'; AC = 'S-1-15-2-1'; SS = 'S-1-18-2'; UD = 'S-1-5-84-0-0-0-0-0'
    }
    if ($fixed.ContainsKey($name)) { return $fixed[$name] }
    $relative = 'DA', 'DU', 'DG', 'DC', 'DD', 'CA', 'SA', 'EA', 'RO', 'PA', 'CN', 'AP', 'KA', 'EK',
    'RS'
    if ($name -in $relative) { return $name }
    throw "The ACE trustee '$Trustee' is not a SID or a known alias."
}
