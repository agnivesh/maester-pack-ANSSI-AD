function Get-MtAnssiAdObjectAceControl {
    <#
    .SYNOPSIS
    Lists the dangerous rights that the DACL of one object grants to untrusted principals.

    .DESCRIPTION
    Goes through the DACL entries in order. Inherit-only entries are skipped unless they propagate
    to carried classes (Inherits is true and Get-MtAnssiAdCarriedClass is non-empty); active
    directory also marks an inherited entry meant for another class as inherit-only. Deny entries
    are kept for the allow entries that follow them, inherit-only ones too: an allow entry can
    also give a right below (Test-MtAnssiAdDenied). An allow entry whose mask holds none of the
    rule bits, or whose trustee is trusted, is skipped; for the others, Select-MtAnssiAdAceControl
    picks the right, if any. Returns one row per entry with a right: DistinguishedName, Name,
    DisplayName, Sid, Control, Level and IsInherited.

    .PARAMETER Object
    One object, as returned by Search-MtAnssiAdObjectSecurity, with its DACL read.

    .PARAMETER UntrustedSid
    The SIDs that are not trusted, from Select-MtAnssiAdUntrustedSid.

    .PARAMETER Rule
    The rows of Get-MtAnssiAdAceRule.

    .PARAMETER RuleBit
    The bits of Get-MtAnssiAdAceRuleBit, used to skip harmless entries quickly.

    .EXAMPLE
    Get-MtAnssiAdObjectAceControl -Object $object -UntrustedSid $untrusted -Rule $rule `
        -RuleBit $bits

    Returns the dangerous rights held by untrusted principals on the object.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [object] $Object,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Collections.Generic.HashSet[string]] $UntrustedSid,

        [Parameter(Mandatory)]
        [object[]] $Rule,

        [Parameter(Mandatory)]
        [uint32] $RuleBit
    )

    $rows = [System.Collections.Generic.List[object]]::new()
    $deny = [System.Collections.Generic.List[object]]::new()
    $carried = @(Get-MtAnssiAdCarriedClass -ObjectClass $Object.ObjectClass)
    $hasCarried = $carried.Count -gt 0
    foreach ($ace in $Object.Ace) {
        if ($ace.Type -eq 'Deny') { $deny.Add($ace); continue }
        $applies = Test-MtAnssiAdAllowAceCandidate -Ace $ace -RuleBit $RuleBit `
            -UntrustedSid $UntrustedSid -HasCarried $hasCarried
        if (-not $applies) { continue }
        $match = Select-MtAnssiAdAceControl -Ace $ace -Deny $deny.ToArray() -Rule $Rule `
            -ObjectClass $Object.ObjectClass
        if ($null -ne $match) {
            $rows.Add([PSCustomObject]@{
                    DistinguishedName = $Object.DistinguishedName
                    Name              = $Object.Name
                    DisplayName       = [string]$Object.DisplayName
                    Sid               = $ace.Sid
                    Control           = $match.Control
                    Level             = $match.Level
                    IsInherited       = $ace.IsInherited
                })
        }
    }
    return $rows.ToArray()
}
