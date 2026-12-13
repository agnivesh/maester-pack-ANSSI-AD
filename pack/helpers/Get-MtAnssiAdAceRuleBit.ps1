function Get-MtAnssiAdAceRuleBit {
    <#
    .SYNOPSIS
    Returns access mask bits that tell quickly whether an entry can match a rule.

    .DESCRIPTION
    An entry that matches a rule holds every bit of the rule's mask, so it is enough to keep one
    bit of each rule: an entry that holds none of the bits returned matches no rule and can be
    skipped. The masks are taken from the smallest up, and a mask that shares a bit with those
    already kept adds nothing. Full control (0xF01FF) therefore does not bring in the read bits,
    which almost every entry holds. A mask of several bits that shares none adds all its bits.

    .PARAMETER Rule
    The rules, in the form of the rows of Get-MtAnssiAdAceRule.

    .EXAMPLE
    Get-MtAnssiAdAceRuleBit -Rule (Get-MtAnssiAdAceRule)

    Returns the bits to give to Get-MtAnssiAdObjectAceControl as RuleBit.
    #>
    [CmdletBinding()]
    [OutputType([uint32])]
    param(
        [Parameter(Mandatory)]
        [object[]] $Rule
    )

    $ruleBit = [uint32]0
    foreach ($mask in ($Rule.Mask | Sort-Object)) {
        if (($mask -band $ruleBit) -eq 0) { $ruleBit = $ruleBit -bor $mask }
    }
    return $ruleBit
}
