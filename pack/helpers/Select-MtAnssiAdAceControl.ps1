function Select-MtAnssiAdAceControl {
    <#
    .SYNOPSIS
    Returns the first dangerous-right rule that an allow entry grants and no earlier deny cancels.

    .DESCRIPTION
    Goes through the rules of Get-MtAnssiAdAceRule in order. An entry matches a rule when its mask
    holds all of the rule's bits, its object type fits the rule ('*' takes any, '' only an entry
    without object type, a GUID only that GUID), the object type is not one the rule ignores
    (IgnoreType) and, for a rule limited to some classes, the object has one of them or passes the
    entry on to objects that do (Test-MtAnssiAdRuleClass). For a property write (0x20), an entry
    whose object type is the class of the object itself counts as one without object type: the
    class is the root of the object type tree, above every property (MS-ADTS 5.1.3.3.3). An entry
    whose object type is the property set of the rule's attribute counts the same way (the set
    stands above the attribute in that tree). The class
    of objects below that inherit the entry counts too (Get-MtAnssiAdWriteRoot). Parent and
    auxiliary classes are not in that tree, and it does not hold for control access rights and
    validated writes (5.1.3.3.4 and 5.1.3.3.5). A matched rule is cancelled when
    Test-MtAnssiAdDenied finds it denied wherever the entry gives it. Returns the first rule that
    is matched and not cancelled, or nothing. The tests are written inline because this runs for
    every candidate entry.

    .PARAMETER Ace
    The allow entry, as returned by Get-MtAnssiAdSecurityDescriptorAce.

    .PARAMETER Deny
    The deny entries that come before it in the DACL.

    .PARAMETER Rule
    The rows of Get-MtAnssiAdAceRule.

    .PARAMETER ObjectClass
    Every class of the object that carries the entry.

    .EXAMPLE
    Select-MtAnssiAdAceControl -Ace $ace -Deny $deny -Rule (Get-MtAnssiAdAceRule) `
        -ObjectClass $class

    Returns the WriteDacl rule for an entry that grants WRITE_DAC with no deny in front of it.
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter(Mandatory)]
        [object] $Ace,

        [AllowEmptyCollection()]
        [object[]] $Deny = @(),

        [Parameter(Mandatory)]
        [object[]] $Rule,

        [AllowEmptyCollection()]
        [string[]] $ObjectClass = @()
    )

    $classGuid = Get-MtAnssiAdWriteRoot -Ace $Ace -ObjectClass $ObjectClass
    $ruleObjectTypes = @($Rule.ObjectType)
    $typeByIsWrite = @{
        $true  = $Ace.ObjectType -replace "^$classGuid$", ''
        $false = $Ace.ObjectType
    }
    foreach ($row in $Rule) {
        if (($Ace.Mask -band $row.Mask) -ne $row.Mask) { continue }
        $type = $typeByIsWrite[$row.Mask -eq 0x20]
        # A set with a rule row of its own (Membership, Public-Information, ...) keeps matching
        # that row; the expansion only fills sets no row covers, such as User-Logon for scriptPath.
        $setMatch = $row.Mask -eq 0x20 -and $type -and $type -notin $ruleObjectTypes -and
        (Get-MtAnssiAdAttributeSet -AttributeGuid ([string]$row.ObjectType)) -eq $type
        if ($row.ObjectType -notin @('*', $type) -and -not $setMatch) { continue }
        if ($Ace.ObjectType -in $row.IgnoreType) { continue }
        if (-not (Test-MtAnssiAdRuleClass -Ace $Ace -Rule $row -ObjectClass $ObjectClass)) {
            continue
        }
        if (-not (Test-MtAnssiAdDenied -Ace $Ace -Deny $Deny -Rule $row -ObjectClass $ObjectClass `
                    -WriteRoot $classGuid)) { return $row }
    }
}
