function Compare-MtAnssiAdSchemaClassDefault {
    <#
    .SYNOPSIS
    Compares the defaultSecurityDescriptor of schema classes with the documented defaults.

    .DESCRIPTION
    For each class of the default table (Get-MtAnssiAdSchemaDefaultDescriptor), finds its row by
    lDAPDisplayName and compares the value with the default (Compare-MtAnssiAdSddl). Returns
    Finding, one object for each class that differs, with Class, Added, Removed (the entries as
    written) and FlagChanged, and Unassessed, one sentence for each class that could not be
    compared: it was not returned, it had no value, or its value could not be read as SDDL. A
    class that was not compared is never taken for one that is the same.

    .PARAMETER Row
    The classSchema rows, as Search-MtAnssiAdLdap returns them, with defaultSecurityDescriptor.

    .PARAMETER Default
    The documented defaults, a hashtable from the lDAPDisplayName of a class to its SDDL.

    .EXAMPLE
    Compare-MtAnssiAdSchemaClassDefault -Row $rows -Default $default

    Returns the classes whose default security descriptor was changed.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Row,

        [Parameter(Mandatory)]
        [hashtable] $Default
    )

    $finding = [System.Collections.Generic.List[object]]::new()
    $unassessed = [System.Collections.Generic.List[string]]::new()
    foreach ($class in 'user', 'group', 'computer', 'groupPolicyContainer') {
        $found = @($Row | Where-Object {
                [string]@($_.Attribute['lDAPDisplayName'])[0] -eq $class })
        $value = if ($found.Count -gt 0) { @($found[0].Attribute['defaultSecurityDescriptor'])[0] }
        if (-not $value) {
            $unassessed.Add("$class (not returned or without a value)")
            continue
        }
        try {
            $diff = Compare-MtAnssiAdSddl -Actual ([string]$value) -Expected $Default[$class]
        } catch {
            $unassessed.Add("$class ($(ConvertTo-MtAnssiAdOneLine -Text $_.Exception.Message `
                -MaxLength 120))")
            continue
        }
        if (-not $diff.IsSame) {
            $finding.Add([pscustomobject]@{
                    Class = $class; Added = $diff.Added; Removed = $diff.Removed
                    FlagChanged = $diff.FlagChanged })
        }
    }
    return [pscustomobject]@{
        Finding = $finding.ToArray(); Unassessed = [string[]]$unassessed.ToArray()
    }
}
