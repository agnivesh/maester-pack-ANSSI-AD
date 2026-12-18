function Read-MtAnssiAdSpnMapping {
    <#
    .SYNOPSIS
    Reads the table of service class aliases from CN=Directory Service.

    .DESCRIPTION
    Reads sPNMappings of CN=Directory Service,CN=Windows NT,CN=Services in the configuration
    partition and returns Mapping (ConvertFrom-MtAnssiAdSpnMapping) and Reason. Mapping is $null
    and Reason says why when the RootDSE names no configuration partition, the search fails, or
    the attribute comes back empty or with no usable value: a default forest always holds it, so
    an empty answer is unread data and the aliases are not guessed.

    .PARAMETER State
    The state returned by Get-MtADDomainState with the Configuration category.

    .EXAMPLE
    (Read-MtAnssiAdSpnMapping -State $adState).Mapping

    Returns the table, or $null.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $State
    )

    $result = [pscustomobject]@{ Mapping = $null; Reason = '' }
    $configuration = [string]$State.RootDSE.ConfigurationNamingContext
    if (-not $configuration) {
        $result.Reason = 'The RootDSE does not name the configuration partition.'
        return $result
    }
    $base = "CN=Directory Service,CN=Windows NT,CN=Services,$configuration"
    try {
        $rows = @(Search-MtAnssiAdLdap -Evidence $State.ProtocolEvidence -SearchBase $base `
                -Scope Base -Filter '(objectClass=*)' -Attribute 'sPNMappings')
    } catch {
        $message = ConvertTo-MtAnssiAdOneLine -Text $_.Exception.Message -MaxLength 300
        $result.Reason = "The attribute sPNMappings could not be read ($message)."
        return $result
    }
    $values = @($rows | ForEach-Object { $_.Attribute['sPNMappings'] } | Where-Object { $_ })
    if ($values.Count -eq 0) {
        $result.Reason = 'The attribute sPNMappings of CN=Directory Service returned no value.'
        return $result
    }
    $table = ConvertFrom-MtAnssiAdSpnMapping -Value $values
    if ($table.Count -eq 0) {
        $result.Reason = 'The attribute sPNMappings held no usable alias=class value.'
        return $result
    }
    $result.Mapping = $table
    return $result
}
