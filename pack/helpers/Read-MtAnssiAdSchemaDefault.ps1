function Read-MtAnssiAdSchemaDefault {
    <#
    .SYNOPSIS
    Reads the version of the schema and returns the documented default descriptors for it.

    .DESCRIPTION
    Reads the objectVersion of the schema head (Read-MtAnssiAdObject) and looks the version up in
    Get-MtAnssiAdSchemaDefaultDescriptor. Returns Version, Default (the descriptors, or $null),
    Note (how and as whom the version was read) and Reason, the sentence to skip a test with when
    the version cannot be read, is not a number, or has no default that Microsoft documents. A
    version that Microsoft does not document is never given a default.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .PARAMETER SchemaNamingContext
    The distinguished name of the schema partition, from the RootDSE.

    .EXAMPLE
    Read-MtAnssiAdSchemaDefault -State $adState -SchemaNamingContext $schema

    Returns the default descriptors of the schema version of the forest, or why there are none.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowNull()]
        [object] $State,

        [Parameter(Mandatory)] [AllowEmptyString()]
        [string] $SchemaNamingContext
    )

    $read = Read-MtAnssiAdObject -State $State -Subject 'schema version objects' `
        -SearchBase $SchemaNamingContext -Filter '(objectClass=dMD)' `
        -Attribute 'objectClass', 'objectVersion' -RequireRow
    $result = [pscustomobject]@{
        Version = 0; Default = $null; Note = $read.Note; Reason = $read.Reason
    }
    if ($result.Reason) { return $result }
    $text = [string]@($read.Row[0].Attribute['objectVersion'])[0]
    $version = 0
    if (-not [int]::TryParse($text, [ref]$version)) {
        $result.Reason = "The schema version (objectVersion) was not read. $($read.Note)"
        return $result
    }
    $result.Version = $version
    $result.Default = Get-MtAnssiAdSchemaDefaultDescriptor -SchemaVersion $result.Version
    if (-not $result.Default) {
        $result.Reason = "The schema version is $($result.Version). Microsoft does not document " +
        'the default security descriptors of the classes for this schema version (only 13, 30, ' +
        "31, 44, 47 and 56), so nothing could be compared. $($read.Note)"
    }
    return $result
}
