function Read-MtAnssiAdDaclProtection {
    <#
    .SYNOPSIS
    Tells whether the DACL of an object is protected from inheritance, or says why not.

    .DESCRIPTION
    Reads one object with the pack's own search (the SD flags control set to DACL) and looks at
    the SE_DACL_PROTECTED flag (0x1000) in the control field of its security descriptor (MS-DTYP
    2.4.6). Returns Protected, Reason and Note. Protected is $true or $false only when the
    descriptor was returned with its DACL and its header is valid. In every other case Protected
    is $null and Reason is the sentence to skip a test with: the connection details or the
    RootDSE are missing, the name is empty or ends with a comma, the search failed, the object
    was not found or its descriptor not returned, or the descriptor is malformed or holds no
    DACL (Get-MtAnssiAdDaclControl). Note says how and as whom the object was read.

    .PARAMETER State
    The state returned by Get-MtADDomainState.

    .PARAMETER Subject
    What is read, in the plural and without article, such as 'permissions of AdminSDHolder'.

    .PARAMETER DistinguishedName
    The object to read.

    .EXAMPLE
    Read-MtAnssiAdDaclProtection -State $adState -Subject 'permissions of AdminSDHolder' `
        -DistinguishedName $dn

    Returns $true in Protected when the object does not inherit permissions.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowNull()]
        [object] $State,

        [Parameter(Mandatory)]
        [string] $Subject,

        [Parameter(Mandatory)] [AllowEmptyString()]
        [string] $DistinguishedName
    )

    $result = [pscustomobject]@{ Protected = $null; Reason = $null; Note = $null }
    $result.Reason = Get-MtAnssiAdMissingDataReason -State $State -Name 'ProtocolEvidence',
    'RootDSE'
    if (-not $result.Reason -and $DistinguishedName -match '^\s*$|,$') {
        $result.Reason = "The RootDSE does not name the naming context to read the $Subject from."
    }
    if ($result.Reason) { return $result }

    $context = Get-MtAnssiAdReadContext -State $State
    $result.Note = Format-MtAnssiAdReadNote -Subject "The $Subject" -Context $context
    try {
        $rows = @(Search-MtAnssiAdLdap -Evidence $State.ProtocolEvidence -Scope Base `
                -SearchBase $DistinguishedName -Filter '(objectClass=*)' -Attribute 'name' `
                -BinaryAttribute 'nTSecurityDescriptor' -SecurityDescriptorFlags 4)
    } catch {
        $result.Reason = (Format-MtAnssiAdReadFailure -Subject "The $Subject" `
                -ErrorRecord $_ -SafeIdentity $context.SafeIdentity) + $context.CredentialNote
        return $result
    }
    try {
        if ($rows.Count -eq 0 -or -not $rows[0].Attribute['nTSecurityDescriptor']) {
            throw 'The object was not found, or its security descriptor was not returned.'
        }
        $control = Get-MtAnssiAdDaclControl -Descriptor @(
            $rows[0].Attribute['nTSecurityDescriptor'])[0]
    } catch {
        $message = ConvertTo-MtAnssiAdOneLine -Text $_.Exception.Message -MaxLength 200
        $result.Reason = "The $Subject were not assessed: $(Get-MtSafeMarkdown $message) " +
        $result.Note
        return $result
    }
    $result.Protected = ($control -band 0x1000) -ne 0
    return $result
}
