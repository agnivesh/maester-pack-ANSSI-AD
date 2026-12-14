function Get-MtAnssiAdEntraKerberosSid {
    <#
    .SYNOPSIS
    Reads the SID of the Microsoft Entra Kerberos server account from its connection point.

    .DESCRIPTION
    Searches below CN=System of the domain for the serviceConnectionPoint that Microsoft documents
    for the Entra Kerberos server objects, and accepts only the object at the documented
    distinguished name. Only an administrator can write to it (the default security descriptor of
    the class gives full control to Domain Admins, Creator Owner and System, and read access to
    Authenticated Users), but anyone with the right to create children in CN=AzureAD can.

    Returns Status and Sid. Status is Found (Sid is the account's SID), NotRecognized (no such
    object, or its keywords do not give one SID of the domain: the domain has no usable
    connection point) or Failed (the search threw; Reason holds the message).

    .PARAMETER Evidence
    The ProtocolEvidence property of the state returned by Get-MtADDomainState.

    .PARAMETER DomainDn
    The distinguished name of the domain root.

    .PARAMETER DomainSid
    The SID of the scanned domain.

    .EXAMPLE
    Get-MtAnssiAdEntraKerberosSid -Evidence $evidence -DomainDn 'DC=contoso,DC=com' `
        -DomainSid 'S-1-5-21-1-2-3'

    Returns Status Found and the SID of the AzureADKerberos account.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowNull()]
        [object] $Evidence,

        [Parameter(Mandatory)] [AllowNull()] [AllowEmptyString()]
        [string] $DomainDn,

        [Parameter(Mandatory)] [AllowNull()] [AllowEmptyString()]
        [string] $DomainSid
    )

    if (-not $DomainSid) {
        return [pscustomobject]@{
            Status = 'Failed'; Sid = $null; Reason = 'the SID of the domain was not read'
        }
    }
    if (-not $DomainDn) {
        return [pscustomobject]@{
            Status = 'Failed'; Sid = $null
            Reason = 'the distinguished name of the domain was not read'
        }
    }

    $guid = '900274c4-b7d2-43c8-90ee-00a9f650e335'
    $point = "CN=$guid,CN=AzureAD,CN=System,$DomainDn"
    try {
        $rows = @(Search-MtAnssiAdLdap -Evidence $Evidence -SearchBase "CN=System,$DomainDn" `
                -Filter "(&(objectClass=serviceConnectionPoint)(name=$guid))" `
                -Attribute 'keywords')
    } catch {
        $message = ($_.Exception.Message -replace '\s+', ' ').Trim()
        return [pscustomobject]@{
            Status = 'Failed'; Sid = $null
            Reason = "the search for its connection point failed: $message"
        }
    }

    $mine = @($rows | Where-Object { [string]$_.DistinguishedName -ieq $point })
    $sid = $null
    if ($mine.Count -eq 1 -and $mine[0].Attribute.ContainsKey('keywords')) {
        $sid = ConvertFrom-MtAnssiAdEntraKerberosKeyword -DomainSid $DomainSid `
            -Keyword @($mine[0].Attribute['keywords'])
    }
    if (-not $sid) {
        return [pscustomobject]@{ Status = 'NotRecognized'; Sid = $null; Reason = '' }
    }
    return [pscustomobject]@{ Status = 'Found'; Sid = $sid; Reason = '' }
}
