function ConvertTo-MtAnssiAdTemplateProfile {
    <#
    .SYNOPSIS
    Reduces certificate template objects to what the checks of enrollment need.

    .DESCRIPTION
    Returns, for each template, DistinguishedName, Name and Problem (why its owner, permissions
    or class were not read, or that none of its attributes were returned: the attributes that
    every template Windows makes has, such as revision and flags, are all missing, so the
    attributes of the object are hidden as a whole; or $null), and:

    - Usage: the union of pKIExtendedKeyUsage and msPKI-Certificate-Application-Policy. Empty
      means that the template places no limit on the use of its certificates.
    - NameFlag and IsNameFlagRead: msPKI-Certificate-Name-Flag. A value that was not returned is
      not the same as no flag set, since the directory omits an attribute the identity cannot
      read (MS-ADTS 3.1.1.4.3).
    - ApprovalRequired: the enrollment flags ask the CA to hold all requests (0x2), or the
      template asks for authorized signatures (msPKI-RA-Signature above 0). A missing value of
      these two counts as none, as in Get-MtAnssiAdAuthenticationTemplate.
    - Policy: the issuance policy OIDs (msPKI-Certificate-Policy).
    - SchemaVersion: msPKI-Template-Schema-Version. A template without it counts as version 1,
      as for the CA (MS-WCCE 3.2.2.6.2.1.4.2): Windows 2000 did not write the attribute.

    .PARAMETER Template
    The template objects, as Search-MtAnssiAdObjectSecurity returns them, with these attributes.

    .EXAMPLE
    ConvertTo-MtAnssiAdTemplateProfile -Template $read.Template

    Returns one profile per template.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]] $Template
    )

    $marker = 'msPKI-Certificate-Name-Flag', 'pKIExtendedKeyUsage', 'revision', 'flags',
    'pKIDefaultKeySpec', 'msPKI-Template-Schema-Version', 'msPKI-Enrollment-Flag'
    foreach ($item in $Template) {
        $attribute = $item.Attribute
        if ($null -eq $attribute) { $attribute = @{} }
        $problem = $item.Problem
        if (-not $problem -and @($marker | Where-Object { $attribute[$_] }).Count -eq 0) {
            $problem = 'None of its attributes were returned, so its usage and its policies ' +
            'are not known.'
        }
        $nameFlag = [int64]0
        $text = [string]@($attribute['msPKI-Certificate-Name-Flag'])[0]
        $isRead = [int64]::TryParse($text, [ref]$nameFlag)
        $holdsRequests = ((@($attribute['msPKI-Enrollment-Flag'])[0] -as [int64]) -band 2) -ne 0
        $signed = (@($attribute['msPKI-RA-Signature'])[0] -as [int64]) -gt 0
        $version = @($attribute['msPKI-Template-Schema-Version'])[0] -as [int]
        [PSCustomObject]@{
            DistinguishedName = $item.DistinguishedName
            Name              = $item.Name
            Problem           = $problem
            Usage             = @(@($attribute['pKIExtendedKeyUsage']) +
                @($attribute['msPKI-Certificate-Application-Policy']) | Where-Object { $_ })
            NameFlag          = $nameFlag
            IsNameFlagRead    = $isRead
            ApprovalRequired  = $holdsRequests -or $signed
            SchemaVersion     = if ($version) { $version } else { 1 }
            Policy            = @($attribute['msPKI-Certificate-Policy'] | Where-Object { $_ })
        }
    }
}
