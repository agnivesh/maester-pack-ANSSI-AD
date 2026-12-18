This test checks that no privileged user account has a logon script.

The `scriptPath` attribute of a user names a script that Windows runs each time that user signs in. When a privileged account has one, whoever can change the script or the share that holds it runs code as that privileged account at its next sign-in. ANSSI lists this point as a warning (grade 2), not as a vulnerability.

#### Remediation action

Clear the `scriptPath` attribute of each account in the result, on the Profile tab of its properties, and run the script from a Group Policy Object that applies to the machines the account signs in to. Review who can write to the script and to its share.

#### How the test works

The test fails when a privileged user account has a non-empty `scriptPath`, as Maester collects it. It judges enabled and disabled accounts: ANSSI does not exclude disabled ones. It does not judge computer accounts, because a logon script runs at the sign-in of a user.

How it limits what it reads:

- Maester returns an empty `scriptPath` both for an attribute that is not set and for one that the identity running Maester cannot read, and the test cannot tell them apart. A privileged account whose `scriptPath` the identity cannot read looks like one without a script. Active Directory lets authenticated users read the attribute by default, which is not yet confirmed in a lab. The result says so. A user whose `scriptPath` was not returned at all cannot be assessed: the test fails with their number when it finds a script elsewhere, and is skipped otherwise.
- The test does not read the script or its share, and does not check the logon scripts that a GPO sets.

How the test finds the privileged accounts is the same as in ANSSI-AD-063: the privileged groups of ANSSI by SID, nested groups and primary groups included, read as the identity running Maester, which the result names. The test is skipped when the accounts cannot be listed, and when it finds nothing but the list may be incomplete. The pages of ANSSI-AD-063 give the details, and the Enterprise Admins of the forest root are not checked from a child domain.

A default Windows Server 2022 or 2025 domain has no logon script on its privileged accounts, so the test passes. This is inferred and not yet confirmed in a lab.

#### Related links

- [ANSSI Active Directory checkpoints: Logon scripts for privileged users](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#warning_logonscript_priv)
- [Microsoft: Script-Path attribute](https://learn.microsoft.com/windows/win32/adschema/a-scriptpath)

<!--- Results --->

%TestResult%
