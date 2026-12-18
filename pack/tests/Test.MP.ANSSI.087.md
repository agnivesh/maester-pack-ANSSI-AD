This test checks that AdminSDHolder does not inherit permissions from its parent container.

AdminSDHolder (`CN=AdminSDHolder,CN=System`) is the template whose permissions Active Directory copies to every protected account and group. If it inherits permissions from the System container, whoever can change the permissions there also changes the permissions of all protected objects. The flag that stops this is `SE_DACL_PROTECTED` (0x1000) in the control field of the security descriptor. ANSSI calls it `DACL_PROTECTED`.

ANSSI lists this as a warning (point d'attention, grade 2, marked BETA), not as a vulnerability. The test has the Maester severity Medium, and it does not change the verdict of any other test.

#### Severity levels

| Condition | ANSSI level | Maester severity |
| --- | --- | --- |
| AdminSDHolder inherits permissions (the flag is not set) | 2 (warning) | Medium |

#### Remediation action

Set the DACL_PROTECTED option on `CN=AdminSDHolder,CN=System,<domain>`, for example with LDP, as ANSSI says. Then check the permissions of the object again (ANSSI-AD-022), because the entries it had inherited are now copied onto it or removed.

#### How the test works

Maester does not collect security descriptors, so the pack reads the object itself with one read-only LDAP search of `CN=AdminSDHolder,CN=System` in the domain naming context. It asks for the DACL part of `nTSecurityDescriptor` and reads the control flags in the header of the descriptor. The test passes when `SE_DACL_PROTECTED` is set and fails when it is not.

The search uses the domain controller and the TLS mode of Maester's connection and binds with no credential, as the identity that runs Maester. The result names that identity. When Maester was given a credential, the pack cannot use it: it reads as the identity that runs Maester, whose read access can differ, and the result says so.

The test judges the flag alone, as ANSSI does. It does not judge the entries of the DACL (that is ANSSI-AD-022), and it reads the AdminSDHolder of the domain that Maester is connected to, not the other domains of the forest.

A default Windows Server 2022 or 2025 domain should pass: Microsoft's default descriptor of the object (MS-ADTS 6.1.1.5.1) is protected. This is inferred from that document and is not yet confirmed in a lab.

The test does not pass on data it could not read. It is skipped, with the reason, when the connection details or the RootDSE are missing, the search fails, the object is not found, the descriptor is not returned, the descriptor is malformed, or it holds no DACL. A descriptor without a DACL is what a read without the right to read the DACL looks like, so its flags are not trusted.

#### Related links

- [ANSSI Active Directory checkpoints: AdminSDHolder bad configuration](https://www.cert.ssi.gouv.fr/uploads/ad_checklist.html#warning_sd_adminsdholder_protec)
- [Microsoft: Protecting objects from the effects of inherited rights](https://learn.microsoft.com/windows/win32/ad/protecting-objects-from-the-effects-of-inherited-rights)
- [Microsoft: MS-ADTS, AdminSDHolder Object](https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/9909ca0d-caf4-44b3-b089-b25aae13e601)

<!--- Results --->

%TestResult%
