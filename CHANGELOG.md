# Get-SqlSafe Community Edition - Changelog

## 2026.7

Changes from 2026.6.

### Highlights

- **Two permission profiles replace the securityadmin setup.** On SQL Server, run a full assessment with sysadmin, or a limited profile with read grants only (`VIEW` permissions and, from SQL Server 2014 on, `CONNECT ANY DATABASE`). The limited profile skips checks `046`, `050`, `069` and `072`: select "Skip checks requiring sysadmin" in the dialog or use `-SkipChecks 046,050,069,072`. The 2026.6 setup with securityadmin membership is no longer used. Amazon RDS and Azure SQL Database keep their own permission rules.
- **No PASS without evidence.** When a check cannot be evaluated (missing permissions, hidden metadata, too few connections), it is reported as Not assessed, never as PASS. Not assessed and Not checked entries are no longer counted in the totals, tiles or chart. A failing query no longer stops later checks, and findings collected before a failure stay in the report.
- **New report summary.** An Outcome Summary with one tile per outcome, a stacked bar and a headline such as "14 of 25 core security controls need action" replaces the bar chart. Outcomes are ordered FAIL, WARNING, OBSERVE, PASS, INFO everywhere. Category names link to their sections, and a closing panel states the platform assessed and the number of controls covered. Printing and phone layouts are improved.
- **Report note.** Add a note of up to 150 characters to a report, in the dialog or with `-ReportNote`. The Windows account that ran the assessment is recorded with it.
- **Readable file names.** Reports are named `<server>[_DB_<database>]_Get-SqlSafe_<yyyyMMdd_HHmm>.html`, and the log uses the same name.

### Check changes

- `129` Orphaned database users and `130` db_owner role members now include online system databases on SQL Server and Amazon RDS. On Azure SQL Database, `130` also covers master.
- `072` and `078` are renamed to User Database Owner sysadmin and User Database Owner Windows Account. They cover user databases only and resolve owner group membership more completely. Unresolved membership no longer results in PASS.
- `059` SQL Server Audit minimal setup also considers whether the audit is running, its filters and its failure policy. Unknown coverage is shown separately from confirmed missing action groups.
- `050` and `069` no longer assume the default when the registry cannot be read.
- `003` needs at least 10 workload connections; smaller samples are Not assessed. `003` and `004` no longer count the assessment's own connection.

### Azure SQL Database

- New `-AzureUseDeviceAuthentication` (device code sign-in) and `-AzureTenantId`. Browser sign-in remains the default.
- Console runs without a database scope assess master.
- If the optional Azure module cannot load, the message shows the Microsoft module install commands.

### Security and operations

- `-WindowsCredential` no longer writes a temporary file and no longer uses an encoded command or the `Bypass` execution policy. The relaunch uses `-File` with `RemoteSigned` in a visible window.
- Reports are written to a temporary file and verified before the run counts as successful. New exit codes: `4` report could not be written, `5` SQL failure and report failure.
- Removed unused Azure report code from both files.

### Upgrade notes

- Replace `Get-SqlSafe.ps1` and, for Azure, `Get-SqlSafe.Azure.psm1` together, and start a fresh PowerShell process.
- Remove securityadmin membership from a limited assessment login; use sysadmin or the limited grants in the README.
- Counts differ from 2026.6 reports: Not assessed entries are no longer counted, and `129`/`130` now include system databases.
- Automation that checks exit codes: `4` and `5` are new.

## 2026.6

Changes from 2026.5. Earlier public release history is preserved below.

### Azure SQL Database

- Added Azure SQL Database as a target, with Microsoft Entra Interactive and SQL authentication. Entra sign-in opens the system browser and supports MFA.
- Kept Get-SqlSafe as a standalone script for SQL Server and Amazon RDS. Azure requires only one additional small, readable Get-SqlSafe.Azure.psm1 beside the same script.
- The Microsoft `SqlServer` and `Az.Accounts` modules are prerequisites for Azure SQL Database with Microsoft Entra authentication. SQL authentication requires only `SqlServer`. The assessment does not install or update these modules; SQL Server/RDS loads neither prerequisite.
- Enforced strict Azure connection encryption and certificate validation.
- Inventory is limited to metadata visible to the current identity in master and may not establish complete logical-server coverage.
- Added `Service managed`, `Not applicable`, and `Outside SQL visibility` labels to distinguish Azure-managed settings from conditions the assessment can evaluate directly. SQL metadata cannot establish the effective Azure auditing configuration. Check `002` identifies Microsoft Entra-only mode through `IsExternalAuthenticationOnly`. When SQL authentication remains enabled, SQL metadata alone cannot establish whether Microsoft Entra authentication is otherwise configured or used.

### Connection Dialog and Permissions

- Switched to SQL Server, AWS RDS and Azure SQL Database radio selectors instead of dropdown and target-specific authentication/compatibility behavior.
- The limited Azure SQL Database permission test is available when administrator-dependent checks are explicitly skipped.
- The test cannot conclusively establish whether the connected identity is a SQL server administrator or Microsoft Entra administrator.

### Assessment and Recommendations

- Added Check `030` - Instance-wide cross-database ownership chaining enabled. This check evaluates the instance-level configuration. The included catalog increases from 30 entries in 2026.5 to 31 in 2026.6; not every entry executes on every target.
- Renamed 031 to Databases with cross database ownership setting active, placed it in Database Configuration Security, and revised its recommendation to review and remove database-level chaining unless explicitly required.
- Renamed the authentication category to Identity and Authentication and grouped account dependencies/orphaned accounts under the updated category name, including 046 and 129.
- Limited 015 individual-account findings to S/U/E principals on SQL Server/RDS and S/E on Azure.
- For Check 004, when one to nine eligible connections are observed, the check reports `WARNING` on SQL Server/RDS and `OBSERVE` on Azure SQL Database. An empty sample is Not assessed. The recommendation is to repeat the assessment during representative activity.
- Added `DatabaseName` as the first results column for Check `113`, consistent with Check `130`.
- Updated checklist references to The Database Application Vendor's SQL Server Security & High Availability Checklist to the new public Sarpedon Quality Lab hosted URL: https://sarpedonqualitylab.us/resources/database-application-vendor-sql-server-security-high-availability-checklist/.

### Report Presentation and Fixes

- Fixed zero-count outcome bars: no colored fill or percentage label is visible, including when all outcomes are zero. Grey tracks and count labels remain.

### Assessment Correctness Fixes

- Check `059` now accepts an action group covered by any enabled audit and enabled specification. Disabled duplicates no longer cause a false failure; the 23-group baseline is unchanged.
- `-SkipChecks` now removes dynamically constructed check batches and individual result blocks in the shared database-owner batch.
- Azure checks `113` and `130` require confirmed database security metadata visibility. Insufficient, missing, or failed visibility probes produce Not assessed rather than a false PASS or an apparent empty role.
- Database-content checks record successful collection separately from findings. Individual reports no longer assign PASS to databases excluded from those queries, including offline databases and secondary replicas.
- Check `129` evaluates instance-authenticated SQL users and restores Windows user/group mapping checks in non-contained databases. Contained SQL users, users without logins, and Windows principals in contained databases are excluded. The recommendation explains Windows group-based access paths.
- Check `155` compares the database `dbo` SID with the owner SID in `master` and reports unresolved or mismatched mappings.
- Database replica selection uses metadata available in SQL Server 2012, removing the unguarded SQL Server 2014-only column reference.
- Binary values, including Windows SIDs, retain every byte in HTML reports.
- Check `003` requires a nonempty connection sample. Missing scalar evidence and unknown authentication-mode values are informational Not assessed results.
- Checks `113`, `129`, and `130` pass database labels as Unicode parameters, preserving finding/evidence identity for non-ASCII and quoted database names.
- Individual database reports keep exact, case-sensitive database identities and use filenames with a stable hash suffix so sanitized names and case variants do not overwrite each other.
- Azure SQL connection, execution, and inventory failures return exit code `3` even when a partial report is successfully published.

### Packaging and Upgrade

- One Get-SqlSafe.zip contains the script, optional Azure psm1, README, changelog and license. SQL Server/RDS users can omit or remove the psm1.
- Replace the script and, for Azure, the optional module together. Use a fresh PowerShell process after updating files or prerequisite modules.
- Microsoft modules must be installed separately for Azure; no external modules are required for SQL Server/RDS. Review metadata visibility and Not checked entries when comparing reports between releases.

## 2026.5

### Major Changes

- Added individual database-level reports.
  `-CreateIndividualDBLevelReports` and a matching GUI option additionally write one report per database. Each report contains only the database-scoped checks for that database and is written to a `<ServerName>__<Timestamp>__DatabaseLevelReports` sub-folder next to the main report. The server-level report contains a link to that folder.

### Report Changes

- Reworked the report header boxes.
  `Sections Analyzed` now comes first, and the boxes stay on a single row. `Core Security Controls` and `Informational Items` are reported separately in one box, so the control count matches the totals shown in the outcome chart. Previously the control count and the chart counted different sets of checks.

- Reorganized report sections so that server-scoped and database-scoped findings are separated.

### Assessment and SQL Changes

- Added Check `130` - `Db_owner database role members`.
  The check enumerates members of the `db_owner` database role across all online databases, excluding `dbo`, and reports them as `OBSERVE` when rows are returned. Membership in `db_owner` grants full control over a database and can be abused to elevate permissions to server-level.

- Corrected the version branch in the GUI connection and permission test.
  The SQL Server 2022 permission set (`VIEW SERVER SECURITY STATE`, `VIEW ANY SECURITY DEFINITION`, `VIEW SERVER PERFORMANCE STATE`) was previously tested against SQL Server 2014 and newer, where those permissions do not exist. It is now tested on SQL Server 2022 and newer only, and SQL Server 2014-2019 is tested for `VIEW SERVER STATE` and `VIEW ANY DEFINITION`.

- The permission test now also checks `CONNECT ANY DATABASE`, which Check `130` requires to enumerate role members across databases. The permission was already documented in the README grant examples.

### Documentation Changes

- Clarified `-TrustServerCert`.
  The switch only takes effect together with `-Encrypt Mandatory`. With `-Encrypt Optional`, the default, the server certificate is not validated in the first place and the switch changes nothing, except against an instance with `ForceEncryption` enabled, where the server imposes encryption and validation applies regardless. The README now documents the encryption and certificate combinations.

### Upgrade Notes

- Replace the previous collector with the new `Get-SqlSafe.ps1` file.
- No changes to required SQL Server permissions.
- Reports produced by 2026.4 remain readable; the layout changes apply to newly generated reports only.

### Compatibility Notes

- Windows PowerShell 5.1 remains the expected runtime.
- SQL Server 2016 or newer is recommended for least-privilege modern use.
- SQL Server 2012 and 2014 require higher privileges for some checks.
- Database-level reports contain the same findings as the main report, scoped to one database, and should be handled with the same confidentiality requirements.

---

## 2026.4

### Major Changes

- Added AWS RDS compatibility support.
  The collector now has an `-AwsRdsCompat` switch and a GUI option for AWS RDS compatible checks. When enabled, the assessment adjusts selected checks for AWS-managed SQL Server behavior and skips the Windows-login orphan check that requires server-level access not normally available on RDS.

### Assessment and SQL Changes

- Added Check `006` - `SQL Logins without password policy enforcement`.
  The check reports SQL logins where password policy enforcement is disabled and fails when one or more rows are returned.

- Updated Check `028` - `Databases with Trustworthy property set`.
  The check now excludes contained availability group `_msdb` databases.

- Updated Check `059` - `Security Auditing minimal setup`.
  `EXTGOV_OPERATION_GROUP` was removed from the minimum audit action baseline.

- Updated Check `802` - `Contained Availability Groups`.
  The check now returns contained availability group names and listener DNS/port information instead of just a number. The recommendation now also includes a note that contained availability groups maintain security principals and metadata separately from the host instance.

- Improved availability group handling.

### AWS RDS Behavior

- Added an `AWS managed` visual label for selected checks when the target is AWS RDS.

- AWS RDS compatibility mode adjusts selected collection and filtering behavior:
  - Skips Check `046` by design because of security limitations on AWS RDS SQL Server.
  - Excludes AWS-managed rows such as `rdsadmin` where applicable.
  - Excludes the model database from selected owner checks.

### Report Changes

- Added a category summary section between the outcome filter and the first detail area.
  The table shows per-category counts for `INFO`, `PASS`, `OBSERVE`, `WARNING`, `FAIL`, and total `Indicators`.

- Added an outcome definition legend.

- Improved category placement for several checks.


### Compatibility Notes

- Windows PowerShell 5.1 remains the expected runtime.
- SQL Server 2016 or newer is recommended for least-privilege modern use.
- SQL Server 2012 and 2014 may require higher privileges for some checks.
- Contained availability group details only surface in SQL Server 2022 or newer.
- The generated HTML reports may contain sensitive environment information and should be handled accordingly.
- The Community Edition remains a high-level indicator assessment and does not replace a full SQL Server security audit.

---

## 2026.3

### Major Changes

- Converted the assessment to a self-contained PowerShell script.
  The SQL assessment logic is now embedded in the PowerShell collector, so the public package no longer needs a separate `SqlSafe.sql` file.

- Removed the `Invoke-Sqlcmd` / Microsoft `SqlServer` PowerShell module dependency.
  SQL execution now uses .NET `System.Data.SqlClient`, reducing setup friction on clean systems and controlled enterprise endpoints.

- Added command-line / console execution.
  The assessment can now run without the WPF logon dialog by supplying `-SqlInstance`. Console mode supports Windows and SQL authentication and helps with automation-friendly execution in controlled endpoint environments.

- Added optional report launch control.
  `-NoAutoOpenReport` prevents automatic browser launch after report creation, which is useful in EDR/XDR-controlled environments where automatic browser launches may be restricted or flagged.

- Added optional execution logging.
  `-WriteLog` / `-LogFile` writes diagnostic run output to a log file next to the generated report. `-Verbose` controls console verbosity separately.

- Added alternate Windows credential execution.
  `-WindowsCredential` can relaunch the assessment under another Windows account for Windows-authenticated assessments.

- Added a combined GUI connection and permission test.
  The GUI test button now verifies connectivity, shows the connected login, displays the SQL Server version, and reports key permission checks before the assessment starts.

- Added explicit process exit codes.
  The collector now distinguishes successful runs, startup/validation failures, and SQL connection/execution failures.

### Packaging and Dependency Changes

- The public package now centers on a single collector script: `Get-SqlSafe.ps1`.
- The previous external `SqlSafe.sql` file is no longer required and is no longer used.
- The embedded SQL assessment text is validated before execution using SHA-256.
- The embedded SQL hash validation is intended to detect accidental edits, copy/paste damage, or mismatched build artifacts. For tamper protection, use normal file-hash validation and code signing.

### Assessment and SQL Changes

- Added Check `800` - `System Overview`.
  The report now includes contextual instance metadata such as version, edition, uptime, availability group counts, database count, login count, and active connections.

- Added Check `011` - `Server role membership with direct Elevation-of-Privilege Risk`.
  This highlights server role memberships that can directly lead to privilege escalation risk.

- Updated Check `004` - `NTLM Authentication usage`.
  NTLM usage is now evaluated with staged severity:
  - Greater than `0%`: `OBSERVE`
  - `10%` to `30%`: `WARNING`
  - Greater than `30%`: `FAIL`

- Updated Check `015` naming.
  The check is now labeled `Powerful server role membership individual accounts` to better describe the finding.

- Improved Check `026` filtering.
  Default/service-account and selected built-in permission rows are excluded before outcome evaluation, including selected `DENY` rows.

- Fixed a bug in Check `050` which reported the wrong number of error logs in some environments.

- Improved data collection and multi-result-set handling.

- Added version-based applicability handling for selected informational checks.

### Report Changes

- Updated the HTML report generation flow.

- Improved report table layout.

### Operational Changes

- Added early log file initialization when logging is enabled.
  Startup, validation, relaunch, and SQL execution messages can now be captured in the run log.

- Added redaction protections for credentials and sensitive header values.

- Improved SQL login handling.
  SQL authentication uses `SqlCredential` and `SecureString` instead of embedding SQL passwords into connection strings.

### Acknowledgements

Thanks to Danny de Haan for the suggestion that led to the alternate Windows credential execution option.

### Upgrade Notes

- Replace the previous package with `Get-SqlSafe.ps1`.
- Remove the old `SqlSafe.sql` file if it exists in a local working folder.
- No `SqlServer` PowerShell module installation is required for SQL execution.
- Test the script against a non-production SQL Server before broad use.

### Compatibility Notes

- Windows PowerShell 5.1 remains the expected runtime.
- SQL Server 2012 or newer is expected.
- The tool still writes local HTML reports to a `Results` subfolder.
- The generated reports may contain sensitive environment information and should be handled accordingly.
- The Community Edition remains a high-level indicator assessment and does not replace a full security audit.
