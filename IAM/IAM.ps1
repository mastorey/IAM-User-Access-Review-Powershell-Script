param(
    [string]$HrPath     = ".\data\hr_roster.csv",
    [string]$IdpPath    = ".\data\idp_users.csv",
    [string]$OutputPath = ".\output\access_review_report.csv",
    [int]$StaleDays     = 90
)

# Validate input files exist
if (-not (Test-Path $HrPath))  { throw "HR roster not found at: $HrPath" }
if (-not (Test-Path $IdpPath)) { throw "IdP export not found at: $IdpPath" }

# Load data
$hrRoster = Import-Csv -Path $HrPath
$idpUsers = Import-Csv -Path $IdpPath
$today    = Get-Date
$findings = @()

# Index HR roster by lowercase email for fast lookups
$hrLookup = @{}
foreach ($employee in $hrRoster) {
    $hrLookup[$employee.Email.ToLower()] = $employee
}

# Expected security group mapping per HR department (RBAC baseline)
$deptGroupMap = @{
    "Marketing"   = "SEC-Marketing-Analysts"
    "Finance"     = "SEC-Finance-Users"
    "IT"          = "SEC-IT-Admins"
    "HR"          = "SEC-HR-Users"
    "Sales"       = "SEC-Sales-Users"
    "Engineering" = "SEC-Engineering-Users"
}

foreach ($idpUser in $idpUsers) {
    $emailKey = $idpUser.Email.ToLower()
    $hrUser   = $hrLookup[$emailKey]

    # Flag IdP accounts that do not exist in HR at all
    if (-not $hrUser) {
        $findings += [PSCustomObject]@{
            Email             = $idpUser.Email
            Department        = "Unknown"
            ManagerEmail      = "N/A"
            FindingType       = "Orphaned Account"
            Severity          = "High"
            Details           = "Account exists in IdP but has no matching record in HR roster."
            RecommendedAction = "Verify Ownership or Disable Account"
        }
        continue
    }

    # 1. Orphaned Account Check (Terminated in HR, Active in IdP)
    if ($hrUser.Status -eq "Terminated" -and $idpUser.AccountStatus -eq "Active") {
        $findings += [PSCustomObject]@{
            Email             = $idpUser.Email
            Department        = $hrUser.Department
            ManagerEmail      = $hrUser.ManagerEmail
            FindingType       = "Orphaned Account"
            Severity          = "High"
            Details           = "User is Terminated in HR but still Active in IdP."
            RecommendedAction = "Disable Account & Revoke Active Sessions"
        }
    }

    # 2. MFA Non-Compliance Check (Active account without MFA)
    if ($idpUser.AccountStatus -eq "Active" -and $idpUser.MFAEnabled -eq "False") {
        $findings += [PSCustomObject]@{
            Email             = $idpUser.Email
            Department        = $hrUser.Department
            ManagerEmail      = $hrUser.ManagerEmail
            FindingType       = "MFA Non-Compliance"
            Severity          = "High"
            Details           = "Active account does not have MFA enabled."
            RecommendedAction = "Enforce MFA Enrollment"
        }
    }

    # 3. Stale Account Check (Active account inactive > $StaleDays)
    if ($idpUser.AccountStatus -eq "Active" -and -not [string]::IsNullOrWhiteSpace($idpUser.LastLoginDate)) {
        $lastLogin    = [datetime]$idpUser.LastLoginDate
        $daysInactive = ($today - $lastLogin).Days

        if ($daysInactive -gt $StaleDays) {
            $statusNote = if ($hrUser.Status -eq "OnLeave") { " (Note: HR status is OnLeave)" } else { "" }
            $findings += [PSCustomObject]@{
                Email             = $idpUser.Email
                Department        = $hrUser.Department
                ManagerEmail      = $hrUser.ManagerEmail
                FindingType       = "Stale Account"
                Severity          = "Medium"
                Details           = "Last login was $daysInactive days ago ($($idpUser.LastLoginDate)).$statusNote"
                RecommendedAction = "Review with Manager / Suspend Account"
            }
        }
    }

    # 4. Privilege Creep / Role Mismatch Check
    if ($idpUser.AccountStatus -eq "Active" -and -not [string]::IsNullOrWhiteSpace($idpUser.AssignedGroups)) {
        $expectedGroup = $deptGroupMap[$hrUser.Department]
        $groups        = $idpUser.AssignedGroups -split ";" | ForEach-Object { $_.Trim() }

        foreach ($group in $groups) {
            if ($expectedGroup -and $group -ne $expectedGroup) {
                $findings += [PSCustomObject]@{
                    Email             = $idpUser.Email
                    Department        = $hrUser.Department
                    ManagerEmail      = $hrUser.ManagerEmail
                    FindingType       = "Privilege Creep"
                    Severity          = "Medium"
                    Details           = "Department is $($hrUser.Department) (expected $expectedGroup), but user holds '$group'."
                    RecommendedAction = "Remove Outdated Group Membership"
                }
            }
        }
    }
}

# Export findings to CSV
$findings | Export-Csv -Path $OutputPath -NoTypeInformation