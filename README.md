# Automated User Access Review Tool

## Overview

A PowerShell-based Identity and Access Management (IAM) tool that automates user access reviews by comparing HR employee records against Identity Provider (IdP) account data.

The tool identifies access discrepancies, excessive permissions, and security policy violations, then generates a remediation report for administrator review without automatically modifying user accounts.

## Key Features

- **Orphaned Account Detection:** Identifies active accounts belonging to terminated employees or users without matching HR records.
- **MFA Compliance:** Flags active accounts without multifactor authentication enabled.
- **Stale Account Detection:** Identifies inactive accounts using a configurable inactivity threshold of 90 days by default.
- **Privilege Creep Detection:** Identifies outdated security group memberships based on employee department assignments.
- **Employee Leave Awareness:** Distinguishes employees on approved leave from potentially abandoned accounts.
- **Remediation Reporting:** Assigns severity levels and provides recommended remediation actions for identified risks.

## Technologies Used

PowerShell, CSV, Hash Tables, and Identity Provider Data.

## Technical Skills Demonstrated

- Identity and Access Management (IAM)
- Identity Governance and Administration (IGA)
- User Access Reviews (UAR)
- Role-Based Access Control (RBAC)
- Joiner Mover Leaver (JML) Lifecycle
- MFA Compliance
- Least Privilege Analysis
- PowerShell Scripting and Automation
- Security Auditing and Reporting

## Project Purpose

Developed to strengthen my technical skills in identity governance, access management, and security automation by simulating an enterprise user access review process.

## Sample Data

All employee records, email addresses, and group memberships included in this repository are synthetic and intended exclusively for educational and demonstration purposes.
    access_review_report.csv
  IAM.ps1
