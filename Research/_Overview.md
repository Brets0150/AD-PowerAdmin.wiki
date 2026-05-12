# Research

This folder contains AI-generated dossiers built to assist in the development of AD-PowerAdmin tools and methodologies. Each document was produced to research, analyze, and define a specific Active Directory vulnerability, attack vector, or administrative challenge before the corresponding module or feature was built.

The dossiers are intentionally generalized. They are not specific to AD-PowerAdmin's implementation -- they describe the vulnerability or methodology as it exists in Active Directory broadly, so that any administrator can use them as reference material independent of this project.

## Purpose

- Provide a research foundation for each feature built into AD-PowerAdmin
- Document the threat model, attack mechanics, and detection logic behind each audit or automation
- Serve as standalone reference material for AD administrators seeking to understand a vulnerability or remediation approach without needing to read code

## Contents

| Document | Topic |
|---|---|
| [AD Audit Policy Baseline](AD_Audit_Policy_Baseline_Dossier) | Establishing a secure Windows audit policy baseline for Active Directory environments |
| [AS-REP Roasting Audit & Remediation](ASREP_Roasting_Audit_Remediation_Methodology) | Identifying and remediating accounts vulnerable to AS-REP roasting attacks |
| [Empty Password / PasswordNotRequired Remediation](AD_Empty_Password_PasswordNotRequired_Audit_Remediation) | Finding and correcting accounts with empty passwords or the PasswordNotRequired flag set |
| [Exchange AD Permission Escalation](exchange_ad_permission_escalation) | How Exchange installation grants broad AD permissions and the associated escalation risks |
| [GPO Management Methodology](GPO_Management_Methodology) | Best practices and methodology for managing Group Policy Objects securely |
| [Honeytoken Password Spray Detection](AD_Honeytoken_User_Password_Spray_Detection_Methodology) | Using honeytoken accounts to detect password spray and credential stuffing attacks |
| [Hybrid AD / Entra Inactive User Detection](Hybrid_AD_Inactive_User_Detection_Methodology) | Detecting inactive users across hybrid Active Directory and Entra ID environments |
| [Hybrid AD / Entra Inactive User (PowerShell)](Hybrid_AD_Entra_PowerShell_Inactive_User_Methodology) | PowerShell methodology for inactive user detection in hybrid AD and Entra ID |
| [Machine Account Quota Audit](ad_machine_account_quota_audit) | Auditing and restricting the ms-DS-MachineAccountQuota attribute to prevent unauthorized machine joins |
| [NTLMv1 / NTLMv2 Audit & Remediation](AD_NTLMv1_NTLMv2_Audit_Remediation_Dossier) | Identifying and eliminating NTLMv1 and weak NTLMv2 authentication in the environment |
| [SMB Admin Shares Abuse Remediation](SMB_Windows_Admin_Shares_Abuse_Audit_Remediation_Methodology) | Auditing and restricting access to default Windows administrative shares |
| [SMB Signing GPO Dossier](smb_signing_gpo_dossier) | Enforcing SMB signing via Group Policy to prevent relay attacks |
| [SYSVOL Script Abuse Methodology](AD_SYSVOL_Script_Abuse_Merged_Methodology) | Detecting and remediating credential exposure and script abuse within SYSVOL |
