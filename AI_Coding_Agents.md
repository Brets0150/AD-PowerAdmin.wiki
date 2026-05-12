# AI Coding Agents in AD-PowerAdmin

## Background

AD-PowerAdmin is a long-standing personal project that began well before AI coding tools were capable of producing meaningful code. Over years of development, significant effort has gone into refining PowerShell methodologies, architectural standards, and security-focused design principles that form the foundation of this framework. Those foundations were established deliberately, and any new contribution — however it is produced — must remain consistent with them.

## AI-Assisted Development

Over the past year, AI coding systems, particularly Claude Code, have been integrated into the development workflow across multiple private repositories. Through that experience, structured methodologies have been developed to mitigate the shortcomings of AI-generated code and keep contributions aligned with the project's established architecture and security standards.

The result of that work is the `CLAUDE.md` file in the repository root.

## The CLAUDE.md File

`CLAUDE.md` is a guiding principles document written specifically for AI coding agents. It defines the architectural expectations, coding conventions, module design patterns, and operational intent that all generated code must conform to in order to remain consistent with the AD-PowerAdmin framework.

The file covers:

- Project structure and module architecture
- The self-registration pattern that connects modules to the menu and job systems
- Naming conventions and coding standards
- Documentation requirements (CHANGELOG, wiki, README) that must accompany every change
- The feature justification policy — every audit, automation, and function must be traceable to a known vulnerability, weakness, or operational best practice

## Why This Matters

The architecture and coding standards in this project have been developed with a deliberate focus on clarity, auditability, and security. The code is intentionally written to be transparent so that administrators can clearly understand every action being performed within their Active Directory environment. This is not incidental — changes to Active Directory carry inherent operational and security risk, and code that cannot be clearly understood should not be trusted in that environment.

AI-generated code that does not conform to the project's standards can silently introduce inconsistencies, bypass established safety patterns, or produce output that is difficult to audit. The `CLAUDE.md` file exists to prevent that.

## Guidance for Contributors

If you plan to develop additional modules or extend the framework, read `CLAUDE.md` before you begin — regardless of whether you are using an AI coding agent or writing code manually. It is the authoritative reference for how this project is built and why, and it is the standard against which all contributions are evaluated.
