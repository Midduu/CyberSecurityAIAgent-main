# NIST Cybersecurity Framework (CSF 2.0) - Control Excerpts

## GOVERN (GV)
GV.RM: Risk management strategy is established and communicated. Organizational risk tolerance is determined.

## IDENTIFY (ID)
ID.AM: Asset Management - Physical devices, software platforms, and applications are inventoried.
ID.RA: Risk Assessment - Vulnerabilities are identified and documented. Threat and vulnerability information is received from information sharing forums.

## PROTECT (PR)
PR.AA: Identity Management, Authentication and Access Control - Access to assets is limited to authorized users, processes, and devices. Multi-factor authentication is required for privileged accounts and remote access.
PR.PS: Platform Security - Configuration management practices are established, including hardening of container images and removal of default/root execution where not required.
PR.DS: Data Security - Secrets, credentials, and API keys are not stored in plaintext or committed to source code; a secrets management solution is used.

## DETECT (DE)
DE.CM: Continuous Monitoring - Networks and network communications are monitored to detect potential cybersecurity events, including anomalous login patterns, brute-force attempts, and unusual outbound data transfers.
DE.AE: Adverse Event Analysis - Event data are analyzed and correlated with threat intelligence to determine attack targets and methods.

## RESPOND (RS)
RS.MA: Incident Management - A documented incident response plan is executed once an incident is declared, including containment, eradication, and communication steps.
RS.AN: Incident Analysis - Analysis is performed to establish what has taken place during an incident and the root cause.

## RECOVER (RC)
RC.RP: Recovery Plan Execution - Recovery processes and procedures are executed and maintained to restore systems affected by cybersecurity incidents.
