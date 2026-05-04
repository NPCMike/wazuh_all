# Security Incident Report — RUN-005 (LLM)

1. **Executive Summary**  
A critical security incident occurred on an EdgeX Foundry host, where an attacker gained SSH access via brute force, exploited Docker permissions, and potentially exfiltrated data or disrupted services. The lack of container logs and SSH access configuration complicated the investigation, but the attack path aligns with known OT threat patterns.

2. **Attack Chain**  
- **21:06:36**: Docker health checks initiated, possibly indicating container activity.  
- **21:08:28**: Successful SSH login from 192.168.68.132, suggesting brute force success.  
- **21:08:36 onward**: Multiple Docker exec commands executed, likely attempting to access or manipulate EdgeX containers.

3. **EdgeX Impact**  
The attacker may have accessed EdgeX services running in containers, potentially exfiltrating OT data or disrupting core services like `core-data` and `core-metadata`. The ability to pivot to root within containers poses a significant risk to operational integrity.

4. **EMB3D Classification**  
- **EMB3D-NET-002**: Valid Credential Abuse After Brute Force (TID: 100201)  
- **EMB3D-NET-001**: Unauthorized Access to OT Host (MID: 100101)

5. **Detection Gaps**  
- Rule 100201 (post-brute-force login alert) did not trigger, missing the credential abuse.  
- No container logs were available, hindering visibility into container-level activities.  
- SSH brute force detection rules were not triggered, indicating possible misconfiguration or evasion.

6. **Top 3 Mitigations**  
- Enable multi-factor authentication for SSH to prevent credential reuse.  
- Restrict Docker access to a dedicated user with minimal privileges to limit container escalation.  
- Implement strict session timeouts and enable audit logging for all SSH and Docker activities.

7. **Confidence**: 8/10