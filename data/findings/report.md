# IAM Risk Analyzer Report
Total findings: **1**
## F-0001 | Medium | Score 55
**Summary:** User:Dummy123 can assume Role:LabAssumableRole which grants broad permissions via arn:aws:iam::433038877288:policy/LabS3WidePolicy
### Attack Path
- User: `User:Dummy123`
- Assumes Role: `Role:LabAssumableRole`
- Policy: `arn:aws:iam::433038877288:policy/LabS3WidePolicy`

### Signals
- star_action: `False`
- star_resource: `True`
- s3_wild: `True`
- iam_sensitive: `False`
- kms_sensitive: `False`
- high_risk_actions: `[]`

### Recommendations
- Restrict the role trust policy to the minimum required principals and add conditions where possible.
- Reduce policy scope using least privilege (limit actions and resources, avoid wildcards).
- If broad access is required, add compensating controls: logging, alerts, and permission boundaries.

---
