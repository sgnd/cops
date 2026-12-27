## cops blue report

**Gate: FAILED** (secret-found, severity-high)

3 finding(s): 1 critical, 1 high, 1 medium

| Severity | Kind | Rule | Title | Location | Fix |
| --- | --- | --- | --- | --- | --- |
| high | secret | aws-access-key-id | AWS access key committed | config/app.yaml:12 | rotate the key and remove it from the file and the history |
| critical | dependency | osv-GHSA-1234-abcd-5678 | Prototype pollution in lodash | lodash 4.17.0 | upgrade lodash to 4.17.21 |
| medium | iac | iac-open-ingress | <script>alert(1)</script> ingress =cmd\|pipe open to 0.0.0.0/0 | main.tf:3 | restrict the ingress CIDR |
