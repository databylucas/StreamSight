# StreamSight

Offline IT general controls screening for access reviewers. Python 3.9+, standard library only. This early version analyzes a single access snapshot. It makes no network requests.

## Try it

Save this synthetic example as sample.csv in UTF-8.

```csv
user,system,role,enabled,employment,approval
u01,ERP,vendor_create,yes,active,T1
u01,ERP,payment_release,yes,active,T2
u02,ERP,admin,yes,terminated,
u03,ERP,dba,no,terminated,
```

```sh
python streamsight.py sample.csv > report.json
python -m unittest -v
```

Expect four findings across four records. Records 1 and 2 form one segregation of duties conflict. Record 3 triggers three checks. Disabled record 4 is counted but excluded from screening.

## Data contract

Use the exact header above, one assignment per row. Map source roles to canonical names before running. Values are trimmed and case-sensitive. Use yes/no for enabled and active/terminated for employment. Use stable pseudonymous IDs. Empty populations, invalid statuses and inconsistent column counts fail with exit code 2. Check exit status before using redirected output.

| Check | Trigger on enabled access |
| --- | --- |
| Privileged review | admin, root or dba |
| Offboarding | terminated employment |
| Evidence gap | Empty approval reference |
| Segregation of duties | vendor_create with payment_release, or developer with deployer, for the same user and system |

## Reviewing results

JSON includes the input SHA-256 digest, record count and one-based data record references excluding the header. Reconcile counts to the source export and inspect actual tickets, dates and compensating controls. A reference alone cannot establish approval validity. Other role names skip role-specific checks. This tool cannot establish population completeness or issue an audit opinion.

Keep real exports and reports in approved local storage. Use only synthetic data in issues and pull requests. Include a regression test for each new rule.
