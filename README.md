# CloudTrail Threat Detector

Finds risky activity in AWS CloudTrail logs, offline and without AWS access.

Python 3 only, no extra packages.

## What it finds

- CloudTrail, GuardDuty or flow logs turned off
- Root logins and console logins without MFA
- New access keys and AdministratorAccess policies
- Admin and database ports opened to the internet
- Bursts of denied API calls and failed logins

## Usage

```bash
python3 cloudtrail_detector.py samples/cloudtrail.json
```

Output with the included sample data:

```
2026-12-28T07:00:00Z  [MEDIUM] T1078.004  console login without MFA
    by arn:aws:iam::111122223333:user/dev1 from 203.0.113.5 (eu-west-1)
2026-12-28T07:03:00Z  [MEDIUM] T1098.001  access key created
    by arn:aws:iam::111122223333:user/dev1 from 203.0.113.5 (eu-west-1)
2026-12-28T07:04:00Z  [HIGH] T1098.003  AdministratorAccess policy attached
    by arn:aws:iam::111122223333:user/dev1 from 203.0.113.5 (eu-west-1)
2026-12-28T07:06:00Z  [HIGH] T1562.007  opened to the internet: 22
    by arn:aws:iam::111122223333:user/dev1 from 203.0.113.5 (eu-west-1)
2026-12-28T07:08:00Z  [CRITICAL] T1562.008  CloudTrail logging stopped
    by arn:aws:iam::111122223333:user/dev1 from 203.0.113.5 (eu-west-1)
5 alert(s)
```

Run the tests with `python3 -m unittest`.

## Good to know

- Accepts one `.json` or `.json.gz` file, or a folder.
- Ingress rules are checked in the `ipPermissions` format only.
- Permission changes can be planned work, so confirm with the account owner.

MITRE ATT&CK: T1562.008, T1078.004, T1098, T1580
