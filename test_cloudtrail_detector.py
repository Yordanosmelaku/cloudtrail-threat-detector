import unittest

import cloudtrail_detector as c


def ev(name, minute=0, kind="IAMUser", **extra):
    return {"eventTime": f"2026-12-28T07:{minute:02d}:00Z", "eventName": name, "awsRegion": "eu-west-1",
            "sourceIPAddress": "203.0.113.5", "userIdentity": {"type": kind, "arn": "arn:aws:iam::111122223333:user/ann"}, **extra}


def ingress(cidr, low, high, protocol="tcp"):
    return ev("AuthorizeSecurityGroupIngress", requestParameters={"ipPermissions": {"items": [
        {"ipProtocol": protocol, "fromPort": low, "toPort": high, "ipRanges": {"items": [{"cidrIp": cidr}]}}]}})


class Tests(unittest.TestCase):
    def texts(self, *events):
        return [a["text"] for a in c.detect(events)]

    def test_logging_stopped(self):
        self.assertEqual(self.texts(ev("StopLogging")), ["CloudTrail logging stopped"])
        self.assertEqual(self.texts(ev("StopLogging", errorCode="AccessDenied")), [])

    def test_logins(self):
        ok, no_mfa = {"ConsoleLogin": "Success"}, {"MFAUsed": "No"}
        self.assertIn("root", self.texts(ev("ConsoleLogin", kind="Root", responseElements=ok))[0])
        self.assertIn("without MFA", self.texts(ev("ConsoleLogin", responseElements=ok, additionalEventData=no_mfa))[0])
        self.assertEqual(self.texts(ev("ConsoleLogin", kind="AssumedRole", responseElements=ok, additionalEventData=no_mfa)), [])

    def test_security_groups(self):
        self.assertEqual(self.texts(ingress("0.0.0.0/0", 22, 22)), ["opened to the internet: 22"])
        self.assertEqual(self.texts(ingress("0.0.0.0/0", None, None, "-1")), ["opened to the internet: all ports"])
        self.assertEqual(self.texts(ingress("0.0.0.0/0", 443, 443), ingress("10.0.0.0/8", 22, 22)), [])

    def test_bursts(self):
        denied = [ev("ListUsers", i // 2, errorCode="AccessDenied") for i in range(12)]
        self.assertIn("denied API calls", self.texts(*denied)[0])
        slow = [ev("ListUsers", i * 5, errorCode="AccessDenied") for i in range(12)]
        self.assertEqual(self.texts(*slow), [])

    def test_admin_policy(self):
        self.assertEqual(len(self.texts(ev("AttachUserPolicy", requestParameters={"policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}))), 1)
        self.assertEqual(self.texts(ev("AttachUserPolicy", requestParameters={"policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"})), [])


if __name__ == "__main__":
    unittest.main()
