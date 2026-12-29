import unittest
from streamsight import review

HEADER = b"user,system,role,enabled,employment,approval\n"


class ReviewTests(unittest.TestCase):
    def test_flags(self):
        result = review(HEADER + b"a,erp,admin,yes,terminated,\n")
        self.assertEqual([f["rule"] for f in result["findings"]],
                         ["TERMINATED_ENABLED", "PRIVILEGED_REVIEW",
                          "MISSING_APPROVAL_REFERENCE"])

    def test_scope(self):
        data = (HEADER + b"a,x,developer,yes,active,T1\na,y,deployer,yes,active,T2\n"
                b"a,x,deployer,no,terminated,\nb,x,deployer,yes,active,T3\n")
        self.assertEqual(review(data)["finding_count"], 0)
        self.assertEqual(review(data + b"a,x,deployer,yes,active,T4")["findings"][0]["records"], [1, 5])

    def test_finance(self):
        data = HEADER + b"a,x,vendor_create,yes,active,T1\na,x,payment_release,yes,active,T2"
        self.assertEqual(review(data)["finding_count"], 1)

    def test_invalid(self):
        for data in (b"", HEADER, HEADER + b"x", HEADER + b"a,x,r,true,active,T1"):
            with self.assertRaises(ValueError):
                review(data)


if __name__ == "__main__":
    unittest.main()
