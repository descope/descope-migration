"""Offline checks for the Firebase migration. Run: python -m unittest discover -s tests"""

import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.environ.setdefault("DESCOPE_PROJECT_ID", "P" + "x" * 27)
os.environ.setdefault("DESCOPE_MANAGEMENT_KEY", "test")

with mock.patch("firebase_admin.credentials.Certificate"), mock.patch("firebase_admin.initialize_app"):
    import firebase_migration as fm

from descope import AuthException


class FirebaseCreateUserTest(unittest.TestCase):
    def test_failed_user_logs_id_not_password_hash(self):
        user = {"_data": {"localId": "uid1", "email": "a@x.com", "passwordHash": "SECRETHASH", "salt": "SECRETSALT"}}
        err = AuthException(400, "E1", "rejected")
        with (
            mock.patch.object(fm, "build_user_object_with_passwords"),
            mock.patch.object(fm, "invite_batch", side_effect=err),
            self.assertLogs("migration", level="ERROR") as logs,
        ):
            ok, _, _, reason = fm.create_descope_user(user, {})
        self.assertFalse(ok)
        self.assertTrue(reason.startswith("uid1"))
        out = "\n".join(logs.output)
        self.assertIn("uid1", out)
        self.assertNotIn("SECRET", out)


if __name__ == "__main__":
    unittest.main()
