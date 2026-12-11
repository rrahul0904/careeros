import tempfile, unittest
from pathlib import Path
from core import Vault, discover, classify
from app import make_server

class CareerOSTests(unittest.TestCase):
    def test_persistence_and_wrong_password(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"vault"
            v=Vault(path,"long test password")
            j,created=v.add({"title":"Unique secret title","company":"Example","url":"https://example.com/jobs/1"})
            self.assertTrue(created)
            self.assertFalse(v.add({"title":"Duplicate","company":"Example","url":j["url"]})[1])
            v.update(j["id"],{"stage":"Interview","notes":"Unique private note"})
            self.assertEqual(v.message(j["id"],"Interview invitation","Schedule an interview"),"Interview")
            self.assertEqual(len(v.get(j["id"])["history"]),2)
            v.close()
            self.assertNotIn(b"Unique private note",path.read_bytes())
            self.assertNotIn(b"Unique secret title",path.read_bytes())
            with self.assertRaises(ValueError): Vault(path,"wrong long password")
            v=Vault(path,"long test password")
            self.assertEqual(v.get(j["id"])["stage"],"Interview")
            self.assertIn("Unique secret title",v.csv_export())
            v.close()
    def test_provider_normalization(self):
        rows={"jobs":[{"id":123,"title":"Data Engineer","absolute_url":"https://example.com/jobs/1","location":{"name":"Boston"},"content":"<p>SQL</p>"}]}
        result=discover("greenhouse","example","Example","Data",fetch=lambda url:rows)
        self.assertEqual(result[0]["external_id"],"greenhouse:example:123")
        self.assertEqual(result[0]["description"],"SQL")
        lever=[{"id":"abc","text":"Engineer","hostedUrl":"https://example.com/2","categories":{"location":"Remote"},"descriptionPlain":"Python"}]
        self.assertEqual(discover("lever","example","Example",fetch=lambda url:lever)[0]["location"],"Remote")
        with self.assertRaises(ValueError): discover("lever","https://localhost","Example")
    def test_review_only(self):
        self.assertEqual(classify("Unfortunately we selected other candidates"),"Closed")
        self.assertEqual(classify("Please confirm schedule an interview"),"Review manually")
        self.assertEqual(classify("Hello"),"Review manually")
    def test_loopback_binding(self):
        with tempfile.TemporaryDirectory() as d:
            v=Vault(Path(d)/"vault","long test password")
            s,url=make_server(v,0)
            self.assertEqual(s.server_address[0],"127.0.0.1")
            self.assertIn("/unlock/",url)
            s.server_close()
            v.close()
