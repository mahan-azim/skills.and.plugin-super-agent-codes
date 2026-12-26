import unittest,tempfile,os
from pathlib import Path
from unittest.mock import patch
from fastapi.testclient import TestClient
import app as service
from config_store import Account
from test_config import archive
class APITest(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.store={}
        self.old=(service.DEV,service.ACCOUNTS,service.CFG)
        service.DEV=str(Path(self.temp.name)/"test.db")
        service.ACCOUNTS=[Account("RAILWAY",0,"s3","https://example.test","skills","fake","fake","auto","",1000000)]
        service.CFG={}
        service.init()
        with service.tx() as sql:
            sql("INSERT INTO users (id) VALUES (?)",("A",))
            sql("INSERT INTO users (id) VALUES (?)",("B",))
        self.actor="A"
        service.app.dependency_overrides[service.user]=lambda:self.actor
        def fake(account,key,method,data=None):
            if method=="PUT": self.store[key]=data
            else: return self.store[key]
        self.patch=patch.object(service,"backend",side_effect=fake); self.patch.start()
        self.client=TestClient(service.app)
    def tearDown(self):
        self.patch.stop(); service.app.dependency_overrides.clear()
        service.DEV,service.ACCOUNTS,service.CFG=self.old
        self.temp.cleanup()
    def upload(self):
        r=self.client.post("/v1/skills?name=test",content=archive(),headers={"Content-Type":"application/zip"})
        self.assertEqual(r.status_code,200); return r.json()["id"]
    def test_owner_privacy_publish_integrity(self):
        sid=self.upload()
        self.assertEqual(self.client.get("/v1/skills?tab=my-private").json()[0]["id"],sid)
        self.actor="B"
        self.assertEqual(self.client.get("/v1/skills/"+sid+"/download").status_code,404)
        self.assertEqual(self.client.post("/v1/skills/"+sid+"/visibility?public=true&confirm=true").status_code,404)
        self.actor="A"
        self.assertEqual(self.client.post("/v1/skills/"+sid+"/visibility?public=true").status_code,400)
        self.assertEqual(self.client.post("/v1/skills/"+sid+"/visibility?public=true&confirm=true").status_code,200)
        self.actor="B"
        self.assertEqual(self.client.get("/v1/skills/"+sid+"/download").content,archive())
        self.store[next(iter(self.store))]=b"bad"
        self.assertEqual(self.client.get("/v1/skills/"+sid+"/download").status_code,502)
    def test_invalid_archive(self):
        r=self.client.post("/v1/skills?name=test",content=archive("../SKILL.md"),headers={"Content-Type":"application/zip"})
        self.assertEqual(r.status_code,400); self.assertEqual(self.store,{})
    def test_fail_closed_auth(self):
        service.app.dependency_overrides.clear()
        self.assertEqual(self.client.get("/v1/skills").status_code,503)
if __name__=="__main__": unittest.main()
