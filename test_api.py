import unittest,tempfile,sqlite3,contextlib,os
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
        self.old=(service.DEV,service.ACCOUNTS,service.CFG,service.API_ACCESS_KEY)
        service.API_ACCESS_KEY='A'*1024
        service.DEV={"auth":str(Path(self.temp.name)/"auth.db"),"skills":str(Path(self.temp.name)/"skills.db")}
        service.ACCOUNTS=[Account("RAILWAY",0,"s3","https://example.test","skills","fake","fake","auto","",1000000)]
        service.CFG={}
        with patch.object(service,"s3_client"):
            service.init()
        with service.tx("auth") as sql:
            for uid in ["A","B"]+[f"U{i}" for i in range(30)]:
                sql("INSERT INTO users (id,google_subject) VALUES (?,?)",(uid,"subject-"+uid))
        self.actor="A"
        service.app.dependency_overrides[service.user]=lambda:self.actor
        def fake(account,key,method,data=None):
            if method=="PUT": self.store[key]=data
            else: return self.store[key]
        self.patch=patch.object(service,"backend",side_effect=fake); self.patch.start()
        self.client=TestClient(service.app,headers={'X-SuperAgent-API-Key':'A'*1024})
    def tearDown(self):
        self.patch.stop(); service.app.dependency_overrides.clear()
        service.DEV,service.ACCOUNTS,service.CFG,service.API_ACCESS_KEY=self.old
        self.temp.cleanup()
    def upload(self):
        r=self.client.post("/v1/skills?name=test",content=archive(),headers={"Content-Type":"application/zip"})
        self.assertEqual(r.status_code,200); return r.json()["id"]
    def approve(self,sid):
        with patch.dict(os.environ,{"SKILLS-AND-PLUGINS-ADMIN-EMAIL":"admin@example.com"}),patch.object(service,"google_identity",return_value={"sub":"verified-admin","email":"admin@example.com","email_verified":True}):
            queue=self.client.get("/v1/admin/queue?kind=skill").json()["submissions"]
            item=next(x for x in queue if x["id"]==sid)
            response=self.client.post("/v1/admin/decision/skill/"+sid,json={"decision":"approve","expected_version":str(item["version"]),"expected_hash":item["sha256"],"reason":"Synthetic approval","confirm":True})
            self.assertEqual(response.status_code,200,response.text)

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
        self.assertEqual(self.client.get("/v1/skills/"+sid+"/download").status_code,404)
        self.approve(sid)
        self.assertEqual(self.client.get("/v1/skills/"+sid+"/download").content,archive())
        self.store[next(iter(self.store))]=b"bad"
        self.assertEqual(self.client.get("/v1/skills/"+sid+"/download").status_code,502)
    def test_thirty_installations_one_object(self):
        sid=self.upload()
        self.client.post("/v1/skills/"+sid+"/visibility?public=true&confirm=true")
        self.approve(sid)
        for i in range(30):
            self.actor=f"U{i}"
            self.assertEqual(self.client.put("/v1/skills/"+sid+"/installation").status_code,200)
            self.assertEqual(self.client.put("/v1/skills/"+sid+"/installation").status_code,200)
            self.assertEqual(self.client.get("/v1/skills?tab=installed").json()[0]["id"],sid)
        self.assertEqual(len(self.store),1)
        with service.tx() as sql:
            self.assertEqual(sql("SELECT COUNT(*) AS n FROM skill_access").fetchone()["n"],30)
            self.assertEqual(sql("SELECT COUNT(*) AS n FROM objects").fetchone()["n"],1)
        self.client.delete("/v1/skills/"+sid+"/installation")
        self.assertEqual(self.client.get("/v1/skills?tab=installed").json(),[])
        self.assertEqual(len(self.store),1)
    def test_duplicate_upload_different_owner(self):
        a=self.upload(); self.actor="B"; b=self.upload()
        self.assertNotEqual(a,b); self.assertEqual(len(self.store),1)
        self.assertEqual(self.client.get("/v1/skills/"+a+"/download").status_code,404)
    def test_private_grant_revoke(self):
        sid=self.upload()
        self.assertEqual(self.client.put("/v1/skills/"+sid+"/access/B?allowed=true&confirm=true").status_code,200)
        self.actor="B"; self.assertEqual(self.client.put("/v1/skills/"+sid+"/installation").status_code,200)
        self.actor="A"; self.assertEqual(self.client.put("/v1/skills/"+sid+"/access/B?allowed=false&confirm=true").status_code,200)
        self.actor="B"; self.assertEqual(self.client.get("/v1/skills?tab=installed").json(),[])
        self.assertEqual(self.client.get("/v1/skills/"+sid+"/download").status_code,404)
    def test_two_databases(self):
        with contextlib.closing(sqlite3.connect(service.DEV["auth"])) as c:
            self.assertEqual(set(c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()),{("users",),("user_profiles",),("user_api_keys",),("admin_reviewer_key",),("admin_oauth_requests",),("admin_oauth_codes",),("admin_oauth_access",),("admin_oauth_refresh",)})
        with contextlib.closing(sqlite3.connect(service.DEV["skills"])) as c:
            self.assertNotIn(("users",),c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall())
    def test_invalid_archive(self):
        r=self.client.post("/v1/skills?name=test",content=archive("../SKILL.md"),headers={"Content-Type":"application/zip"})
        self.assertEqual(r.status_code,400); self.assertEqual(self.store,{})
    def test_application_key(self):
        client=TestClient(service.app)
        self.assertEqual(client.get('/v1/connect').status_code,401)
        self.assertEqual(client.get('/v1/connect',headers={'X-SuperAgent-API-Key':'B'*1024}).status_code,401)
        self.assertEqual(self.client.get('/v1/connect').json(),{'connected':True,'user_auth_required':True})
        service.API_ACCESS_KEY=''
        self.assertEqual(self.client.get('/v1/connect').status_code,503)
    def test_fail_closed_auth(self):
        service.app.dependency_overrides.clear()
        self.assertEqual(self.client.get("/v1/skills").status_code,503)
if __name__=="__main__": unittest.main()
