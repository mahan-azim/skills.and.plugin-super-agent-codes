import tempfile,unittest,hashlib
from pathlib import Path
from unittest.mock import patch
from fastapi.testclient import TestClient
import app as service

class GatewayTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.dev={k:str(Path(self.temp.name)/(k+".db")) for k in ("auth","skills","plugins")}
        self.patch=patch.multiple(service,DEV=self.dev,DB={"auth":"","skills":"","plugins":""},ACCOUNTS=[],API_ACCESS_KEY="A"*1024,CFG={});self.patch.start()
        service.init()
        with service.tx("auth") as sql:
            for i in ("A","B"):sql("INSERT INTO users(id,google_subject) VALUES (?,?)",(i,"synthetic-"+i))
        self.actor="A";service.app.dependency_overrides[service.user]=lambda:self.actor
        self.client=TestClient(service.app,headers={"X-SuperAgent-API-Key":"A"*1024})
    def tearDown(self):
        service.app.dependency_overrides.clear();self.client.close();self.patch.stop();self.temp.cleanup()
    def new_key(self,username):
        self.assertEqual(self.client.put("/v1/me/username",params={"username":username}).status_code,200)
        res=self.client.post("/v1/me/api-key");self.assertEqual(res.status_code,200);self.assertEqual(res.headers["cache-control"],"no-store")
        return res.json()["api_key"]
    def auth(self,key):return {"Authorization":"Bearer "+key}
    def test_scoped_key_rotation_and_hash(self):
        a=self.new_key("alpha"); self.assertRegex(a,r"^sa_[A-Za-z0-9_-]{43}$")
        self.assertEqual(self.client.post("/v1/me/api-key").status_code,409)
        self.actor="B"; b=self.new_key("beta")
        self.assertEqual(self.client.get("/v1/users/alpha/connect",headers=self.auth(b)).status_code,401)
        self.assertEqual(self.client.get("/v1/users/alpha/connect").status_code,401)
        self.assertEqual(self.client.get("/v1/users/alpha/connect",headers=self.auth(a)).status_code,200)
        self.actor="A"; c=self.client.post("/v1/me/api-key?rotate=true&confirm=true").json()["api_key"]
        self.assertNotEqual(a,c);self.assertEqual(self.client.get("/v1/users/alpha/connect",headers=self.auth(a)).status_code,401)
        with service.tx("auth") as sql:
            row=sql("SELECT key_digest FROM user_api_keys WHERE user_id=?",("A",)).fetchone();self.assertEqual(row["key_digest"],hashlib.sha256(c.encode()).hexdigest());self.assertNotEqual(row["key_digest"],c)
            self.assertEqual(sql("SELECT COUNT(*) AS n FROM user_api_keys WHERE user_id=?",("A",)).fetchone()["n"],1)
        self.assertEqual(self.client.delete("/v1/me/api-key?confirm=true").status_code,200)
        self.assertEqual(self.client.get("/v1/users/alpha/connect",headers=self.auth(c)).status_code,401)
    def test_plugin_metadata_isolation(self):
        a=self.new_key("alpha");self.actor="B";b=self.new_key("beta")
        data={"name":"Demo MCP","connection_type":"mcp","public_endpoint":"https://example.org/mcp","version":"1"}
        self.assertEqual(self.client.post("/v1/users/alpha/plugins",json=data,headers=self.auth(b)).status_code,401)
        r=self.client.post("/v1/users/alpha/plugins",json=data,headers=self.auth(a));self.assertEqual(r.status_code,200);pid=r.json()["id"]
        self.assertEqual(self.client.get("/v1/users/beta/plugins",headers=self.auth(b)).json(),[])
        self.assertEqual(self.client.get("/v1/users/alpha/plugins",headers=self.auth(a)).json()[0]["id"],pid)
        self.assertEqual(self.client.post("/v1/plugins/"+pid+"/visibility?public=true&confirm=true").status_code,404)
        self.actor="A";self.assertEqual(self.client.post("/v1/plugins/"+pid+"/visibility?public=true").status_code,400)
        self.assertEqual(self.client.post("/v1/plugins/"+pid+"/visibility?public=true&confirm=true").status_code,200)
        import os
        with patch.dict(os.environ,{"SKILLS-AND-PLUGINS-ADMIN-EMAIL":"admin@example.com"}),patch.object(service,"google_identity",return_value={"sub":"verified-admin","email":"admin@example.com","email_verified":True}):
            item=self.client.get("/v1/admin/queue?kind=plugin").json()["submissions"][0]
            self.assertEqual(self.client.post("/v1/admin/decision/plugin/"+pid,json={"decision":"approve","expected_version":str(item["version"]),"expected_hash":item["sha256"],"reason":"Synthetic approval","confirm":True}).status_code,200)
        self.actor="B";self.assertEqual(self.client.put("/v1/plugins/"+pid+"/installation").status_code,400)
        self.assertFalse(self.client.put("/v1/plugins/"+pid+"/installation?confirm=true").json()["execution_authorized"])
        for bad in ["https://example.org/mcp?token=secret","http://example.org","https://127.0.0.1/mcp","https://user:pass@example.org/mcp"]:
            invalid=dict(data,public_endpoint=bad);self.assertEqual(self.client.post("/v1/users/beta/plugins",json=invalid,headers=self.auth(b)).status_code,400)
        self.assertEqual(self.client.post("/v1/users/beta/plugins",json=dict(data,api_key="placeholder"),headers=self.auth(b)).status_code,422)
