import os,unittest
from unittest.mock import patch
from fastapi.testclient import TestClient
import app as service
from test_api import APITest

class ModerationTests(APITest):
    def test_moderator_can_block_and_ordinary_user_cannot_review(self):
        sid=self.upload()
        self.client.post("/v1/skills/"+sid+"/visibility?public=true&confirm=true")
        with patch.dict(os.environ,{"SKILLS-AND-PLUGINS-ADMIN-EMAIL":"admin@example.com"}),patch.object(service,"google_identity",return_value={"sub":"ordinary","email":"other@example.com","email_verified":True}):
            self.assertEqual(self.client.get("/v1/admin/queue?kind=skill").status_code,403)
        with patch.dict(os.environ,{"SKILLS-AND-PLUGINS-ADMIN-EMAIL":"admin@example.com"}),patch.object(service,"google_identity",return_value={"sub":"admin-sub","email":"admin@example.com","email_verified":True}):
            item=self.client.get("/v1/admin/queue?kind=skill").json()["submissions"][0]
            args={"decision":"block","expected_version":str(item["version"]),"expected_hash":item["sha256"],"reason":"Synthetic block","confirm":False}
            self.assertEqual(self.client.post("/v1/admin/decision/skill/"+sid,json=args).status_code,400)
            args["confirm"]=True;args["expected_hash"]="0"*64
            self.assertEqual(self.client.post("/v1/admin/decision/skill/"+sid,json=args).status_code,409)
            args["expected_hash"]=item["sha256"]
            self.assertEqual(self.client.post("/v1/admin/decision/skill/"+sid,json=args).status_code,200)
            self.assertEqual(self.client.get("/v1/skills/"+sid+"/download").status_code,404)
            self.assertEqual(self.client.post("/v1/skills/"+sid+"/visibility?public=true&confirm=true").status_code,404)
            response=self.client.post("/v1/admin/mcp-key?confirm=true")
            self.assertEqual(response.status_code,200)
            key=response.json()["review_key"]
            self.assertRegex(key,r"^sam_[A-Za-z0-9._~+/-]{86}$")
            import hashlib
            with service.tx("auth") as sql:
                self.assertEqual(sql("SELECT key_digest FROM admin_reviewer_key WHERE slot=1").fetchone()["key_digest"],hashlib.sha512(key.encode()).hexdigest())
            headers={"Authorization":"Bearer "+key,"Accept":"application/json, text/event-stream"}
            self.assertEqual(self.client.post("/mcp/admin",headers=headers,json={"jsonrpc":"2.0","id":1,"method":"tools/list"}).status_code,200)
            self.assertEqual(self.client.post("/v1/admin/mcp-key?confirm=true").status_code,409)
            self.assertEqual(self.client.delete("/v1/admin/mcp-key?confirm=true").status_code,200)
