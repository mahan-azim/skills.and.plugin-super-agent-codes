import os,unittest
from unittest.mock import patch
from fastapi.testclient import TestClient
import app as service
from test_api import APITest

class ModerationTests(APITest):
    def test_moderator_can_block_and_ordinary_user_cannot_review(self):
        sid=self.upload()
        self.client.post("/v1/skills/"+sid+"/visibility?public=true&confirm=true")
        with patch.dict(os.environ,{"SKILLS.AND.PLUGINS-ADMIN-EMAIL":"admin@example.com"}),patch.object(service,"google_identity",return_value={"sub":"ordinary","email":"other@example.com","email_verified":True}):
            self.assertEqual(self.client.get("/v1/admin/queue?kind=skill").status_code,403)
        with patch.dict(os.environ,{"SKILLS.AND.PLUGINS-ADMIN-EMAIL":"admin@example.com"}),patch.object(service,"google_identity",return_value={"sub":"admin-sub","email":"admin@example.com","email_verified":True}):
            item=self.client.get("/v1/admin/queue?kind=skill").json()["submissions"][0]
            args={"decision":"block","expected_version":str(item["version"]),"expected_hash":item["sha256"],"reason":"Synthetic block","confirm":False}
            self.assertEqual(self.client.post("/v1/admin/decision/skill/"+sid,json=args).status_code,400)
            args["confirm"]=True;args["expected_hash"]="0"*64
            self.assertEqual(self.client.post("/v1/admin/decision/skill/"+sid,json=args).status_code,409)
            args["expected_hash"]=item["sha256"]
            self.assertEqual(self.client.post("/v1/admin/decision/skill/"+sid,json=args).status_code,200)
            self.assertEqual(self.client.get("/v1/skills/"+sid+"/download").status_code,404)
            self.assertEqual(self.client.post("/v1/skills/"+sid+"/visibility?public=true&confirm=true").status_code,404)
            self.assertEqual(self.client.post("/v1/admin/mcp-key?confirm=true").status_code,404)
            self.assertEqual(self.client.delete("/v1/admin/mcp-key?confirm=true").status_code,404)
            import hashlib
            key="sam_"+"x"*508
            key_hash=hashlib.sha512(key.encode()).hexdigest()
            with patch.dict(os.environ,{"SKILLS-AND-PLUGINS-ADMIN-KEY-SHA512":key_hash}):
                headers={"Authorization":"Bearer "+key,"Accept":"application/json, text/event-stream"}
                self.assertEqual(self.client.post("/mcp/admin",headers=headers,json={"jsonrpc":"2.0","id":1,"method":"tools/list"}).status_code,200)
                headers["Authorization"]="Bearer sam_"+"x"*43
                self.assertEqual(self.client.post("/mcp/admin",headers=headers,json={"jsonrpc":"2.0","id":1,"method":"tools/list"}).status_code,401)
                headers["Authorization"]="Bearer sam_"+"y"*508
                self.assertEqual(self.client.post("/mcp/admin",headers=headers,json={"jsonrpc":"2.0","id":1,"method":"tools/list"}).status_code,401)
