import os,unittest,base64,hashlib
from urllib.parse import urlparse,parse_qs,quote_plus
from unittest.mock import patch
import app as service
from test_api import APITest
from admin_oauth import ISSUER,RESOURCE,CLIENT,CALLBACK,SCOPE,challenge

class OAuthFlow(APITest):
    def begin(self,verifier):
        p={"client_id":CLIENT,"redirect_uri":CALLBACK,"response_type":"code","state":"test-state","code_challenge":challenge(verifier),"code_challenge_method":"S256","resource":RESOURCE,"scope":SCOPE}
        r=self.client.get("/oauth/authorize",params=p,follow_redirects=False)
        self.assertEqual(r.status_code,303,r.text)
        self.assertEqual(urlparse(r.headers["location"]).hostname,"super-agent-2027.up.railway.app")
        return parse_qs(urlparse(r.headers["location"]).query)["ticket"][0]
    def exchange(self,code,verifier,**kwargs):
        data={"grant_type":"authorization_code","code":code,"code_verifier":verifier,"client_id":CLIENT,"redirect_uri":CALLBACK,"resource":RESOURCE,**kwargs}
        return self.client.post("/oauth/token",data=data)
    def test_oauth_flow_and_replay(self):
        with patch.dict(os.environ,{"SKILLS-AND-PLUGINS-ADMIN-EMAIL":"admin@example.com","ADMIN_OAUTH_ENABLED":"true"}),patch.object(service,"google_identity",return_value={"sub":"admin-sub","email":"admin@example.com","email_verified":True}):
            meta=self.client.get("/.well-known/oauth-authorization-server").json()
            self.assertTrue(meta["authorization_response_iss_parameter_supported"])
            self.assertEqual(self.client.get("/.well-known/oauth-protected-resource/mcp/admin").json()["resource"],RESOURCE)
            self.assertIn("resource_metadata",self.client.get("/mcp/admin").headers["www-authenticate"])
            verifier="x"*43;ticket=self.begin(verifier)
            r=self.client.post("/v1/admin/oauth/consent",json={"ticket":ticket,"allow":True})
            self.assertEqual(r.status_code,200,r.text)
            q=parse_qs(urlparse(r.json()["redirect_url"]).query);code=q["code"][0]
            self.assertEqual(q["iss"],[ISSUER]);self.assertEqual(q["state"],["test-state"])
            self.assertEqual(self.client.post("/v1/admin/oauth/consent",json={"ticket":ticket,"allow":True}).status_code,400)
            self.assertEqual(self.exchange(code,"z"*43).status_code,400)
            self.assertEqual(self.exchange(code,verifier,resource="https://invalid.example").status_code,400)
            t=self.exchange(code,verifier);self.assertEqual(t.status_code,200,t.text);tokens=t.json()
            self.assertEqual(self.exchange(code,verifier).status_code,400)
            hdr={"Authorization":"Bearer "+tokens["access_token"],"Accept":"application/json, text/event-stream"}
            out=self.client.post("/mcp/admin",headers=hdr,json={"jsonrpc":"2.0","id":1,"method":"tools/list"})
            self.assertEqual(out.status_code,200,out.text)
            self.assertEqual(len(out.json()["result"]["tools"]),3)
            refresh={"grant_type":"refresh_token","client_id":CLIENT,"refresh_token":tokens["refresh_token"],"resource":RESOURCE}
            newer=self.client.post("/oauth/token",data=refresh)
            self.assertEqual(newer.status_code,200,newer.text)
            self.assertEqual(self.client.post("/mcp/admin",headers=hdr,json={"jsonrpc":"2.0","id":1,"method":"tools/list"}).status_code,401)
            self.assertEqual(self.client.post("/oauth/token",data=refresh).status_code,400)
            hdr["Authorization"]="Bearer "+newer.json()["access_token"]
            self.assertEqual(self.client.post("/mcp/admin",headers=hdr,json={"jsonrpc":"2.0","id":1,"method":"tools/list"}).status_code,401)
    def test_admin_only_and_deny(self):
        with patch.dict(os.environ,{"SKILLS-AND-PLUGINS-ADMIN-EMAIL":"admin@example.com","ADMIN_OAUTH_ENABLED":"true"}):
            verifier="x"*43;ticket=self.begin(verifier)
            with patch.object(service,"google_identity",return_value={"sub":"other","email":"other@example.com","email_verified":True}):
                self.assertEqual(self.client.post("/v1/admin/oauth/consent",json={"ticket":ticket,"allow":True}).status_code,403)
            with patch.object(service,"google_identity",return_value={"sub":"admin-sub","email":"admin@example.com","email_verified":True}):
                r=self.client.post("/v1/admin/oauth/consent",json={"ticket":ticket,"allow":False})
                self.assertEqual(r.status_code,200);q=parse_qs(urlparse(r.json()["redirect_url"]).query)
                self.assertEqual(q["error"],["access_denied"]);self.assertEqual(q["iss"],[ISSUER])
            r=self.client.get("/oauth/authorize",params={"client_id":CLIENT,"redirect_uri":"https://evil.example","state":"x"},follow_redirects=False)
            self.assertEqual(r.status_code,400);self.assertNotIn("location",r.headers)

    def test_confidential_client_basic_and_pkce(self):
        synthetic=("Aa0-._~+/"*64)[:512]
        key_hash=hashlib.sha512(synthetic.encode("ascii")).hexdigest()
        def basic(secret):
            value=quote_plus(CLIENT)+":"+quote_plus(secret)
            return {"Authorization":"Basic "+base64.b64encode(value.encode("ascii")).decode("ascii")}
        with patch.dict(os.environ,{"SKILLS-AND-PLUGINS-ADMIN-EMAIL":"admin@example.com","ADMIN_OAUTH_ENABLED":"true","ADMIN_OAUTH_CLIENT_SECRET_SHA512":key_hash}),patch.object(service,"google_identity",return_value={"sub":"admin-sub","email":"admin@example.com","email_verified":True}):
            meta=self.client.get("/.well-known/oauth-authorization-server").json()
            self.assertEqual(meta["token_endpoint_auth_methods_supported"],["client_secret_basic"])
            verifier="x"*43; ticket=self.begin(verifier)
            r=self.client.post("/v1/admin/oauth/consent",json={"ticket":ticket,"allow":True})
            self.assertEqual(r.status_code,200)
            code=parse_qs(urlparse(r.json()["redirect_url"]).query)["code"][0]
            data={"grant_type":"authorization_code","code":code,"code_verifier":verifier,"redirect_uri":CALLBACK,"resource":RESOURCE}
            for hdr in ({},basic("X"*512),{"Authorization":"Basic ?"}):
                self.assertEqual(self.client.post("/oauth/token",data=data,headers=hdr).status_code,401)
            self.assertEqual(self.client.post("/oauth/token",data={**data,"client_secret":synthetic},headers=basic(synthetic)).status_code,401)
            self.assertEqual(self.client.post("/oauth/token",data={**data,"code_verifier":"y"*43},headers=basic(synthetic)).status_code,400)
            r=self.client.post("/oauth/token",data=data,headers=basic(synthetic));self.assertEqual(r.status_code,200,r.text)
            t=r.json(); refresh={"grant_type":"refresh_token","refresh_token":t["refresh_token"],"resource":RESOURCE}
            self.assertEqual(self.client.post("/oauth/token",data=refresh).status_code,401)
            newer=self.client.post("/oauth/token",data=refresh,headers=basic(synthetic));self.assertEqual(newer.status_code,200)
            revoke={"token":newer.json()["refresh_token"]}
            self.assertEqual(self.client.post("/oauth/revoke",data=revoke).status_code,401)
            self.assertEqual(self.client.post("/oauth/revoke",data=revoke,headers=basic(synthetic)).status_code,200)
            hdr={"Authorization":"Bearer "+newer.json()["access_token"],"Accept":"application/json, text/event-stream"}
            self.assertEqual(self.client.post("/mcp/admin",headers=hdr,json={"jsonrpc":"2.0","id":1,"method":"tools/list"}).status_code,401)
        with patch.dict(os.environ,{"ADMIN_OAUTH_ENABLED":"true","ADMIN_OAUTH_CLIENT_SECRET_SHA512":"malformed"}):
            self.assertEqual(self.client.post("/oauth/token",data={"client_id":CLIENT,"grant_type":"refresh_token"}).status_code,401)
