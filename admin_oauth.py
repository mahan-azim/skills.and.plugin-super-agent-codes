"""Narrow OAuth 2.1 authorization-code + PKCE adapter for the existing verified Google admin."""
import base64, hashlib, hmac, os, re, secrets, time
from urllib.parse import parse_qs, urlencode, unquote_plus
from fastapi import Request, HTTPException, Header
from fastapi.responses import JSONResponse, RedirectResponse
from pydantic import BaseModel, Field

ISSUER="https://superagent-skills-api.up.railway.app"
RESOURCE=ISSUER+"/mcp/admin"
METADATA=ISSUER+"/.well-known/oauth-protected-resource/mcp/admin"
CLIENT="superagent-admin-chatgpt"
CALLBACK="https://chatgpt.com/connector_platform_oauth_redirect"
ACCOUNT="https://super-agent-2027.up.railway.app/oauth/admin"
SCOPE="review:manage"
HEADERS={"Cache-Control":"no-store","Pragma":"no-cache","Referrer-Policy":"no-referrer"}
PKCE=re.compile(r"[A-Za-z0-9_-]{43}\Z")
VERIFIER=re.compile(r"[A-Za-z0-9._~-]{43,128}\Z")

def oauth_enabled(): return os.getenv('ADMIN_OAUTH_ENABLED','').lower()=='true'

# Configuring a separate digest switches this registered client to confidential Basic auth.
# An invalid nonempty digest must never silently downgrade to a public client.
CLIENT_SECRET_VARIABLE="ADMIN_OAUTH_CLIENT_SECRET_SHA512"

def client_secret_digest(): return os.getenv(CLIENT_SECRET_VARIABLE, "").strip()

def client_auth_methods(): return ["client_secret_basic"] if client_secret_digest() else ["none"]

def authenticate_client(request,data):
    stored=client_secret_digest()
    auth=request.headers.getlist("authorization")
    if not stored:
        return not auth and "client_secret" not in data and data.get("client_id")==CLIENT
    if not re.fullmatch(r"[0-9a-fA-F]{128}",stored) or len(auth)!=1 or "client_secret" in data or data.get("client_id",CLIENT)!=CLIENT:
        return False
    try:
        scheme,encoded=auth[0].split(" ",1)
        if scheme.lower()!="basic" or len(encoded)>2048: return False
        username,secret=base64.b64decode(encoded,validate=True).decode("ascii").split(":",1)
        if unquote_plus(username)!=CLIENT: return False
        # RFC 6749 encodes form components before Basic; tolerate a raw ASCII
        # secret too, without accepting any value that does not match the digest.
        values={secret,unquote_plus(secret)}
        return any(len(v)==512 and all(33<=ord(c)<=126 for c in v) and hmac.compare_digest(hashlib.sha512(v.encode("ascii")).hexdigest(),stored.lower()) for v in values)
    except (ValueError,UnicodeError): return False

def invalid_client():
    headers={**HEADERS,"WWW-Authenticate":'Basic realm="superagent-admin"'} if client_secret_digest() else HEADERS
    return JSONResponse({"error":"invalid_client"},status_code=401,headers=headers)

def digest(value): return hashlib.sha256(value.encode("ascii")).hexdigest()
def opaque(prefix): return prefix+secrets.token_urlsafe(32)
def challenge(verifier): return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode()

def oauth_schema(sql):
    sql("CREATE TABLE IF NOT EXISTS admin_oauth_requests (ticket_hash TEXT PRIMARY KEY, client_id TEXT NOT NULL, redirect_uri TEXT NOT NULL, state TEXT NOT NULL, challenge TEXT NOT NULL, resource TEXT NOT NULL, scope TEXT NOT NULL, expires BIGINT NOT NULL)")
    sql("CREATE TABLE IF NOT EXISTS admin_oauth_codes (code_hash TEXT PRIMARY KEY, actor_subject TEXT NOT NULL, verified_email TEXT NOT NULL, client_id TEXT NOT NULL, redirect_uri TEXT NOT NULL, challenge TEXT NOT NULL, resource TEXT NOT NULL, scope TEXT NOT NULL, expires BIGINT NOT NULL)")
    sql("CREATE TABLE IF NOT EXISTS admin_oauth_access (token_hash TEXT PRIMARY KEY, family TEXT NOT NULL, actor_subject TEXT NOT NULL, verified_email TEXT NOT NULL, client_id TEXT NOT NULL, resource TEXT NOT NULL, scope TEXT NOT NULL, expires BIGINT NOT NULL)")
    sql("CREATE TABLE IF NOT EXISTS admin_oauth_refresh (token_hash TEXT PRIMARY KEY, family TEXT NOT NULL, actor_subject TEXT NOT NULL, verified_email TEXT NOT NULL, client_id TEXT NOT NULL, resource TEXT NOT NULL, scope TEXT NOT NULL, expires BIGINT NOT NULL, used INTEGER NOT NULL DEFAULT 0)")
    sql("CREATE INDEX IF NOT EXISTS admin_oauth_access_family ON admin_oauth_access(family)")
    sql("CREATE INDEX IF NOT EXISTS admin_oauth_refresh_family ON admin_oauth_refresh(family)")

def respond_error(error,status=400):
    return JSONResponse({"error":error},status_code=status,headers=HEADERS)
def callback(state,**params): return CALLBACK+"?"+urlencode({"state":state,"iss":ISSUER,**params})

async def read_form(request):
    if request.headers.get("content-type","").split(";")[0]!="application/x-www-form-urlencoded": raise ValueError()
    chunks=[];size=0
    async for b in request.stream():
        size+=len(b)
        if size>16384: raise ValueError()
        chunks.append(b)
    data=parse_qs(b"".join(chunks).decode("utf-8"),strict_parsing=True,max_num_fields=16,keep_blank_values=True)
    if any(len(v)!=1 for v in data.values()): raise ValueError()
    return {k:v[0] for k,v in data.items()}

def actor_from_access(service,token,expected_email):
    if not oauth_enabled(): raise HTTPException(401,"OAuth disabled")
    if not re.fullmatch(r"sao_[A-Za-z0-9_-]{43}",token): raise HTTPException(401,"Invalid OAuth token")
    with service.tx("auth") as sql:
        row=sql("SELECT actor_subject,verified_email,client_id,resource,scope,expires FROM admin_oauth_access WHERE token_hash=?",(digest(token),)).fetchone()
    if not row or row["expires"]<=int(time.time()) or row["verified_email"]!=expected_email or row["client_id"]!=CLIENT or row["resource"]!=RESOURCE or row["scope"]!=SCOPE:
        raise HTTPException(401,"Invalid OAuth token")
    return {"subject":row["actor_subject"],"email":expected_email}

def install_oauth(app,service,admin,configured_email):
    @app.get("/.well-known/oauth-protected-resource")
    @app.get("/.well-known/oauth-protected-resource/mcp/admin")
    def protected_resource():
        return {"resource":RESOURCE,"authorization_servers":[ISSUER],"scopes_supported":[SCOPE],"bearer_methods_supported":["header"]}
    @app.get("/.well-known/oauth-authorization-server")
    def authorization_metadata():
        return {"issuer":ISSUER,"authorization_endpoint":ISSUER+"/oauth/authorize","token_endpoint":ISSUER+"/oauth/token","revocation_endpoint":ISSUER+"/oauth/revoke","authorization_response_iss_parameter_supported":True,"response_types_supported":["code"],"response_modes_supported":["query"],"grant_types_supported":["authorization_code","refresh_token"],"code_challenge_methods_supported":["S256"],"token_endpoint_auth_methods_supported":client_auth_methods(),"revocation_endpoint_auth_methods_supported":client_auth_methods(),"scopes_supported":[SCOPE]}
    @app.get("/oauth/authorize")
    def authorize(request:Request):
        q=request.query_params
        client=q.get("client_id","");redirect=q.get("redirect_uri","")
        if client!=CLIENT or redirect!=CALLBACK: return respond_error("invalid_request")
        state=q.get("state","")
        if not state or len(state)>1024 or any(ord(c)<32 for c in state): return respond_error("invalid_request")
        if any(len(q.getlist(k))!=1 for k in q.keys()): return RedirectResponse(callback(state,error="invalid_request"),303,headers=HEADERS)
        if q.get("response_type")!="code" or q.get("response_mode","query")!="query" or q.get("code_challenge_method")!="S256" or not PKCE.fullmatch(q.get("code_challenge","")) or q.get("resource")!=RESOURCE or q.get("scope",SCOPE)!=SCOPE:
            return RedirectResponse(callback(state,error="invalid_request"),303,headers=HEADERS)
        if not oauth_enabled(): return RedirectResponse(callback(state,error="temporarily_unavailable"),303,headers=HEADERS)
        try: configured_email()
        except HTTPException: return RedirectResponse(callback(state,error="temporarily_unavailable"),303,headers=HEADERS)
        ticket=opaque("st_");now=int(time.time())
        with service.tx("auth",lock=True) as sql:
            sql("DELETE FROM admin_oauth_requests WHERE expires<=?",(now,))
            if sql("SELECT COUNT(*) AS n FROM admin_oauth_requests").fetchone()["n"]>=1000:
                return RedirectResponse(callback(state,error="temporarily_unavailable"),303,headers=HEADERS)
            sql("INSERT INTO admin_oauth_requests(ticket_hash,client_id,redirect_uri,state,challenge,resource,scope,expires) VALUES (?,?,?,?,?,?,?,?)",(digest(ticket),CLIENT,CALLBACK,state,q["code_challenge"],RESOURCE,SCOPE,now+600))
        return RedirectResponse(ACCOUNT+"?"+urlencode({"ticket":ticket}),303,headers=HEADERS)
    class Consent(BaseModel):
        ticket:str=Field(pattern=r"^st_[A-Za-z0-9_-]{43}$")
        allow:bool
    from fastapi import Depends
    @app.post("/v1/admin/oauth/consent")
    def consent(body:Consent,actor=Depends(admin)):
        if not oauth_enabled(): raise HTTPException(503,"OAuth disabled")
        now=int(time.time())
        with service.tx("auth",lock=True) as sql:
            row=sql("SELECT * FROM admin_oauth_requests WHERE ticket_hash=?",(digest(body.ticket),)).fetchone()
            if not row or row["expires"]<=now: raise HTTPException(400,"Authorization request expired")
            sql("DELETE FROM admin_oauth_requests WHERE ticket_hash=?",(digest(body.ticket),))
            if not body.allow: return JSONResponse({"redirect_url":callback(row["state"],error="access_denied")},headers=HEADERS)
            code=opaque("sac_")
            sql("INSERT INTO admin_oauth_codes(code_hash,actor_subject,verified_email,client_id,redirect_uri,challenge,resource,scope,expires) VALUES (?,?,?,?,?,?,?,?,?)",(digest(code),actor["subject"],actor["email"],CLIENT,CALLBACK,row["challenge"],RESOURCE,SCOPE,now+120))
        return JSONResponse({"redirect_url":callback(row["state"],code=code)},headers=HEADERS)
    def create_pair(sql,row,now,family,refresh_expiry):
        access=opaque("sao_");refresh=opaque("sar_")
        base=(family,row["actor_subject"],row["verified_email"],CLIENT,RESOURCE,SCOPE)
        sql("INSERT INTO admin_oauth_access(token_hash,family,actor_subject,verified_email,client_id,resource,scope,expires) VALUES (?,?,?,?,?,?,?,?)",(digest(access),*base,now+3600))
        sql("INSERT INTO admin_oauth_refresh(token_hash,family,actor_subject,verified_email,client_id,resource,scope,expires,used) VALUES (?,?,?,?,?,?,?,?,0)",(digest(refresh),*base,refresh_expiry))
        return {"access_token":access,"token_type":"Bearer","expires_in":3600,"scope":SCOPE,"refresh_token":refresh}
    def revoke_family(sql,family):
        sql("DELETE FROM admin_oauth_access WHERE family=?",(family,))
        sql("DELETE FROM admin_oauth_refresh WHERE family=?",(family,))
    @app.post("/oauth/token")
    async def token(request:Request):
        if not oauth_enabled(): return respond_error("temporarily_unavailable",503)
        try: data=await read_form(request)
        except Exception: return respond_error("invalid_request")
        if not authenticate_client(request,data): return invalid_client()
        if data.get("resource",RESOURCE)!=RESOURCE or data.get("scope",SCOPE)!=SCOPE: return respond_error("invalid_target")
        try: expected=configured_email()
        except HTTPException: return respond_error("temporarily_unavailable",503)
        now=int(time.time());grant=data.get("grant_type")
        with service.tx("auth",lock=True) as sql:
            sql("DELETE FROM admin_oauth_codes WHERE expires<=?",(now,))
            sql("DELETE FROM admin_oauth_access WHERE expires<=?",(now,))
            sql("DELETE FROM admin_oauth_refresh WHERE expires<=?",(now,))
            if grant=="authorization_code":
                code=data.get("code","");verifier=data.get("code_verifier","")
                if not re.fullmatch(r"sac_[A-Za-z0-9_-]{43}",code) or not VERIFIER.fullmatch(verifier) or data.get("redirect_uri")!=CALLBACK or data.get("resource")!=RESOURCE:
                    return respond_error("invalid_grant")
                row=sql("SELECT * FROM admin_oauth_codes WHERE code_hash=?",(digest(code),)).fetchone()
                if not row or row["expires"]<=now or row["client_id"]!=CLIENT or row["redirect_uri"]!=CALLBACK or row["resource"]!=RESOURCE or row["scope"]!=SCOPE or row["verified_email"]!=expected or not hmac.compare_digest(challenge(verifier),row["challenge"]):
                    return respond_error("invalid_grant")
                sql("DELETE FROM admin_oauth_codes WHERE code_hash=?",(digest(code),))
                result=create_pair(sql,row,now,opaque("fam_"),now+30*86400)
            elif grant=="refresh_token":
                refresh=data.get("refresh_token","")
                if not re.fullmatch(r"sar_[A-Za-z0-9_-]{43}",refresh): return respond_error("invalid_grant")
                row=sql("SELECT * FROM admin_oauth_refresh WHERE token_hash=?",(digest(refresh),)).fetchone()
                if not row or row["expires"]<=now or row["verified_email"]!=expected or row["client_id"]!=CLIENT or row["resource"]!=RESOURCE or row["scope"]!=SCOPE: return respond_error("invalid_grant")
                if row["used"]:
                    revoke_family(sql,row["family"])
                    return respond_error("invalid_grant")
                sql("UPDATE admin_oauth_refresh SET used=1 WHERE token_hash=?",(digest(refresh),))
                sql("DELETE FROM admin_oauth_access WHERE family=?",(row["family"],))
                result=create_pair(sql,row,now,row["family"],row["expires"])
            else: return respond_error("unsupported_grant_type")
        return JSONResponse(result,headers=HEADERS)
    @app.post("/oauth/revoke")
    async def revoke(request:Request):
        try: data=await read_form(request)
        except Exception: return respond_error("invalid_request")
        if not authenticate_client(request,data): return invalid_client()
        value=data.get("token","")
        if re.fullmatch(r"sa[or]_[A-Za-z0-9_-]{43}",value):
            table="admin_oauth_access" if value.startswith("sao_") else "admin_oauth_refresh"
            with service.tx("auth",lock=True) as sql:
                row=sql("SELECT family FROM "+table+" WHERE token_hash=?",(digest(value),)).fetchone()
                if row: revoke_family(sql,row["family"])
        return JSONResponse({},headers=HEADERS)
    @app.post("/v1/admin/oauth/revoke")
    def revoke_all(confirm:bool=False,actor=Depends(admin)):
        if not confirm: raise HTTPException(400,"Confirmation required")
        with service.tx("auth",lock=True) as sql:
            sql("DELETE FROM admin_oauth_access WHERE actor_subject=?",(actor["subject"],))
            sql("DELETE FROM admin_oauth_refresh WHERE actor_subject=?",(actor["subject"],))
            sql("DELETE FROM admin_oauth_codes WHERE actor_subject=?",(actor["subject"],))
        return {"revoked":True}
