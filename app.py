import os, uuid, contextlib, sqlite3, logging
from fastapi import FastAPI, Request, Header, HTTPException, Depends
from fastapi.responses import Response
from config_store import load_config, accounts, plan_limits, validate_zip, select_storage, MAX_ZIP
app=FastAPI(title="SuperAgent Skills API",version="0.1.0")
log=logging.getLogger(__name__)
CFG=load_config()
ACCOUNTS=accounts(CFG)
PLANS=plan_limits(CFG)
DB=os.getenv("DATABASE_URL","")
DEV=os.getenv("SKILLS_DEV_SQLITE","")
if not DB and not DEV: log.warning("Database not configured; API will fail closed")

@contextlib.contextmanager
def tx(lock=False):
    if DB:
        import psycopg
        from psycopg.rows import dict_row
        conn=psycopg.connect(DB,row_factory=dict_row)
    elif DEV:
        conn=sqlite3.connect(DEV); conn.row_factory=sqlite3.Row
    else: raise HTTPException(503,"Database is not configured")
    try:
        if lock:
            if DB: conn.execute("SELECT pg_advisory_xact_lock(27012027)")
            else: conn.execute("BEGIN IMMEDIATE")
        yield lambda query,args=(): conn.execute(query.replace("?","%s") if DB else query,args)
        conn.commit()
    except Exception:
        conn.rollback(); raise
    finally: conn.close()

@app.on_event("startup")
def init():
    if not DB and not DEV: return
    with tx() as sql:
        sql("""CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, plan TEXT NOT NULL DEFAULT 'free')""")
        sql("""CREATE TABLE IF NOT EXISTS skills (id TEXT PRIMARY KEY, owner TEXT NOT NULL REFERENCES users(id), name TEXT NOT NULL, visibility TEXT NOT NULL DEFAULT 'private')""")
        sql("""CREATE TABLE IF NOT EXISTS versions (id TEXT PRIMARY KEY, skill_id TEXT NOT NULL REFERENCES skills(id), version INTEGER NOT NULL, provider TEXT NOT NULL, object_key TEXT NOT NULL UNIQUE, size_bytes BIGINT NOT NULL, sha256 TEXT NOT NULL, state TEXT NOT NULL, UNIQUE(skill_id,version))""")
 
def user(authorization: str=Header(default="")):
    client=CFG.get("GOOGLE_CLIENT_ID")
    if not client: raise HTTPException(503,"Google sign-in is not configured")
    if not authorization.startswith("Bearer "): raise HTTPException(401,"Sign in required")
    try:
        from google.oauth2 import id_token
        from google.auth.transport import requests
        ident=id_token.verify_oauth2_token(authorization[7:],requests.Request(),client)
        if ident.get("email_verified") is not True or not ident.get("sub"): raise ValueError()
        uid="google:"+ident["sub"]
    except Exception: raise HTTPException(401,"Invalid Google login")
    with tx() as sql:
        sql("INSERT INTO users (id) VALUES (?) ON CONFLICT(id) DO NOTHING",(uid,))
    return uid

def backend(account,key,method,data=None):
    if account.kind=="node":
        import requests
        response=requests.request(method,account.endpoint+"/objects/"+key,headers={"Authorization":"Bearer "+account.node_token},data=data,timeout=(10,60),allow_redirects=False,stream=method=="GET")
        response.raise_for_status()
        if response.status_code not in (200,201,204): raise RuntimeError("Storage response")
        if method=="GET":
            with response:
                chunks=[]; total=0
                for chunk in response.iter_content(65536):
                    total+=len(chunk)
                    if total>MAX_ZIP: raise RuntimeError("Object too large")
                    chunks.append(chunk)
                return b"".join(chunks)
        return
    import boto3
    from botocore.config import Config
    s3=boto3.client("s3",endpoint_url=account.endpoint,aws_access_key_id=account.access_key,aws_secret_access_key=account.secret_key,region_name=account.region,config=Config(connect_timeout=10,read_timeout=60,retries={"max_attempts":0},s3={"addressing_style":"path"}))
    if method=="PUT":
        s3.put_object(Bucket=account.bucket,Key=key,Body=data,ContentType="application/zip")
    else:
        body=s3.get_object(Bucket=account.bucket,Key=key)["Body"]
        try: return body.read(MAX_ZIP+1)
        finally: body.close()

@app.get("/health")
def health():
    return {"ok":True,"database_configured":bool(DB or DEV),"auth_configured":bool(CFG.get("GOOGLE_CLIENT_ID")),"storage_configured":len(ACCOUNTS)}

@app.get("/v1/plans")
def plans(uid=Depends(user)):
    return [{"id":k,"quota_bytes":v} for k,v in PLANS.items()]

@app.get("/v1/skills")
def list_skills(tab:str="public",uid=Depends(user)):
    # Installed is device-local until the desktop sync client is built.
    filters={"public":("s.visibility='public'",()),"my-public":("s.owner=? AND s.visibility='public'",(uid,)),
             "my-private":("s.owner=? AND s.visibility='private'",(uid,))}
    if tab not in filters: raise HTTPException(400,"Unknown tab")
    where,args=filters[tab]
    with tx() as sql:
        rows=sql("SELECT s.id,s.name,s.visibility,v.version,v.size_bytes,v.sha256 FROM skills s JOIN versions v ON v.skill_id=s.id WHERE "+where+
                 " AND v.state='ready' AND v.version=(SELECT MAX(x.version) FROM versions x WHERE x.skill_id=s.id AND x.state='ready') ORDER BY s.name LIMIT 500",args).fetchall()
        return [dict(r) for r in rows]

@app.post("/v1/skills")
async def upload(request:Request,name:str,skill_id:str|None=None,uid=Depends(user)):
    import asyncio
    name=name.strip()
    if not name or len(name)>100: raise HTTPException(400,"Invalid skill name")
    if request.headers.get("content-type","").split(";")[0] not in ("application/zip","application/octet-stream"):
        raise HTTPException(415,"Expected a ZIP body")
    chunks=[]; total=0
    async for chunk in request.stream():
        total+=len(chunk)
        if total>MAX_ZIP: raise HTTPException(413,"ZIP size limit")
        chunks.append(chunk)
    data=b"".join(chunks)
    try: digest=await asyncio.to_thread(validate_zip,data)
    except ValueError as err: raise HTTPException(400,str(err))
    return await asyncio.to_thread(store_version,uid,name,data,digest,skill_id)

def store_version(uid,name,data,digest,skill_id):
    size=len(data)
    vid=str(uuid.uuid4()); key="skills/"+vid+".zip"
    with tx(lock=True) as sql:
        plan=sql("SELECT plan FROM users WHERE id=?",(uid,)).fetchone()["plan"]
        quota=PLANS.get(plan,0)
        used=sql("SELECT COALESCE(SUM(v.size_bytes),0) AS n FROM versions v JOIN skills s ON s.id=v.skill_id WHERE s.owner=?",(uid,)).fetchone()["n"]
        if size+used>quota: raise HTTPException(413,"User quota exceeded")
        rows=sql("SELECT provider,COALESCE(SUM(size_bytes),0) AS n FROM versions GROUP BY provider").fetchall()
        account=select_storage(ACCOUNTS,{r["provider"]:r["n"] for r in rows},size)
        if account is None: raise HTTPException(503,"No storage capacity configured")
        if skill_id:
            skill=sql("SELECT owner,visibility FROM skills WHERE id=?",(skill_id,)).fetchone()
            if not skill or skill["owner"]!=uid: raise HTTPException(404,"Skill not found")
            # Publishing applies to a reviewed version, not future unreviewed content.
            sql("UPDATE skills SET visibility='private',name=? WHERE id=?",(name,skill_id))
        else:
            skill_id=str(uuid.uuid4())
            sql("INSERT INTO skills(id,owner,name) VALUES (?,?,?)",(skill_id,uid,name))
        version=sql("SELECT COALESCE(MAX(version),0) AS n FROM versions WHERE skill_id=?",(skill_id,)).fetchone()["n"]+1
        sql("INSERT INTO versions(id,skill_id,version,provider,object_key,size_bytes,sha256,state) VALUES (?,?,?,?,?,?,?,?)",(vid,skill_id,version,account.id,key,size,digest,"pending"))
    try: backend(account,key,"PUT",data)
    except Exception:
        # Keep reservation; unknown upstream outcome must be reconciled, never blindly retried.
        log.warning("Upload requires reconciliation: %s",vid)
        raise HTTPException(503,"Upload outcome uncertain; contact administrator before retry")
    with tx() as sql: sql("UPDATE versions SET state='ready' WHERE id=?",(vid,))
    return {"id":skill_id,"version":version,"sha256":digest,"visibility":"private"}

@app.post("/v1/skills/{skill_id}/visibility")
def visibility(skill_id:str,public:bool=False,confirm:bool=False,uid=Depends(user)):
    if public and not confirm: raise HTTPException(400,"Explicit publish confirmation required")
    with tx(lock=True) as sql:
        row=sql("SELECT owner FROM skills WHERE id=?",(skill_id,)).fetchone()
        if not row or row["owner"]!=uid: raise HTTPException(404,"Skill not found")
        if public and sql("SELECT COUNT(*) AS n FROM versions WHERE skill_id=? AND state <> 'ready'",(skill_id,)).fetchone()["n"]:
            raise HTTPException(409,"Pending upload must be resolved first")
        value="public" if public else "private"
        sql("UPDATE skills SET visibility=? WHERE id=?",(value,skill_id))
    return {"visibility":value}

@app.get("/v1/skills/{skill_id}/download")
def download(skill_id:str,uid=Depends(user)):
    import hashlib
    with tx() as sql:
        row=sql("SELECT s.owner,s.visibility,v.provider,v.object_key,v.size_bytes,v.sha256 FROM skills s JOIN versions v ON v.skill_id=s.id WHERE s.id=? AND v.state='ready' ORDER BY v.version DESC LIMIT 1",(skill_id,)).fetchone()
        if not row or (row["owner"]!=uid and row["visibility"]!="public"): raise HTTPException(404,"Skill not found")
    account=next((x for x in ACCOUNTS if x.id==row["provider"]),None)
    if not account: raise HTTPException(503,"Storage unavailable")
    try: data=backend(account,row["object_key"],"GET")
    except Exception: raise HTTPException(503,"Storage unavailable")
    if len(data)!=row["size_bytes"] or hashlib.sha256(data).hexdigest()!=row["sha256"]: raise HTTPException(502,"Integrity check failed")
    return Response(data,media_type="application/zip",headers={"Content-Disposition":"attachment; filename=skill.zip","Cache-Control":"no-store","X-Content-Type-Options":"nosniff"})
