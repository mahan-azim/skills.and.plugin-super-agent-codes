import os, uuid, contextlib, sqlite3, logging, hashlib, asyncio, time
from fastapi import FastAPI, Request, Header, HTTPException, Depends
from fastapi.responses import Response, JSONResponse
import hmac, re, tempfile, io, zipfile, threading, secrets, ipaddress
from urllib.parse import urlsplit
from pydantic import BaseModel, ConfigDict, Field
from pathlib import Path
from github_assets import fetch_logo, check_reader, AssetUnavailable, AssetMissing, AssetInvalid
from config_store import load_config, accounts, plan_limits, validate_zip, select_storage, MAX_ZIP
app=FastAPI(title="SuperAgent Skills and Plugins API",version="0.3.0")
log=logging.getLogger(__name__)
CFG=load_config()
ACCOUNTS=accounts(CFG)
PLANS=plan_limits(CFG)
SIA_READY={}
STORAGE_READY={}
STORAGE_CHECKED_AT={}
NODE_HEALTH={}
API_ACCESS_KEY=os.getenv('SKILLS_API_KEY','')

def valid_api_key(key):
    return len(key)==1024 and all(33<=ord(c)<=126 for c in key)

@app.middleware('http')
async def require_application_key(request: Request, call_next):
    if request.url.path.startswith('/v1/'):
        if not valid_api_key(API_ACCESS_KEY):
            return JSONResponse({'detail':'Application access is not configured'}, status_code=503)
        supplied=request.headers.get('x-superagent-api-key','')
        if not valid_api_key(supplied) or not hmac.compare_digest(supplied,API_ACCESS_KEY):
            return JSONResponse({'detail':'Application access denied'}, status_code=401)
    return await call_next(request)

@app.get('/v1/connect')
def connect_application():
    return {'connected':True,'user_auth_required':True}
DB={"auth":os.getenv("AUTH_DATABASE_URL",""),"skills":os.getenv("SKILLS_DATABASE_URL",""),"plugins":os.getenv("PLUGINS_DATABASE_URL","")}
DEV={"auth":os.getenv("SKILLS_DEV_AUTH_SQLITE",""),"skills":os.getenv("SKILLS_DEV_CATALOG_SQLITE",""),"plugins":os.getenv("SKILLS_DEV_PLUGINS_SQLITE","")}

@contextlib.contextmanager
def tx(kind="skills",lock=False):
    dsn=DB.get(kind,"")
    if dsn:
        import psycopg
        from psycopg.rows import dict_row
        conn=psycopg.connect(dsn,row_factory=dict_row)
    elif DEV.get(kind):
        conn=sqlite3.connect(DEV[kind]); conn.row_factory=sqlite3.Row
    else: raise HTTPException(503,"Database is not configured")
    try:
        if lock:
            if dsn: conn.execute("SELECT pg_advisory_xact_lock(27012027)")
            else: conn.execute("BEGIN IMMEDIATE")
        yield lambda query,args=(): conn.execute(query.replace("?","%s") if dsn else query,args)
        conn.commit()
    except Exception:
        conn.rollback(); raise
    finally: conn.close()

@app.on_event("startup")
def init():
    if not all(DB.get(k) or DEV.get(k) for k in ("auth","skills")): return
    if (DB["auth"] and DB["auth"]==DB["skills"]) or (DEV["auth"] and DEV["auth"]==DEV["skills"]):
        raise RuntimeError("Two separate databases are required")
    with tx("auth") as sql:
        sql("""CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, google_subject TEXT NOT NULL UNIQUE, plan TEXT NOT NULL DEFAULT 'free')""")
        sql("""CREATE TABLE IF NOT EXISTS user_profiles (user_id TEXT PRIMARY KEY REFERENCES users(id), username TEXT NOT NULL UNIQUE)""")
        sql("""CREATE TABLE IF NOT EXISTS user_api_keys (user_id TEXT PRIMARY KEY REFERENCES users(id), key_digest TEXT NOT NULL UNIQUE)""")
        sql("""CREATE TABLE IF NOT EXISTS admin_reviewer_key (slot INTEGER PRIMARY KEY, actor_subject TEXT NOT NULL, verified_email TEXT NOT NULL, key_digest TEXT NOT NULL)""")
        oauth_schema(sql)
    with tx() as sql:
        sql("""CREATE TABLE IF NOT EXISTS skills (id TEXT PRIMARY KEY, owner TEXT NOT NULL, name TEXT NOT NULL, visibility TEXT NOT NULL DEFAULT 'private')""")
        sql("""CREATE TABLE IF NOT EXISTS objects (sha256 TEXT PRIMARY KEY, provider TEXT NOT NULL, object_key TEXT NOT NULL UNIQUE, size_bytes BIGINT NOT NULL, state TEXT NOT NULL)""")
        sql("""CREATE TABLE IF NOT EXISTS versions (id TEXT PRIMARY KEY, skill_id TEXT NOT NULL REFERENCES skills(id), version INTEGER NOT NULL, sha256 TEXT NOT NULL REFERENCES objects(sha256), UNIQUE(skill_id,version))""")
        sql("""CREATE TABLE IF NOT EXISTS skill_access (skill_id TEXT NOT NULL REFERENCES skills(id), user_id TEXT NOT NULL, installed INTEGER NOT NULL DEFAULT 0, granted INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(skill_id,user_id))""")
        moderation_schema(sql,"skill")
        sql("CREATE INDEX IF NOT EXISTS skill_access_user_idx ON skill_access(user_id)")
        sql("CREATE INDEX IF NOT EXISTS versions_hash_idx ON versions(sha256)")

    if DB.get("plugins") or DEV.get("plugins"):
        if ((DB.get("plugins") and DB["plugins"] in (DB.get("auth"),DB.get("skills"))) or
            (DEV.get("plugins") and DEV["plugins"] in (DEV.get("auth"),DEV.get("skills")))):
            raise RuntimeError("Plugins require a separate database")
        init_plugins()

    for account in ACCOUNTS:
        if account.provider == "SIA":
            SIA_READY[account.id] = ensure_sia_bucket(account)
            STORAGE_READY[account.id] = SIA_READY[account.id]
        elif account.kind=="s3":
            try:
                s3_client(account,timeout=3).head_bucket(Bucket=account.bucket)
                STORAGE_READY[account.id]=True
            except Exception:
                STORAGE_READY[account.id]=False
                log.warning("STORAGE_NOT_READY %s",account.id)
        if account.kind=="s3": STORAGE_CHECKED_AT[account.id]=time.monotonic()
    if all(os.getenv(k) for k in ("ASSETS_GITHUB_APP_ID","ASSETS_GITHUB_INSTALLATION_ID","ASSETS_GITHUB_PRIVATE_KEY","ASSETS_GITHUB_REPO")):
        threading.Thread(target=lambda:log.warning("CONNECTOR_ASSETS_READER_READY" if check_reader() else "CONNECTOR_ASSETS_READER_NOT_READY"),daemon=True).start()
    for account in ACCOUNTS:
        if account.provider in ("UPLOAD_VOLUME","ACCOUNT_VOLUME"):
            threading.Thread(target=probe_private_node,args=(account,),daemon=True).start()
    if os.getenv("SKILLS_SIA_PROBE", "").lower()=="true":
        for account in ACCOUNTS:
            if account.provider=="SIA" and account.index==0 and SIA_READY.get(account.id):
                threading.Thread(target=sia_probe,args=(account,),daemon=True).start()

def init_plugins():
    # Metadata only: no bearer tokens, API keys, passwords, or executable code.
    with tx("plugins") as sql:
        sql("""CREATE TABLE IF NOT EXISTS plugin_catalog (id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, name TEXT NOT NULL, connection_type TEXT NOT NULL, public_endpoint TEXT, version TEXT NOT NULL DEFAULT '1')""")
        sql("""CREATE TABLE IF NOT EXISTS plugin_installations (plugin_id TEXT NOT NULL REFERENCES plugin_catalog(id), user_id TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(plugin_id,user_id))""")
        sql("CREATE INDEX IF NOT EXISTS plugin_installations_user_idx ON plugin_installations(user_id)")
        sql("""CREATE TABLE IF NOT EXISTS plugin_publication (plugin_id TEXT PRIMARY KEY REFERENCES plugin_catalog(id), published INTEGER NOT NULL DEFAULT 0)""")
        moderation_schema(sql,"plugin")
        sql("""CREATE TABLE IF NOT EXISTS plugin_logos (plugin_id TEXT PRIMARY KEY REFERENCES plugin_catalog(id), mime_type TEXT NOT NULL CHECK(mime_type IN ('image/png','image/webp')), provider TEXT NOT NULL, object_key TEXT NOT NULL UNIQUE, sha256 TEXT NOT NULL, size_bytes BIGINT NOT NULL CHECK(size_bytes BETWEEN 1 AND 262144))""")
    log.warning("PLUGIN_CATALOG_READY")


def sia_probe_payload():
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,"w") as archive:
        archive.writestr(zipfile.ZipInfo("SKILL.md",(2020,1,1,0,0,0)),"---\nname: storage-probe\ndescription: Inert synthetic storage test\n---\nNo executable content.\n")
    return buf.getvalue()


def sia_probe(account):
    # Exactly one deterministic, non-user object; never overwrite existing bytes.
    from botocore.exceptions import ClientError
    data=sia_probe_payload()
    digest=hashlib.sha256(data).hexdigest()
    key="_diagnostics/superagent-sia-"+digest+".zip"
    client=s3_client(account)
    created=False
    try:
        try:
            client.head_object(Bucket=account.bucket,Key=key)
        except ClientError as error:
            if str(error.response.get("Error",{}).get("Code")) not in ("404","NoSuchKey","NotFound"):
                raise
            client.put_object(Bucket=account.bucket,Key=key,Body=data,ContentType="application/zip",IfNoneMatch="*")
            created=True
        result=backend(account,key,"GET")
        if not hmac.compare_digest(hashlib.sha256(result).hexdigest(),digest):
            raise RuntimeError("Probe integrity mismatch")
        log.warning("SIA_PROBE_PUT_GET_OK" if created else "SIA_PROBE_REREAD_OK")
        return True
    except Exception:
        log.warning("SIA_PROBE_FAILED")
        return False


def s3_client(account, timeout=10):
    import boto3
    from botocore.config import Config
    return boto3.client("s3", endpoint_url=account.endpoint, aws_access_key_id=account.access_key,
        aws_secret_access_key=account.secret_key, region_name=account.region,
        config=Config(connect_timeout=timeout, read_timeout=timeout if timeout != 10 else 60,
        retries={"max_attempts":0}, s3={"addressing_style":"virtual" if account.provider=="RAILWAY" else "path"}))

def ensure_sia_bucket(account, attempts=8):
    # Provision only the configured private bucket, never display credentials.
    from botocore.exceptions import ClientError
    for attempt in range(attempts):
        try:
            client=s3_client(account, timeout=3)
            try:
                client.head_bucket(Bucket=account.bucket)
            except ClientError as error:
                if str(error.response.get("Error",{}).get("Code")) not in ("404","NoSuchBucket","NotFound"):
                    raise
                client.create_bucket(Bucket=account.bucket)
                client.head_bucket(Bucket=account.bucket)
            log.warning("SIA_BUCKET_READY")
            return True
        except Exception:
            if attempt+1 < attempts: time.sleep(2)
    log.warning("SIA_BUCKET_NOT_READY")
    return False

def google_identity(authorization):
    client=CFG.get("GOOGLE_CLIENT_ID")
    if not client: raise HTTPException(503,"Google sign-in is not configured")
    if not authorization.startswith("Bearer "): raise HTTPException(401,"Sign in required")
    try:
        from google.oauth2 import id_token
        from google.auth.transport import requests
        ident=id_token.verify_oauth2_token(authorization[7:],requests.Request(),client)
        if ident.get("email_verified") is not True or not ident.get("sub"): raise ValueError()
        return ident
    except Exception: raise HTTPException(401,"Invalid Google login")


def user(authorization: str=Header(default="")):
    subject=google_identity(authorization)["sub"]
    with tx("auth",lock=True) as sql:
        sql("INSERT INTO users (id,google_subject) VALUES (?,?) ON CONFLICT(google_subject) DO NOTHING",(str(uuid.uuid4()),subject))
        return sql("SELECT id FROM users WHERE google_subject=?",(subject,)).fetchone()["id"]

def get_plan(uid):
    with tx("auth") as sql:
        row=sql("SELECT plan FROM users WHERE id=?",(uid,)).fetchone()
        if not row: raise HTTPException(401,"Account not found")
        return row["plan"]

def can_access(sql,skill_id,uid):
    row=sql("SELECT owner,visibility FROM skills WHERE id=?",(skill_id,)).fetchone()
    if not row or row["visibility"]=="blocked": return False
    if row["owner"]==uid or row["visibility"]=="public": return True
    if row["visibility"]=="pending": return False
    grant=sql("SELECT granted FROM skill_access WHERE skill_id=? AND user_id=?",(skill_id,uid)).fetchone()
    return bool(grant and grant["granted"])

def guard_owner(sql,skill_id,uid):
    row=sql("SELECT owner,visibility FROM skills WHERE id=?",(skill_id,)).fetchone()
    if not row or row["owner"]!=uid or row["visibility"]=="blocked": raise HTTPException(404,"Skill not found")

def backend(account,key,method,data=None):
    if account.kind=="volume":
        # Only the dedicated API volume; never the S3d or database volumes.
        if not os.path.ismount("/data") or not re.fullmatch(r"skills/[0-9a-f-]{36}\.zip",key):
            raise RuntimeError("Storage volume unavailable")
        root=Path(account.endpoint)
        if root.is_symlink(): raise RuntimeError("Invalid storage directory")
        root.mkdir(mode=0o700,parents=False,exist_ok=True)
        dest=root/key.split("/")[-1]
        if dest.is_symlink(): raise RuntimeError("Invalid object path")
        if method=="PUT":
            with tempfile.NamedTemporaryFile(dir=root,delete=False) as handle:
                temp=Path(handle.name)
                try:
                    handle.write(data); handle.flush(); os.fsync(handle.fileno())
                except Exception:
                    temp.unlink(missing_ok=True); raise
            try: os.replace(temp,dest)
            finally: temp.unlink(missing_ok=True)
            return
        if method=="GET":
            with dest.open("rb") as handle: return handle.read(MAX_ZIP+1)
        raise ValueError("Unsupported storage operation")
    if account.kind=="node":
        import requests
        session=requests.Session(); session.trust_env=False
        response=session.request(method,account.endpoint+"/objects/"+key,headers={"Authorization":"Bearer "+account.node_token},data=data,timeout=(10,60),allow_redirects=False,stream=method=="GET")
        response.raise_for_status()
        if response.status_code not in (200,201,204): raise RuntimeError("Storage response")
        if method=="GET":
            with session, response:
                chunks=[]; total=0
                for chunk in response.iter_content(65536):
                    total+=len(chunk)
                    if total>MAX_ZIP: raise RuntimeError("Object too large")
                    chunks.append(chunk)
                return b"".join(chunks)
        response.close(); session.close()
        return
    s3=s3_client(account)
    if method=="PUT":
        s3.put_object(Bucket=account.bucket,Key=key,Body=data,ContentType="application/zip")
    else:
        body=s3.get_object(Bucket=account.bucket,Key=key)["Body"]
        try: return body.read(MAX_ZIP+1)
        finally: body.close()


@app.get("/health")
def health():
    return {"ok":True,"auth_database_configured":bool(DB["auth"] or DEV["auth"]),"skills_database_configured":bool(DB["skills"] or DEV["skills"]),"auth_configured":bool(CFG.get("GOOGLE_CLIENT_ID")),"storage_configured":len(ACCOUNTS),"sia_ready":any(SIA_READY.values())}

@app.get("/v1/assets/connectors/{slug}/{filename}")
def connector_logo(slug: str, filename: str):
    try:
        data, mime = fetch_logo(slug, filename)
    except AssetInvalid:
        raise HTTPException(400,"Invalid connector logo")
    except AssetMissing:
        raise HTTPException(404,"Connector logo not found")
    except AssetUnavailable:
        raise HTTPException(503,"Asset reader unavailable")
    return Response(data, media_type=mime, headers={"Cache-Control":"private, max-age=300", "X-Content-Type-Options":"nosniff", "Content-Security-Policy":"default-src 'none'; sandbox", "X-Frame-Options":"DENY"})


@app.get("/v1/me")
def me(uid=Depends(user)):
    plan=get_plan(uid)
    return {"id":uid,"plan":plan,"quota_bytes":PLANS.get(plan,0)}

@app.get("/v1/plans")
def plans(uid=Depends(user)):
    return [{"id":k,"quota_bytes":v} for k,v in PLANS.items()]

@app.get("/v1/skills")
def list_skills(tab:str="public",uid=Depends(user)):
    filters={"public":("s.visibility='public'",()),"my-public":("s.owner=? AND s.visibility='public'",(uid,)),
             "my-private":("s.owner=? AND s.visibility IN ('private','pending')",(uid,)),
             "installed":("EXISTS (SELECT 1 FROM skill_access a WHERE a.skill_id=s.id AND a.user_id=? AND a.installed=1) AND s.visibility<>'blocked' AND (s.owner=? OR s.visibility='public' OR (s.visibility='private' AND EXISTS (SELECT 1 FROM skill_access g WHERE g.skill_id=s.id AND g.user_id=? AND g.granted=1)))",(uid,uid,uid))}
    if tab not in filters: raise HTTPException(400,"Unknown tab")
    where,args=filters[tab]
    with tx() as sql:
        rows=sql("SELECT s.id,s.name,s.visibility,v.version,o.size_bytes,o.sha256 FROM skills s JOIN versions v ON v.skill_id=s.id JOIN objects o ON o.sha256=v.sha256 WHERE "+where+
                 " AND o.state='ready' AND v.version=(SELECT MAX(x.version) FROM versions x JOIN objects y ON y.sha256=x.sha256 WHERE x.skill_id=s.id AND y.state='ready') ORDER BY s.name LIMIT 500",args).fetchall()
        return [dict(r) for r in rows]

@app.post("/v1/skills")
async def upload(request:Request,name:str,skill_id:str|None=None,uid=Depends(user)):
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

def probe_private_node(account):
    # A deterministic inert ZIP, bounded and never included in the public catalog.
    # Re-read it after restart; never overwrite existing data.
    key="skills/"+str(uuid.uuid5(uuid.NAMESPACE_URL,"superagent-storage-probe:"+account.provider))+".zip"
    data=sia_probe_payload()
    stage="get";status=None
    try:
        import requests
        with requests.Session() as session:
            session.trust_env=False
            headers={"Authorization":"Bearer "+account.node_token}
            url=account.endpoint+"/objects/"+key
            with session.get(url,headers=headers,timeout=(3,5),allow_redirects=False,stream=True) as resp:
                status=resp.status_code
            if status==404:
                stage="health"
                if not storage_write_ready(account,len(data)): raise RuntimeError("Node not ready")
                stage="put"
                with session.put(url,headers=headers,data=data,timeout=(3,5),allow_redirects=False) as resp:
                    status=resp.status_code
                    if status not in (200,201,204): raise RuntimeError("Probe write denied")
            elif status!=200: raise RuntimeError("Probe read denied")
        stage="reread"
        result=backend(account,key,"GET")
        if result!=data: raise RuntimeError("Probe integrity failed")
        log.warning("PRIVATE_VOLUME_PROBE_OK %s",account.provider)
    except Exception as exc: log.warning("PRIVATE_VOLUME_PROBE_NOT_READY %s stage=%s status=%s error_class=%s",account.provider,stage,status,type(exc).__name__)


def storage_write_ready(account,size):
    now=time.monotonic()
    if account.kind=="s3":
        if now-STORAGE_CHECKED_AT.get(account.id,-1e9)>=60:
            try:
                s3_client(account,timeout=3).head_bucket(Bucket=account.bucket)
                STORAGE_READY[account.id]=True
            except Exception: STORAGE_READY[account.id]=False
            STORAGE_CHECKED_AT[account.id]=now
        return STORAGE_READY.get(account.id,False)
    if account.provider not in ("UPLOAD_VOLUME","ACCOUNT_VOLUME"): return True
    checked,state=NODE_HEALTH.get(account.id,(-1e9,{}))
    if now-checked>=15:
        state={}
        try:
            import requests
            with requests.Session() as session:
                session.trust_env=False
                response=session.get(account.endpoint+"/health",headers={"Authorization":"Bearer "+account.node_token},timeout=(2,2),allow_redirects=False)
                if response.status_code==200: state=response.json()
        except Exception: pass
        NODE_HEALTH[account.id]=(now,state)
    return state.get("ok") is True and type(state.get("free_bytes")) is int and state["free_bytes"]>=MAX_ZIP+1000000000


def choose_write_storage(configured,used,size):
    from config_store import PRIORITIES
    for account in sorted(configured,key=lambda a:(a.priority or PRIORITIES.get(a.provider,100),a.index)):
        # Full destinations are not contacted; their existing files remain readable.
        if select_storage([account],used,size) is None: continue
        if storage_write_ready(account,size): return account
    return None


def store_version(uid,name,data,digest,skill_id):
    size=len(data)
    vid=str(uuid.uuid4()); key="skills/"+vid+".zip"
    quota=PLANS.get(get_plan(uid),0)
    account=None
    with tx(lock=True) as sql:
        if skill_id: guard_owner(sql,skill_id,uid)
        used=sql("SELECT COALESCE(SUM(o.size_bytes),0) AS n FROM objects o WHERE EXISTS (SELECT 1 FROM versions v JOIN skills s ON s.id=v.skill_id WHERE v.sha256=o.sha256 AND s.owner=?)",(uid,)).fetchone()["n"]
        owned=sql("SELECT COUNT(*) AS n FROM versions v JOIN skills s ON s.id=v.skill_id WHERE v.sha256=? AND s.owner=?",(digest,uid)).fetchone()["n"]
        if used+(0 if owned else size)>quota: raise HTTPException(413,"User quota exceeded")
        existing=sql("SELECT state,size_bytes FROM objects WHERE sha256=?",(digest,)).fetchone()
        if existing:
            if existing["state"]!="ready" or existing["size_bytes"]!=size: raise HTTPException(503,"Upload unavailable")
        else:
            rows=sql("SELECT provider,COALESCE(SUM(size_bytes),0) AS n FROM objects GROUP BY provider").fetchall()
            account=choose_write_storage(ACCOUNTS,{r["provider"]:r["n"] for r in rows},size)
            if account is None: raise HTTPException(503,"No storage capacity configured")
            sql("INSERT INTO objects(sha256,provider,object_key,size_bytes,state) VALUES (?,?,?,?,?)",(digest,account.id,key,size,"pending"))
        if skill_id:
            sql("UPDATE skills SET visibility='private',name=? WHERE id=?",(name,skill_id))
        else:
            skill_id=str(uuid.uuid4())
            sql("INSERT INTO skills(id,owner,name) VALUES (?,?,?)",(skill_id,uid,name))
        version=sql("SELECT COALESCE(MAX(version),0) AS n FROM versions WHERE skill_id=?",(skill_id,)).fetchone()["n"]+1
        sql("INSERT INTO versions(id,skill_id,version,sha256) VALUES (?,?,?,?)",(vid,skill_id,version,digest))
    if account:
        try: backend(account,key,"PUT",data)
        except Exception:
            log.warning("Upload requires reconciliation: %s",vid)
            raise HTTPException(503,"Upload outcome uncertain; contact administrator before retry")
        with tx() as sql: sql("UPDATE objects SET state='ready' WHERE sha256=?",(digest,))
    return {"id":skill_id,"version":version,"sha256":digest,"visibility":"private"}

@app.post("/v1/skills/{skill_id}/visibility")
def visibility(skill_id:str,public:bool=False,confirm:bool=False,uid=Depends(user)):
    if public and not confirm: raise HTTPException(400,"Explicit publish confirmation required")
    with tx(lock=True) as sql:
        guard_owner(sql,skill_id,uid)
        if public and sql("SELECT COUNT(*) AS n FROM versions v JOIN objects o ON o.sha256=v.sha256 WHERE v.skill_id=? AND o.state <> 'ready'",(skill_id,)).fetchone()["n"]:
            raise HTTPException(409,"Pending upload must be resolved first")
        value="pending" if public else "private"
        sql("UPDATE skills SET visibility=? WHERE id=?",(value,skill_id))
    return {"visibility":value}

@app.put("/v1/skills/{skill_id}/installation")
def install(skill_id:str,uid=Depends(user)):
    with tx(lock=True) as sql:
        if not can_access(sql,skill_id,uid): raise HTTPException(404,"Skill not found")
        if not sql("SELECT COUNT(*) AS n FROM versions v JOIN objects o ON o.sha256=v.sha256 WHERE v.skill_id=? AND o.state='ready'",(skill_id,)).fetchone()["n"]:
            raise HTTPException(409,"Skill not ready")
        sql("INSERT INTO skill_access(skill_id,user_id,installed) VALUES (?,?,1) ON CONFLICT(skill_id,user_id) DO UPDATE SET installed=1",(skill_id,uid))
    return {"installed":True}

@app.delete("/v1/skills/{skill_id}/installation")
def uninstall(skill_id:str,uid=Depends(user)):
    with tx(lock=True) as sql:
        sql("UPDATE skill_access SET installed=0 WHERE skill_id=? AND user_id=?",(skill_id,uid))
    return {"installed":False}

@app.put("/v1/skills/{skill_id}/access/{target}")
def grant(skill_id:str,target:str,allowed:bool=False,confirm:bool=False,uid=Depends(user)):
    if not confirm: raise HTTPException(400,"Confirmation required")
    with tx("auth") as sql:
        if not sql("SELECT id FROM users WHERE id=?",(target,)).fetchone(): raise HTTPException(404,"Account not found")
    with tx(lock=True) as sql:
        guard_owner(sql,skill_id,uid)
        sql("INSERT INTO skill_access(skill_id,user_id,granted) VALUES (?,?,?) ON CONFLICT(skill_id,user_id) DO UPDATE SET granted=?",(skill_id,target,int(allowed),int(allowed)))
    return {"allowed":allowed}

@app.get("/v1/skills/{skill_id}/download")
def download(skill_id:str,uid=Depends(user)):
    with tx() as sql:
        if not can_access(sql,skill_id,uid): raise HTTPException(404,"Skill not found")
        row=sql("SELECT o.provider,o.object_key,o.size_bytes,o.sha256 FROM versions v JOIN objects o ON o.sha256=v.sha256 WHERE v.skill_id=? AND o.state='ready' ORDER BY v.version DESC LIMIT 1",(skill_id,)).fetchone()
        if not row: raise HTTPException(404,"Skill not found")
    account=next((x for x in ACCOUNTS if x.id==row["provider"]),None)
    if not account: raise HTTPException(503,"Storage unavailable")
    try: data=backend(account,row["object_key"],"GET")
    except Exception: raise HTTPException(503,"Storage unavailable")
    if len(data)!=row["size_bytes"] or hashlib.sha256(data).hexdigest()!=row["sha256"]: raise HTTPException(502,"Integrity check failed")
    return Response(data,media_type="application/zip",headers={"Content-Disposition":"attachment; filename=skill.zip","Cache-Control":"no-store","X-Content-Type-Options":"nosniff"})


# Per-user API credentials are issued only through verified Google authentication.
USERNAME_PATTERN=re.compile(r"[a-z][a-z0-9_-]{2,31}\Z")
USER_KEY_PATTERN=re.compile(r"sa_[A-Za-z0-9_-]{43}\Z")
RESERVED_NAMES={"admin","api","mcp","upload","health","login","docs","openapi","root","public","plugins","skills"}


def valid_username(name):
    return bool(USERNAME_PATTERN.fullmatch(name) and name not in RESERVED_NAMES)


@app.put("/v1/me/username")
def set_username(username:str,uid=Depends(user)):
    username=username.strip().lower()
    if not valid_username(username): raise HTTPException(400,"Invalid username")
    with tx("auth",lock=True) as sql:
        own=sql("SELECT username FROM user_profiles WHERE user_id=?",(uid,)).fetchone()
        if own:
            if own["username"]!=username: raise HTTPException(409,"Username is already assigned")
        else:
            if sql("SELECT user_id FROM user_profiles WHERE username=?",(username,)).fetchone(): raise HTTPException(409,"Username unavailable")
            sql("INSERT INTO user_profiles(user_id,username) VALUES (?,?)",(uid,username))
    return {"username":username}


@app.get("/v1/me/credentials")
def credential_status(uid=Depends(user)):
    with tx("auth") as sql:
        row=sql("SELECT p.username, k.user_id AS key_owner FROM user_profiles p LEFT JOIN user_api_keys k ON k.user_id=p.user_id WHERE p.user_id=?",(uid,)).fetchone()
    return {"username":row["username"] if row else None,"api_key_active":bool(row and row["key_owner"])}


@app.post("/v1/me/api-key")
def issue_user_key(rotate:bool=False,confirm:bool=False,uid=Depends(user)):
    with tx("auth",lock=True) as sql:
        profile=sql("SELECT username FROM user_profiles WHERE user_id=?",(uid,)).fetchone()
        if not profile: raise HTTPException(409,"Choose a username first")
        existing=sql("SELECT user_id FROM user_api_keys WHERE user_id=?",(uid,)).fetchone()
        if existing and not (rotate and confirm): raise HTTPException(409,"One active key; rotation requires confirmation")
        key="sa_"+secrets.token_urlsafe(32)
        digest=hashlib.sha256(key.encode("ascii")).hexdigest()
        sql("INSERT INTO user_api_keys(user_id,key_digest) VALUES (?,?) ON CONFLICT(user_id) DO UPDATE SET key_digest=?",(uid,digest,digest))
    return JSONResponse({"username":profile["username"],"api_key":key},headers={"Cache-Control":"no-store","Pragma":"no-cache"})


@app.delete("/v1/me/api-key")
def revoke_user_key(confirm:bool=False,uid=Depends(user)):
    if not confirm: raise HTTPException(400,"Confirmation required")
    with tx("auth",lock=True) as sql: sql("DELETE FROM user_api_keys WHERE user_id=?",(uid,))
    return {"api_key_active":False}


def scoped_user(username:str,authorization:str=Header(default="")):
    if not valid_username(username) or not authorization.startswith("Bearer "):
        raise HTTPException(401,"User authorization required")
    key=authorization[7:]
    if not USER_KEY_PATTERN.fullmatch(key): raise HTTPException(401,"Invalid user credentials")
    digest=hashlib.sha256(key.encode("ascii")).hexdigest()
    with tx("auth") as sql:
        row=sql("SELECT p.user_id,k.key_digest FROM user_profiles p JOIN user_api_keys k ON k.user_id=p.user_id WHERE p.username=?",(username,)).fetchone()
    if not row or not hmac.compare_digest(digest,row["key_digest"]): raise HTTPException(401,"Invalid user credentials")
    return row["user_id"]


@app.get("/v1/users/{username}/connect")
def connect_user(username:str,uid=Depends(scoped_user)):
    return {"connected":True,"username":username}


@app.get("/v1/users/{username}/skills")
def scoped_list_skills(tab:str="my-private",uid=Depends(scoped_user)):
    return list_skills(tab,uid)


@app.post("/v1/users/{username}/skills")
async def scoped_upload_skill(request:Request,name:str,skill_id:str|None=None,uid=Depends(scoped_user)):
    return await upload(request,name,skill_id,uid)


class PluginInput(BaseModel):
    model_config=ConfigDict(extra="forbid")
    name:str=Field(min_length=1,max_length=100)
    connection_type:str=Field(min_length=1,max_length=16)
    public_endpoint:str=Field(min_length=1,max_length=512)
    version:str=Field(default="1",min_length=1,max_length=32)


def plugin_endpoint(value):
    try:
        u=urlsplit(value)
        host=u.hostname
        if u.scheme!="https" or not host or u.username or u.password or u.query or u.fragment or any(ord(c)<33 or ord(c)>126 for c in value): raise ValueError()
        if host=="localhost" or host.endswith((".localhost",".local",".internal")) or "." not in host: raise ValueError()
        if u.port not in (None,443): raise ValueError()
        try: ip=ipaddress.ip_address(host)
        except ValueError: pass
        else:
            if not ip.is_global: raise ValueError()
        return value
    except (ValueError,TypeError): raise HTTPException(400,"Public HTTPS endpoint without credentials or query required")


def validate_plugin(body):
    name=body.name.strip(); version=body.version.strip()
    if not name or not version or any(ord(c)<32 for c in name+version): raise HTTPException(400,"Invalid plugin metadata")
    if body.connection_type not in ("mcp","api"): raise HTTPException(400,"Plugin type must be mcp or api")
    return name,body.connection_type,plugin_endpoint(body.public_endpoint),version


def register_plugin(body,uid):
    name,kind,endpoint,version=validate_plugin(body)
    with tx("plugins",lock=True) as sql:
        row=sql("SELECT p.id,COALESCE(v.published,0) AS published FROM plugin_catalog p LEFT JOIN plugin_publication v ON v.plugin_id=p.id WHERE p.owner_id=? AND p.name=? AND p.connection_type=? AND p.public_endpoint=? AND p.version=?",(uid,name,kind,endpoint,version)).fetchone()
        if row:
            if row["published"]<0: raise HTTPException(403,"Plugin blocked")
            return {"id":row["id"],"visibility":plugin_status(row["published"]),"created":False}
        if sql("SELECT COUNT(*) AS n FROM plugin_catalog WHERE owner_id=?",(uid,)).fetchone()["n"]>=100: raise HTTPException(413,"Plugin limit reached")
        pid=str(uuid.uuid4())
        sql("INSERT INTO plugin_catalog(id,owner_id,name,connection_type,public_endpoint,version) VALUES (?,?,?,?,?,?)",(pid,uid,name,kind,endpoint,version))
    return {"id":pid,"visibility":"private","created":True}


def query_plugins(tab,uid):
    filters={"public":("COALESCE(v.published,0)=1",()),"my-public":("p.owner_id=? AND COALESCE(v.published,0)=1",(uid,)),"my-private":("p.owner_id=? AND COALESCE(v.published,0) IN (0,2)",(uid,)),"installed":("i.enabled=1 AND COALESCE(v.published,0)>=0 AND (p.owner_id=? OR COALESCE(v.published,0)=1)",(uid,))}
    if tab not in filters: raise HTTPException(400,"Unknown tab")
    where,args=filters[tab]
    with tx("plugins") as sql:
        rows=sql("SELECT p.id,p.name,p.connection_type,p.public_endpoint,p.version,COALESCE(v.published,0) AS published,COALESCE(i.enabled,0) AS installed FROM plugin_catalog p LEFT JOIN plugin_publication v ON v.plugin_id=p.id LEFT JOIN plugin_installations i ON i.plugin_id=p.id AND i.user_id=? WHERE "+where+" ORDER BY p.name LIMIT 500",(uid,)+args).fetchall()
    return [dict(row) for row in rows]


@app.post("/v1/plugins")
def upload_plugin(body:PluginInput,uid=Depends(user)):
    return register_plugin(body,uid)


@app.get("/v1/plugins")
def list_plugins(tab:str="my-private",uid=Depends(user)):
    return query_plugins(tab,uid)


@app.post("/v1/plugins/{plugin_id}/visibility")
def publish_plugin(plugin_id:str,public:bool=False,confirm:bool=False,uid=Depends(user)):
    if public and not confirm: raise HTTPException(400,"Explicit publish confirmation required")
    with tx("plugins",lock=True) as sql:
        row=sql("SELECT p.owner_id,COALESCE(v.published,0) AS published FROM plugin_catalog p LEFT JOIN plugin_publication v ON v.plugin_id=p.id WHERE p.id=?",(plugin_id,)).fetchone()
        if not row or row["owner_id"]!=uid or row["published"]<0: raise HTTPException(404,"Plugin not found")
        sql("INSERT INTO plugin_publication(plugin_id,published) VALUES (?,?) ON CONFLICT(plugin_id) DO UPDATE SET published=?",(plugin_id,2 if public else 0,2 if public else 0))
    return {"visibility":"pending" if public else "private"}


@app.put("/v1/plugins/{plugin_id}/installation")
def enable_plugin(plugin_id:str,confirm:bool=False,uid=Depends(user)):
    if not confirm: raise HTTPException(400,"Explicit installation confirmation required")
    with tx("plugins",lock=True) as sql:
        row=sql("SELECT p.owner_id,COALESCE(v.published,0) AS published FROM plugin_catalog p LEFT JOIN plugin_publication v ON p.id=v.plugin_id WHERE p.id=?",(plugin_id,)).fetchone()
        if not row or row["published"]<0 or (row["owner_id"]!=uid and row["published"]!=1): raise HTTPException(404,"Plugin not found")
        sql("INSERT INTO plugin_installations(plugin_id,user_id,enabled) VALUES (?,?,1) ON CONFLICT(plugin_id,user_id) DO UPDATE SET enabled=1",(plugin_id,uid))
    return {"installed":True,"execution_authorized":False}


@app.delete("/v1/plugins/{plugin_id}/installation")
def disable_plugin(plugin_id:str,uid=Depends(user)):
    with tx("plugins",lock=True) as sql: sql("UPDATE plugin_installations SET enabled=0 WHERE plugin_id=? AND user_id=?",(plugin_id,uid))
    return {"installed":False}


@app.get("/v1/users/{username}/plugins")
def scoped_list_plugins(tab:str="my-private",uid=Depends(scoped_user)):
    return query_plugins(tab,uid)


@app.post("/v1/users/{username}/plugins")
def scoped_upload_plugin(body:PluginInput,uid=Depends(scoped_user)):
    return register_plugin(body,uid)

@app.get("/v1/users/{username}/skills/{skill_id}/download")
def scoped_download_skill(skill_id:str,uid=Depends(scoped_user)):
    return download(skill_id,uid)


@app.put("/v1/users/{username}/skills/{skill_id}/installation")
def scoped_install_skill(skill_id:str,uid=Depends(scoped_user)):
    return install(skill_id,uid)


@app.delete("/v1/users/{username}/skills/{skill_id}/installation")
def scoped_uninstall_skill(skill_id:str,uid=Depends(scoped_user)):
    return uninstall(skill_id,uid)

# Attach moderation endpoints only after all application functions exist.
import sys as _sys
from moderation import install_moderation, moderation_schema, plugin_status
from admin_oauth import oauth_schema
install_moderation(app,_sys.modules[__name__])
