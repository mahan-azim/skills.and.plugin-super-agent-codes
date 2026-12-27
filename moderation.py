"""Single verified Google administrator and delegated, revocable review MCP."""
import hashlib, hmac, io, json, os, re, secrets, string, time, uuid, zipfile
from fastapi import Header, HTTPException, Depends
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from admin_mcp import install_admin_mcp
from admin_oauth import install_oauth,actor_from_access

def plugin_status(value): return {-1:"blocked",0:"private",1:"public",2:"pending"}.get(value,"blocked")
def moderation_schema(sql,kind):
    sql("CREATE TABLE IF NOT EXISTS moderation_events (id TEXT PRIMARY KEY, submission_id TEXT NOT NULL, actor_subject TEXT NOT NULL, decision TEXT NOT NULL, reviewed_hash TEXT NOT NULL, version TEXT NOT NULL, reason TEXT NOT NULL, event_time BIGINT NOT NULL)")
    sql("CREATE TABLE IF NOT EXISTS moderation_schema_version (id INTEGER PRIMARY KEY)")
    marker=sql("SELECT id FROM moderation_schema_version WHERE id=1").fetchone()
    if not marker:
        if kind=="skill": sql("UPDATE skills SET visibility='pending' WHERE visibility='public'")
        else: sql("UPDATE plugin_publication SET published=2 WHERE published=1")
        sql("INSERT INTO moderation_schema_version(id) VALUES (1) ON CONFLICT(id) DO NOTHING")

def configured_email():
    keys=("SKILLS-AND-PLUGINS-ADMIN-EMAIL","skills-and-plugins-admin-email","SKILLS.AND.PLUGINS_ADMIN_EMAIL","SKILLS_ADMIN_EMAIL")
    values={os.getenv(key,"").strip().casefold() for key in keys if os.getenv(key,"").strip()}
    if len(values)!=1: raise HTTPException(503,"Exactly one administrator email must be configured")
    value=next(iter(values))
    if not re.fullmatch(r"[^@ ,;\s]+@[^@ ,;\s]+\.[^@ ,;\s]+",value): raise HTTPException(503,"Invalid administrator configuration")
    return value

def install_moderation(app,service):
    def admin(authorization:str=Header(default="")):
        expected=configured_email()
        ident=service.google_identity(authorization)
        email=str(ident.get("email") or "").strip().casefold()
        if ident.get("email_verified") is not True or not ident.get("sub") or not hmac.compare_digest(email,expected):
            raise HTTPException(403,"Administrator access denied")
        return {"subject":ident["sub"],"email":expected}
    def mcp_auth(request):
        expected=configured_email()
        key=request.headers.get("authorization","")
        if key.startswith("Bearer sao_"): return actor_from_access(service,key[7:],expected)
        if not re.fullmatch(r"Bearer sam_(?:[A-Za-z0-9_-]{43}|[A-Za-z0-9._~+/-]{86})",key): raise HTTPException(401,"Administrator review key required")
        material=key[7:].encode("ascii")
        digest=(hashlib.sha512(material) if len(material)==90 else hashlib.sha256(material)).hexdigest()
        with service.tx("auth") as sql:
            row=sql("SELECT actor_subject,verified_email,key_digest FROM admin_reviewer_key WHERE slot=1").fetchone()
        if not row or not hmac.compare_digest(row["key_digest"],digest) or not hmac.compare_digest(row["verified_email"],expected):
            raise HTTPException(401,"Invalid administrator review key")
        return {"subject":row["actor_subject"],"email":expected}
    @app.post("/v1/admin/mcp-key")
    def issue_mcp_key(confirm:bool=False,rotate:bool=False,actor=Depends(admin)):
        if not confirm: raise HTTPException(400,"Explicit confirmation required")
        with service.tx("auth",lock=True) as sql:
            if sql("SELECT slot FROM admin_reviewer_key WHERE slot=1").fetchone() and not rotate:
                raise HTTPException(409,"Rotate explicitly")
            alphabet=string.ascii_letters+string.digits+"-._~+/"
            key="sam_"+"".join(secrets.choice(alphabet) for _ in range(86))
            digest=hashlib.sha512(key.encode("ascii")).hexdigest()
            sql("INSERT INTO admin_reviewer_key(slot,actor_subject,verified_email,key_digest) VALUES (1,?,?,?) ON CONFLICT(slot) DO UPDATE SET actor_subject=?,verified_email=?,key_digest=?",(actor["subject"],actor["email"],digest,actor["subject"],actor["email"],digest))
        return JSONResponse({"review_key":key},headers={"Cache-Control":"no-store","Pragma":"no-cache"})
    @app.delete("/v1/admin/mcp-key")
    def revoke_mcp_key(confirm:bool=False,actor=Depends(admin)):
        if not confirm: raise HTTPException(400,"Explicit confirmation required")
        with service.tx("auth",lock=True) as sql: sql("DELETE FROM admin_reviewer_key WHERE slot=1")
        return {"revoked":True}
    def record(sql,kind,submission_id):
        if kind=="skill":
            r=sql("SELECT s.id,s.name,s.visibility,v.version,o.sha256,o.provider,o.object_key,o.size_bytes FROM skills s JOIN versions v ON v.skill_id=s.id JOIN objects o ON o.sha256=v.sha256 WHERE s.id=? AND v.version=(SELECT MAX(version) FROM versions WHERE skill_id=s.id) AND o.state='ready'",(submission_id,)).fetchone()
            if not r or r["visibility"] not in ("pending","public","blocked"): raise HTTPException(404,"No reviewable submission")
            return dict(r)
        if kind=="plugin":
            r=sql("SELECT p.id,p.name,p.connection_type,p.public_endpoint,p.version,COALESCE(v.published,0) AS published FROM plugin_catalog p LEFT JOIN plugin_publication v ON v.plugin_id=p.id WHERE p.id=?",(submission_id,)).fetchone()
            if not r or r["published"] not in (-1,1,2): raise HTTPException(404,"No reviewable submission")
            out=dict(r)
            material={k:out[k] for k in ("id","name","connection_type","public_endpoint","version")}
            out["sha256"]=hashlib.sha256(json.dumps(material,sort_keys=True,separators=(",",":")).encode()).hexdigest()
            out["visibility"]=plugin_status(out.pop("published"))
            return out
        raise HTTPException(400,"Invalid submission kind")
    def list_review(actor,kind="all",limit=50):
        if kind not in ("all","skill","plugin") or not 1<=limit<=100: raise HTTPException(400,"Invalid review queue")
        result=[]
        for k,db,query in [("skill","skills","SELECT id FROM skills WHERE visibility='pending' ORDER BY id LIMIT ?"),("plugin","plugins","SELECT plugin_id AS id FROM plugin_publication WHERE published=2 ORDER BY plugin_id LIMIT ?")]:
            if kind not in ("all",k): continue
            with service.tx(db) as sql:
                for r in sql(query,(limit,)).fetchall():
                    try: item=record(sql,k,r["id"])
                    except HTTPException: continue
                    result.append({"kind":k,"id":item["id"],"name":item["name"],"version":item["version"],"sha256":item["sha256"],"visibility":item["visibility"]})
        return {"submissions":result[:limit],"untrusted_content":True}
    def inspect_review(actor,kind,submission_id,file_path=None,offset=0):
        db="skills" if kind=="skill" else "plugins" if kind=="plugin" else None
        if not db: raise HTTPException(400,"Invalid submission kind")
        with service.tx(db) as sql: item=record(sql,kind,submission_id)
        if kind=="plugin": return {"untrusted_content":True,**item,"execution_authorized":False}
        account=next((x for x in service.ACCOUNTS if x.id==item["provider"]),None)
        if not account: raise HTTPException(503,"Storage unavailable")
        try: data=service.backend(account,item["object_key"],"GET")
        except Exception: raise HTTPException(503,"Storage unavailable")
        if len(data)!=item["size_bytes"] or hashlib.sha256(data).hexdigest()!=item["sha256"]: raise HTTPException(502,"Integrity check failed")
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            files=[{"path":f.filename,"bytes":f.file_size} for f in archive.infolist() if not f.is_dir()]
            out={"untrusted_content":True,"id":item["id"],"name":item["name"],"version":item["version"],"sha256":item["sha256"],"files":files,"execution_authorized":False}
            if file_path is not None:
                if not isinstance(offset,int) or offset<0 or not any(f["path"]==file_path for f in files): raise HTTPException(400,"Invalid file or offset")
                info=archive.getinfo(file_path)
                if offset>info.file_size: raise HTTPException(400,"Offset exceeds file size")
                with archive.open(info) as handle:
                    handle.seek(offset);chunk=handle.read(32768)
                out["file_path"]=file_path;out["offset"]=offset;out["next_offset"]=offset+len(chunk) if offset+len(chunk)<info.file_size else None;out["text"]=chunk.decode("utf-8",errors="replace")
            return out
    def decide_review(actor,kind,submission_id,decision,expected_version,expected_hash,reason):
        if kind not in ("skill","plugin") or decision not in ("approve","reject","block") or not isinstance(reason,str) or not 1<=len(reason.strip())<=500: raise HTTPException(400,"Invalid decision")
        db="skills" if kind=="skill" else "plugins"
        with service.tx(db,lock=True) as sql:
            item=record(sql,kind,submission_id)
            if str(expected_version)!=str(item["version"]) or not hmac.compare_digest(expected_hash,item["sha256"]): raise HTTPException(409,"Submission changed; inspect it again")
            if decision in ("approve","reject") and item["visibility"]!="pending": raise HTTPException(409,"Only pending submissions may be approved or rejected")
            value={"approve":"public","reject":"private","block":"blocked"}[decision]
            if kind=="skill":
                sql("UPDATE skills SET visibility=? WHERE id=?",(value,submission_id))
                if decision=="block": sql("UPDATE skill_access SET installed=0,granted=0 WHERE skill_id=?",(submission_id,))
            else:
                number={"approve":1,"reject":0,"block":-1}[decision]
                sql("INSERT INTO plugin_publication(plugin_id,published) VALUES (?,?) ON CONFLICT(plugin_id) DO UPDATE SET published=?",(submission_id,number,number))
                if decision=="block": sql("UPDATE plugin_installations SET enabled=0 WHERE plugin_id=?",(submission_id,))
            sql("INSERT INTO moderation_events(id,submission_id,actor_subject,decision,reviewed_hash,version,reason,event_time) VALUES (?,?,?,?,?,?,?,?)",(str(uuid.uuid4()),submission_id,actor["subject"],decision,item["sha256"],str(item["version"]),reason.strip(),int(time.time())))
        return {"visibility":value,"id":submission_id,"cloud_access_blocked":decision=="block","offline_copies_not_revoked":decision=="block"}
    @app.get("/v1/admin/queue")
    def queue(kind:str="all",limit:int=50,actor=Depends(admin)): return list_review(actor,kind,limit)
    @app.get("/v1/admin/inspect/{kind}/{submission_id}")
    def inspect(kind:str,submission_id:str,file_path:str|None=None,offset:int=0,actor=Depends(admin)): return inspect_review(actor,kind,submission_id,file_path,offset)
    class Decision(BaseModel):
        decision:str
        expected_version:str
        expected_hash:str=Field(pattern=r"^[a-f0-9]{64}$")
        reason:str=Field(min_length=1,max_length=500)
        confirm:bool=False
    @app.post("/v1/admin/decision/{kind}/{submission_id}")
    def decide(kind:str,submission_id:str,body:Decision,actor=Depends(admin)):
        if body.confirm is not True: raise HTTPException(400,"Explicit confirmation required")
        return decide_review(actor,kind,submission_id,body.decision,body.expected_version,body.expected_hash,body.reason)
    @app.get("/v1/admin/status")
    def status(actor=Depends(admin)): return {"admin":True}
    install_oauth(app,service,admin,configured_email)
    install_admin_mcp(app,mcp_auth,list_review,inspect_review,decide_review)
