"""Optional private Oracle VM storage node; deploy behind HTTPS, not exposed to clients."""
import os, re, hmac, tempfile
from pathlib import Path
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse
from config_store import MAX_ZIP
app=FastAPI(title="Private Skills storage node")
ROOT=Path(os.getenv("SKILLS_NODE_ROOT","node-data")).resolve()
TOKEN=os.getenv("SKILLS_NODE_TOKEN","")

def path(key,auth):
    if len(TOKEN)<32 or not hmac.compare_digest(auth,"Bearer "+TOKEN): raise HTTPException(401,"Unauthorized")
    if not re.fullmatch(r"skills/[0-9a-f-]{36}\.zip",key): raise HTTPException(400,"Invalid key")
    directory=ROOT/"skills"; directory.mkdir(parents=True,exist_ok=True)
    target=ROOT/key
    if target.resolve().parent!=directory.resolve() or target.is_symlink(): raise HTTPException(400,"Invalid path")
    return target

@app.put("/objects/{key:path}",status_code=201)
async def put(key:str,request:Request,authorization:str=Header(default="")):
    target=path(key,authorization)
    if target.exists(): raise HTTPException(409,"Object already exists")
    temp=None
    try:
        with tempfile.NamedTemporaryFile(dir=target.parent,delete=False) as out:
            temp=Path(out.name); size=0
            async for chunk in request.stream():
                size+=len(chunk)
                if size>MAX_ZIP: raise HTTPException(413,"Object too large")
                out.write(chunk)
            out.flush(); os.fsync(out.fileno())
        # Atomic create without overwrite.
        try: os.link(temp,target)
        except FileExistsError: raise HTTPException(409,"Object already exists")
    finally:
        if temp is not None: temp.unlink(missing_ok=True)
    return {"ok":True}

@app.get("/objects/{key:path}")
def get(key:str,authorization:str=Header(default="")):
    target=path(key,authorization)
    if not target.is_file(): raise HTTPException(404,"Not found")
    return FileResponse(target,media_type="application/zip",headers={"Cache-Control":"no-store"})
