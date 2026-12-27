import os, json, re, io, zipfile, stat, hashlib, shutil
from pathlib import PurePosixPath
from dataclasses import dataclass
from urllib.parse import urlsplit

PROVIDERS = ("RAILWAY", "SIA", "IBM", "CLOUDFLARE", "ORACLE", "VOLUME", "UPLOAD_VOLUME", "ACCOUNT_VOLUME")
# Prefer dedicated private object storage over the single local disk.
VOLUME_ROOT = "/data/skills-objects"
PRIORITIES = {name:(i+1)*10 for i,name in enumerate(PROVIDERS)}
MAX_ZIP = 16 * 1024**2
MAX_EXPANDED = 128 * 1024**2

@dataclass(frozen=True)
class Account:
    provider: str
    index: int
    kind: str
    endpoint: str
    bucket: str
    access_key: str
    secret_key: str
    region: str
    node_token: str
    limit: int
    priority: int = 0
    @property
    def id(self): return f"{self.provider.lower()}-{self.index}"

def load_config():
    raw = os.getenv("SKILLS_CONFIG_JSON")
    path = os.getenv("SKILLS_CONFIG_PATH")
    if raw: config=json.loads(raw)
    elif path:
        with open(path, encoding="utf-8") as file: config=json.load(file)
    else: config={}
    for key,value in os.environ.items():
        if key=="GOOGLE_CLIENT_ID" or key.startswith("STORAGE_"):
            if re.search(r"(?:ENABLED_\d+|ALLOW_MULTIPLE_ACCOUNTS_[A-Z]+)$",key):
                config[key]=value.lower()=="true"
            elif re.search(r"(?:MAX_BYTES|PRIORITY)_\d+$",key): config[key]=int(value)
            else: config[key]=value
    return config

def accounts(config):
    result = []
    for provider in PROVIDERS:
        prefix = f"STORAGE_{provider}_"
        indexes = sorted(int(m.group(1)) for k,v in config.items()
                         if v is True and (m := re.fullmatch(prefix + r"ENABLED_(\d+)", k)))
        if not indexes: continue
        if indexes != [0]:
            allowed = provider not in ("RAILWAY","VOLUME","UPLOAD_VOLUME","ACCOUNT_VOLUME") and config.get("STORAGE_ALLOW_MULTIPLE_ACCOUNTS_"+provider) is True
            if len(indexes)>1 and not allowed:
                raise ValueError(f"{provider}: multiple accounts are disabled")
            if not allowed or any(config.get(prefix+f"ACCOUNT_TYPE_{i}") != "paid"
                                  or not config.get(prefix+f"MULTI_ACCOUNT_APPROVAL_{i}")
                                  for i in indexes):
                raise ValueError(f"{provider}: numbered accounts require legitimate paid accounts and documented provider permission; never stack free quotas")
        for i in indexes:
            def val(name, default=""): return config.get(prefix+f"{name}_{i}", default)
            priority=val("PRIORITY",PRIORITIES[provider])
            if type(priority) is not int or not 1<=priority<=1000: raise ValueError("Invalid storage priority")
            if provider=="VOLUME":
                limit=val("MAX_BYTES",0)
                if type(limit) is not int or not 0<limit<=4000000000: raise ValueError("Volume limit must preserve 1 GB of the 5 GB volume")
                result.append(Account(provider,i,"volume",VOLUME_ROOT,"","","","","",limit,priority))
                continue
            endpoint = val("ENDPOINT")
            url = urlsplit(endpoint)
            # Railway private networking encrypts traffic between services with WireGuard.
            # The exception is deliberately limited to the dedicated, internal Sia gateway.
            private_sia = provider == "SIA" and endpoint.rstrip("/") == "http://sia-s3d.railway.internal:8000"
            private_upload = provider == "UPLOAD_VOLUME" and endpoint.rstrip("/") in ("http://skills.and.plugin-super-agent-upload.railway.internal:8081","http://skills-and-plugin-super-agent-upload.railway.internal:8081","http://skillsandplugin-super-agent-uplo.railway.internal:8081")
            private_account = provider == "ACCOUNT_VOLUME" and endpoint.rstrip("/") == "http://super-agent-2027.railway.internal:8081"
            if provider in ("UPLOAD_VOLUME","ACCOUNT_VOLUME") and not (private_upload or private_account): raise ValueError("Volume requires its dedicated private node")
            if (url.scheme != "https" and not private_sia and not private_upload and not private_account) or not url.hostname or url.username or url.password or url.query or url.fragment:
                raise ValueError(f"{provider}: HTTPS endpoint required")
            kind=val("TYPE","s3")
            if kind not in ("s3","node") or (provider not in ("ORACLE","UPLOAD_VOLUME","ACCOUNT_VOLUME") and kind=="node") or (provider in ("UPLOAD_VOLUME","ACCOUNT_VOLUME") and kind!="node"):
                raise ValueError(f"{provider}: invalid storage type")
            if kind=="s3" and not all((val("BUCKET"),val("ACCESS_KEY"),val("SECRET_KEY"))):
                raise ValueError(f"{provider}: missing S3 credentials")
            if kind=="node" and len(val("NODE_TOKEN"))<32: raise ValueError("Private storage node token required")
            limit=val("MAX_BYTES",0)
            if type(limit) is not int or limit<=0: raise ValueError(f"{provider}: capacity must be positive")
            if provider in ("UPLOAD_VOLUME","ACCOUNT_VOLUME") and limit>4000000000: raise ValueError("Upload volume must preserve 1 GB of its 5 GB volume")
            a=Account(provider,i,kind,endpoint.rstrip("/"),val("BUCKET"),val("ACCESS_KEY"),
                      val("SECRET_KEY"),val("REGION","auto"),val("NODE_TOKEN"),limit,priority)
            if any(x.endpoint==a.endpoint and x.bucket==a.bucket for x in result):
                raise ValueError("duplicate storage destination")
            result.append(a)
    return result

def plan_limits(config):
    raw=config.get("PLANS",[{"id":"free","enabled":True,"quota_bytes":104857600}])
    enabled={}
    for p in raw:
        if p.get("enabled") is True:
            if not isinstance(p.get("id"),str) or type(p.get("quota_bytes")) is not int or p["quota_bytes"]<=0:
                raise ValueError("invalid plan")
            enabled[p["id"]]=p["quota_bytes"]
    if "free" not in enabled: raise ValueError("free plan missing")
    return enabled

def validate_zip(data):
    if not data or len(data)>MAX_ZIP: raise ValueError("ZIP size limit")
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            seen=set(); manifest=[]; total=0
            if len(z.infolist())>500: raise ValueError("too many entries")
            for f in z.infolist():
                name=f.filename
                p=PurePosixPath(name)
                if (not name or name.startswith("/") or "\\" in name or ":" in name or
                    ".." in p.parts or any(ord(c)<32 for c in name) or
                    stat.S_ISLNK(f.external_attr>>16) or f.flag_bits&1):
                    raise ValueError("unsafe archive entry")
                normalized=str(p).casefold()
                if normalized in seen: raise ValueError("duplicate archive entry")
                seen.add(normalized)
                if f.is_dir(): continue
                total += f.file_size
                if total>MAX_EXPANDED: raise ValueError("expanded ZIP size limit")
                if p.name=="SKILL.md": manifest.append(f)
                # Read only; never extract or run code. Validate CRC and actual size.
                read=0
                with z.open(f) as stream:
                    while chunk:=stream.read(65536):
                        read+=len(chunk)
                        if read>f.file_size or read>MAX_EXPANDED: raise ValueError("invalid expanded size")
                if read!=f.file_size: raise ValueError("invalid archive")
            if len(manifest)!=1 or len(PurePosixPath(manifest[0].filename).parts)>2 or manifest[0].file_size>65536:
                raise ValueError("exactly one root SKILL.md required")
            text=z.read(manifest[0]).decode("utf-8")
            if not text.startswith("---") or not re.search(r"(?m)^name\s*:",text) or not re.search(r"(?m)^description\s*:",text):
                raise ValueError("SKILL.md metadata required")
    except (zipfile.BadZipFile,RuntimeError,UnicodeError,NotImplementedError) as err:
        raise ValueError("invalid ZIP") from err
    return hashlib.sha256(data).hexdigest()

def volume_has_space(account,size):
    # Never silently write to ephemeral disk if the Railway mount is missing.
    try:
        if not os.path.ismount("/data"): return False
        return shutil.disk_usage("/data").free >= size + 1000000000
    except OSError: return False

def select_storage(configured, used, size):
    ordered=sorted(configured,key=lambda a:(a.priority or PRIORITIES.get(a.provider,100),a.index))
    return next((a for a in ordered if size<=a.limit-used.get(a.id,0) and (a.kind!="volume" or volume_has_space(a,size))), None)
