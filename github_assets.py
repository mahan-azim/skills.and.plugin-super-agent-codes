"""Read only curated connector images from one private repository; no credentials reach clients."""
import base64, json, os, re, threading, time
from xml.etree import ElementTree
from datetime import datetime

REPO = "mahan-azim/super-agent-connector-assets"
MAX_IMAGE = 262144
API = "https://api.github.com"
_lock = threading.Lock()
_cached = ("", 0.0, "")

class AssetUnavailable(Exception): pass
class AssetMissing(Exception): pass
class AssetInvalid(Exception): pass

def _b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=")
def _jwt(app_id, pem):
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    key=serialization.load_pem_private_key(pem.encode(), password=None)
    if not isinstance(key, rsa.RSAPrivateKey): raise AssetUnavailable()
    now=int(time.time())
    unsigned=_b64(b'{"alg":"RS256","typ":"JWT"}')+b"."+_b64(json.dumps({"iat":now-60,"exp":now+540,"iss":app_id},separators=(",",":")).encode())
    return (unsigned+b"."+_b64(key.sign(unsigned,padding.PKCS1v15(),hashes.SHA256()))).decode()

def _headers(token, raw=False):
    return {"Authorization":"Bearer "+token,"Accept":"application/vnd.github.raw+json" if raw else "application/vnd.github+json","X-GitHub-Api-Version":"2022-11-28"}

def _token(session):
    global _cached
    app_id=os.environ.get("ASSETS_GITHUB_APP_ID","").strip()
    installation=os.environ.get("ASSETS_GITHUB_INSTALLATION_ID","").strip()
    pem=os.environ.get("ASSETS_GITHUB_PRIVATE_KEY","").strip().replace("\\n","\n")
    repo=os.environ.get("ASSETS_GITHUB_REPO","")
    if not re.fullmatch(r"[1-9][0-9]{0,20}",app_id) or not re.fullmatch(r"[1-9][0-9]{0,20}",installation) or not pem or repo!=REPO: raise AssetUnavailable()
    identity=app_id+":"+installation
    with _lock:
        if _cached[2]==identity and _cached[1]>time.time()+60: return _cached[0]
        try:
            with session.post(API+"/app/installations/"+installation+"/access_tokens",headers=_headers(_jwt(app_id,pem)),json={"repositories":[REPO.split("/")[1]],"permissions":{"contents":"read"}},timeout=(5,10),allow_redirects=False) as response:
                if response.status_code!=201: raise AssetUnavailable()
                body=response.json()
            token=body["token"]
            expiry=datetime.fromisoformat(body["expires_at"].replace("Z","+00:00")).timestamp()
            if not isinstance(token,str) or not token or expiry<time.time()+60: raise AssetUnavailable()
            _cached=(token, min(expiry,time.time()+3300),identity)
            return token
        except Exception: raise AssetUnavailable() from None

SVG_TAGS={"svg","g","path","rect","circle","ellipse","line","polyline","polygon","defs","linearGradient","radialGradient","stop","clipPath","title","desc"}
def _svg_safe(data):
    if re.search(br"<!|<\?",data): return False
    try: root=ElementTree.fromstring(data)
    except ElementTree.ParseError: return False
    if root.tag!="{http://www.w3.org/2000/svg}svg": return False
    for elem in root.iter():
        if not elem.tag.startswith("{http://www.w3.org/2000/svg}") or elem.tag.rsplit("}",1)[-1] not in SVG_TAGS: return False
        for key,value in elem.attrib.items():
            name=key.lower()
            if "}" in key or name.startswith("on") or name in {"href","style","src"}: return False
            if re.search(r"(?i)javascript:|data:|https?:|@import|expression\(",value): return False
            if "url(" in value.lower() and not re.fullmatch(r"url\(#[A-Za-z0-9_-]+\)", value): return False
    return True

def _validate(data, ext):
    if not data or len(data)>MAX_IMAGE: raise AssetInvalid()
    if ext=="png" and data.startswith(b"\x89PNG\r\n\x1a\n"): return "image/png"
    if ext in ("jpg","jpeg") and data.startswith(b"\xff\xd8\xff"): return "image/jpeg"
    if ext=="svg" and _svg_safe(data): return "image/svg+xml"
    raise AssetInvalid()

def fetch_logo(slug, filename):
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}",slug) or not re.fullmatch(r"logo\.(png|jpg|jpeg|svg)",filename): raise AssetInvalid()
    import requests
    try:
        with requests.Session() as session:
            session.trust_env=False
            token=_token(session)
            url=API+"/repos/"+REPO+"/contents/connectors/"+slug+"/"+filename
            with session.get(url,headers=_headers(token,True),timeout=(5,15),stream=True,allow_redirects=False) as response:
                if response.status_code==404: raise AssetMissing()
                if response.status_code!=200: raise AssetUnavailable()
                chunks=[]; total=0
                for chunk in response.iter_content(16384):
                    total+=len(chunk)
                    if total>MAX_IMAGE: raise AssetInvalid()
                    chunks.append(chunk)
            data=b"".join(chunks)
        return data,_validate(data,filename.rsplit(".",1)[-1])
    except (AssetInvalid, AssetMissing, AssetUnavailable): raise
    except Exception: raise AssetUnavailable() from None

def check_reader():
    """Verify permission to the exact repository; log nothing sensitive."""
    import requests
    try:
        with requests.Session() as session:
            session.trust_env=False
            with session.get(API+"/repos/"+REPO,headers=_headers(_token(session)),timeout=(5,10),allow_redirects=False) as response:
                return response.status_code==200
    except Exception: return False
