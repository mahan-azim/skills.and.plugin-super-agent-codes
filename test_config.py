import unittest, io, zipfile
from config_store import *
def archive(name="SKILL.md",content="---\nname: test\ndescription: Tests\n---\nSafe"):
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,"w") as z: z.writestr(zipfile.ZipInfo(name,(2020,1,1,0,0,0)),content)
    return buf.getvalue()
class ConfigTests(unittest.TestCase):
    def config(self):
        return {"STORAGE_CLOUDFLARE_ENABLED_0":True,"STORAGE_CLOUDFLARE_ENDPOINT_0":"https://storage.example","STORAGE_CLOUDFLARE_BUCKET_0":"skills","STORAGE_CLOUDFLARE_ACCESS_KEY_0":"fake","STORAGE_CLOUDFLARE_SECRET_KEY_0":"fake","STORAGE_CLOUDFLARE_MAX_BYTES_0":100}
    def test_default_off(self): self.assertEqual(accounts({}),[])
    def test_single(self): self.assertEqual(accounts(self.config())[0].id,"cloudflare-0")
    def test_multi_denied(self):
        c=self.config(); c["STORAGE_CLOUDFLARE_ENABLED_1"]=True
        with self.assertRaises(ValueError): accounts(c)
        c["STORAGE_ALLOW_MULTIPLE_ACCOUNTS_CLOUDFLARE"]=True
        with self.assertRaises(ValueError): accounts(c)
    def test_private_sia_endpoint_only(self):
        c={k.replace("CLOUDFLARE","SIA"):v for k,v in self.config().items()}
        c["STORAGE_SIA_ENDPOINT_0"]="http://sia-s3d.railway.internal:8000"
        self.assertEqual(accounts(c)[0].provider,"SIA")
        for url in ("http://outside.test:8000","http://sia-s3d.railway.internal:8001","http://sia-s3d.railway.internal:8000/path"):
            c["STORAGE_SIA_ENDPOINT_0"]=url
            with self.assertRaises(ValueError): accounts(c)
        c=self.config(); c["STORAGE_CLOUDFLARE_ENDPOINT_0"]="http://sia-s3d.railway.internal:8000"
        with self.assertRaises(ValueError): accounts(c)
    def test_upload_volume_private_and_reserved(self):
        c={"STORAGE_UPLOAD_VOLUME_ENABLED_0":True,"STORAGE_UPLOAD_VOLUME_ENDPOINT_0":"http://skills.and.plugin-super-agent-upload.railway.internal:8081","STORAGE_UPLOAD_VOLUME_TYPE_0":"node","STORAGE_UPLOAD_VOLUME_NODE_TOKEN_0":"x"*64,"STORAGE_UPLOAD_VOLUME_MAX_BYTES_0":4000000000}
        self.assertEqual(accounts(c)[0].provider,"UPLOAD_VOLUME")
        for bad in ("http://other.railway.internal:8081","https://outside.test","http://skills.and.plugin-super-agent-upload.railway.internal:8080"):
            with self.assertRaises(ValueError): accounts(dict(c,STORAGE_UPLOAD_VOLUME_ENDPOINT_0=bad))
        with self.assertRaises(ValueError): accounts(dict(c,STORAGE_UPLOAD_VOLUME_MAX_BYTES_0=5000000000))
    def test_account_volume_private_and_reserved(self):
        c={"STORAGE_ACCOUNT_VOLUME_ENABLED_0":True,"STORAGE_ACCOUNT_VOLUME_ENDPOINT_0":"http://super-agent-2027.railway.internal:8081","STORAGE_ACCOUNT_VOLUME_TYPE_0":"node","STORAGE_ACCOUNT_VOLUME_NODE_TOKEN_0":"x"*64,"STORAGE_ACCOUNT_VOLUME_MAX_BYTES_0":4000000000}
        self.assertEqual(accounts(c)[0].provider,"ACCOUNT_VOLUME")
        self.assertEqual(accounts(c)[0].priority,80)
        for bad in ("http://other.railway.internal:8081","https://outside.test","http://super-agent-2027.railway.internal:8080"):
            with self.assertRaises(ValueError): accounts(dict(c,STORAGE_ACCOUNT_VOLUME_ENDPOINT_0=bad))
        with self.assertRaises(ValueError): accounts(dict(c,STORAGE_ACCOUNT_VOLUME_MAX_BYTES_0=5000000000))
    def test_limits(self):
        a=accounts(self.config()); self.assertIsNone(select_storage(a,{"cloudflare-0":95},6)); self.assertEqual(select_storage(a,{},100).id,"cloudflare-0")
    def test_priority_and_volume(self):
        from unittest.mock import patch
        c=self.config(); c.update({"STORAGE_VOLUME_ENABLED_0":True,"STORAGE_VOLUME_MAX_BYTES_0":4000000000})
        items=accounts(c)
        self.assertEqual(select_storage(items,{},10).provider,"CLOUDFLARE")
        with patch("config_store.volume_has_space",return_value=True):
            self.assertEqual(select_storage(items,{"cloudflare-0":100},10).provider,"VOLUME")
        with patch("config_store.volume_has_space",return_value=False):
            self.assertIsNone(select_storage(items,{"cloudflare-0":100},10))
        c["STORAGE_VOLUME_MAX_BYTES_0"]=5000000000
        with self.assertRaises(ValueError): accounts(c)
    def test_zip(self): self.assertEqual(len(validate_zip(archive())),64)
    def test_traversal(self):
        with self.assertRaises(ValueError): validate_zip(archive("../SKILL.md"))
    def test_no_manifest(self):
        with self.assertRaises(ValueError): validate_zip(archive("README.md"))
    def test_plan(self): self.assertEqual(plan_limits({})["free"],104857600)
if __name__=="__main__": unittest.main()
