import sqlite3, tempfile, unittest
from pathlib import Path
from unittest.mock import patch, Mock
from botocore.exceptions import ClientError
from config_store import Account, validate_zip
import app as service

class StorageIntegrationTests(unittest.TestCase):
    def test_probe_create_and_read(self):
        data=service.sia_probe_payload()
        validate_zip(data)
        client=Mock()
        client.head_object.side_effect=ClientError({"Error":{"Code":"404"}},"HeadObject")
        account=Account("SIA",0,"s3","http://sia-s3d.railway.internal:8000","synthetic","fake","fake","us-east-1","",1000000)
        with patch.object(service,"s3_client",return_value=client),patch.object(service,"backend",return_value=data):
            self.assertTrue(service.sia_probe(account))
        self.assertEqual(client.put_object.call_count,1)
        self.assertEqual(client.put_object.call_args.kwargs["IfNoneMatch"],"*")
        self.assertTrue(client.put_object.call_args.kwargs["Key"].startswith("_diagnostics/"))
        client.reset_mock();client.head_object.side_effect=None
        with patch.object(service,"s3_client",return_value=client),patch.object(service,"backend",return_value=data):
            self.assertTrue(service.sia_probe(account))
        client.put_object.assert_not_called()
        with patch.object(service,"s3_client",return_value=client),patch.object(service,"backend",return_value=b"bad"):
            self.assertFalse(service.sia_probe(account))
        client.put_object.assert_not_called()
    def test_plugins_database_separate(self):
        with tempfile.TemporaryDirectory() as temp:
            dev={k:str(Path(temp)/(k+".db")) for k in ("auth","skills","plugins")}
            with patch.object(service,"DB",{"auth":"","skills":"","plugins":""}),patch.object(service,"DEV",dev),patch.object(service,"ACCOUNTS",[]):
                service.init()
                with service.tx("plugins") as sql:
                    sql("INSERT INTO plugin_catalog (id,owner_id,name,connection_type) VALUES (?,?,?,?)",("fixture","U1","Synthetic","mcp"))
                    sql("INSERT INTO plugin_logos VALUES (?,?,?,?,?,?)",("fixture","image/png","railway-0","logos/synthetic.png","a"*64,10))
                    self.assertEqual(sql("SELECT name FROM plugin_catalog").fetchone()[0],"Synthetic")
                with service.tx("plugins") as sql:
                    with self.assertRaises(sqlite3.IntegrityError):
                        sql("INSERT INTO plugin_logos VALUES (?,?,?,?,?,?)",("other","image/png","railway-0","logos/large.png","b"*64,262145))
                with service.tx("skills") as sql:
                    self.assertIsNone(sql("SELECT name FROM sqlite_master WHERE name='plugin_catalog'").fetchone())
if __name__=="__main__": unittest.main()
