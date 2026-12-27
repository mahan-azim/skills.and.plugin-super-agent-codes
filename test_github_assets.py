import unittest
import github_assets as g

class GithubAssetsTests(unittest.TestCase):
    def test_paths_rejected(self):
        for slug, file in [("../secret","logo.png"),("gmail","../private.pem"),("gmail","logo.exe"),("gmail/other","logo.svg")]:
            with self.assertRaises(g.AssetInvalid): g.fetch_logo(slug,file)
    def test_safe_svg(self):
        self.assertEqual(g._validate(b'<svg xmlns="http://www.w3.org/2000/svg"><path d="M0 0"/></svg>',"svg"),"image/svg+xml")
        for svg in (b'<svg xmlns="http://www.w3.org/2000/svg"><script/></svg>',b'<svg xmlns="http://www.w3.org/2000/svg" onload="bad"/>',b'<!DOCTYPE svg><svg/>'):
            with self.assertRaises(g.AssetInvalid): g._validate(svg,"svg")
    def test_content_bounds(self):
        self.assertEqual(g._validate(b"\x89PNG\r\n\x1a\n","png"),"image/png")
        with self.assertRaises(g.AssetInvalid): g._validate(b"x"*(g.MAX_IMAGE+1),"png")
