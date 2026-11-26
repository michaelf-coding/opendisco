"""Model names: the product names shown for Ubiquiti's short model codes (models.py), AmpliFi
firmware versions, and the summary's family for gear known only by its model.

    python3 -m unittest discover -s tests -v
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from opendisco import core, devicetools, models, records  # noqa: E402


def device(**info):
    return core.Device(key="02:00:00:00:00:01", mac="02:00:00:00:00:01", ips=["192.0.2.10"], info=info)


class ProductNames(unittest.TestCase):
    def test_codes(self):
        for code, name in [("US24PRO", "Switch Pro 24 PoE"), ("USL8LPB", "Switch Lite 8 PoE"),
                           ("USLP8P", "Switch Pro 8 PoE"), ("U5O", "Access Point Outdoor 5"),
                           ("USPPDUP", "Power Distribution Pro"), ("AFi-R", "AmpliFi HD Router"),
                           ("AFi-INS-R", "AmpliFi Instant Router"), ("AFi-ALN-R", "AmpliFi Alien Router"),
                           ("AFi-P-HD", "AmpliFi HD Mesh Point")]:
            self.assertEqual(models.product_name(code), name, code)

    def test_other_lines(self):
        for code, name in [("NBE-5AC-Gen2", "NanoBeam 5AC"), ("LBE-5AC-Gen2", "LiteBeam 5AC"),
                           ("R5AC-PTMP", "Rocket 5AC PTMP"), ("NS-5ACL", "NanoStation 5AC loco"),
                           ("UISP-S-Pro", "UISP Switch Pro"), ("UISP-R-Pro", "UISP Router Pro"),
                           ("ER-X", "EdgeRouter X"), ("ES-24-250W", "EdgeSwitch 24 250W"), ("EP-R6", "EdgePoint R6"),
                           ("AF-5XHD", "airFiber 5XHD"), ("AF60-LR", "airFiber 60 Long-Range"),
                           ("LTU-Rocket", "LTU Rocket"), ("ACB-AC", "airCube AC"), ("UF-Nano", "Fiber Nano")]:
            self.assertEqual(models.product_name(code), name, code)

    def test_product_names_not_codes(self):
        # a model string that's already a product's name is shown as it is
        for name in ("NanoBeam 5AC", "GigaBeam", "LAP-120"):
            self.assertEqual(models.product_name(name), "", name)

    def test_case_and_unknown(self):
        self.assertEqual(models.product_name("afi-r"), "AmpliFi HD Router")
        self.assertEqual(models.product_name("NanoBeam 5AC"), "")
        self.assertEqual(models.product_name(""), "")
        self.assertEqual(models.product_name(None), "")


class DeviceModel(unittest.TestCase):
    def test_code_shown_as_name(self):
        d = device(model="US24PRO")
        self.assertEqual(d.model, "Switch Pro 24 PoE")
        self.assertEqual(d.model_code, "US24PRO")

    def test_airmax_platform_only(self):
        d = device(platform="NBE-5AC-Gen2")
        self.assertEqual((d.model, d.model_code), ("NanoBeam 5AC", "NBE-5AC-Gen2"))
        self.assertEqual(records.family_name(device(platform="NBE-5AC-Gen2")), "airMAX AC")

    def test_name_kept(self):
        d = device(model="NanoBeam 5AC")
        self.assertEqual((d.model, d.model_code), ("NanoBeam 5AC", "NanoBeam 5AC"))

    def test_search_finds_both(self):
        text = records.search_text(device(model="AFi-R"))
        self.assertIn("amplifi hd router", text)
        self.assertIn("afi-r", text)

    def test_backup_match_uses_code(self):
        d = device(model="US24PRO")
        self.assertTrue(devicetools.same_model(d, {"model": "US24PRO"}))
        self.assertFalse(devicetools.same_model(d, {"model": "USL8LPB"}))


class AmpliFiFirmware(unittest.TestCase):
    def test_version_out_of_firmware(self):
        self.assertEqual(device(firmware="AFi-R.4.0.0.0-g0123456789").firmware, "4.0.0.0")
        self.assertEqual(device(firmware="AFi-INS-R.3.6.3").firmware, "3.6.3")

    def test_others_unchanged(self):
        self.assertEqual(device(firmware="XC.qca955x.v8.7.11.46972.220614.0419").firmware, "8.7.11.46972")  # as before
        self.assertEqual(device(firmware="7.4.1").firmware, "7.4.1")


class FamilyByModel(unittest.TestCase):
    def family(self, **kw):
        d = core.Device(key="02:00:00:00:00:02", mac="02:00:00:00:00:02", **kw)
        return records.family_name(d)

    def test_amplifi(self):
        self.assertEqual(self.family(info={"model": "AFi-R", "firmware": "AFi-R.4.0.0.0-g0123456789"}), "AmpliFi")

    def test_airmax_by_lldp_model(self):
        self.assertEqual(self.family(lldp={"platform": "PowerBeam 5AC"}), "airMAX AC")
        self.assertEqual(self.family(lldp={"platform": "NanoBeam 5AC Gen2"}), "airMAX AC")
        self.assertEqual(self.family(lldp={"platform": "NanoStation loco M900"}), "airMAX M")
        self.assertEqual(self.family(lldp={"platform": "Bullet M2"}), "airMAX M")

    def test_unknown_stays_unknown(self):
        self.assertEqual(self.family(lldp={"platform": "Test Switch 24"}), "")
        self.assertEqual(self.family(lldp={"platform": "Rocket"}), "")  # no band to tell M from AC


if __name__ == "__main__":
    unittest.main()
