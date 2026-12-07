import tempfile
import unittest
from pathlib import Path

from configure_pi import BLOCK, apply_config, build_config


class PiConfigTests(unittest.TestCase):
    def test_preserves_unrelated_settings_and_disables_conflicts(self):
        original = ("# Existing settings\n[all]\ndtparam=audio=on,spi=on,i2c_arm=on # keep audio\n"
                    "dtparam=i2c=on\ndtoverlay=vc4-kms-v3d\n"
                    "dtoverlay=spi0-2cs\ndtoverlay=i2c-gpio,bus=3\n"
                    "dtoverlay=dht11,gpiopin=4\ndtoverlay=w1-gpio\n")
        new = build_config(original)
        self.assertIn("dtparam=audio=on,spi=off,i2c_arm=off # keep audio", new)
        self.assertIn("dtparam=i2c=off", new)
        self.assertIn("\ndtoverlay=vc4-kms-v3d\n", new)
        self.assertIn("# Disabled for Smart Classroom wiring: dtoverlay=spi0-2cs", new)
        self.assertIn(BLOCK, new)
        self.assertNotIn("\ndtoverlay=w1-gpio\n", new)
        self.assertEqual(build_config(new), new)

    def test_preserves_conditional_sections_and_other_parameters(self):
        new = build_config("[pi4]\nmax_framebuffers=2\n[all]\ndtparam=i2c_arm_baudrate=100000\n")
        self.assertIn("[pi4]\nmax_framebuffers=2\n[all]", new)
        self.assertIn("dtparam=i2c_arm_baudrate=100000", new)

    def test_backup_matches_original_and_second_run_is_noop(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.txt"
            original = "[all]\ndtparam=spi=on\n"
            config.write_text(original)
            backup = apply_config(config)
            self.assertEqual(backup.read_text(), original)
            self.assertIn(BLOCK, config.read_text())
            self.assertIsNone(apply_config(config))

    def test_includes_and_malformed_managed_blocks_abort_without_writes(self):
        for text in ("include usercfg.txt\n", "# BEGIN SMARTCLASS CUSTOM GPIO\n"):
            with tempfile.TemporaryDirectory() as directory:
                config = Path(directory) / "config.txt"
                config.write_text(text)
                with self.assertRaises(ValueError):
                    apply_config(config)
                self.assertEqual(config.read_text(), text)
                self.assertEqual(list(Path(directory).iterdir()), [config])


if __name__ == "__main__":
    unittest.main()
