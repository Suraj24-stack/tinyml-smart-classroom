import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import db
from sensor_controls import SensorControls


class SensorControlsTests(unittest.TestCase):
    def test_confirmation_filters_brief_active_signal_and_clears_immediately(self):
        controls = SensorControls()
        controls.configure({'motion_confirmation': 2, 'sound_confirmation': 3})
        self.assertFalse(controls.observe('motion', 1))
        self.assertFalse(controls.observe('motion', 0))
        self.assertFalse(controls.observe('motion', 1))
        self.assertTrue(controls.observe('motion', 1))
        self.assertFalse(controls.observe('motion', 0))
        self.assertFalse(controls.observe('sound', 1))
        self.assertFalse(controls.observe('sound', 1))
        self.assertTrue(controls.observe('sound', 1))

    def test_unknown_breaks_confirmation_streak_and_stays_unknown(self):
        controls = SensorControls()
        controls.configure({'sound_confirmation': 2})
        self.assertFalse(controls.observe('sound', 1))
        self.assertIsNone(controls.observe('sound', None))
        self.assertFalse(controls.observe('sound', 1))

    def test_polarity_and_validation(self):
        controls = SensorControls()
        controls.configure({'sound_active_high': False})
        self.assertFalse(controls.observe('sound', 1))
        self.assertTrue(controls.observe('sound', 0))
        for settings in ({'sound_confirmation':0}, {'sound_confirmation':6},
                         {'sound_confirmation':True}, {'motion_active_high':1}, {'intensity':50}):
            with self.assertRaises(ValueError): controls.configure(settings)

    def test_settings_survive_database_reload_without_changing_other_data(self):
        controls = SensorControls()
        settings = controls.configure({'sound_confirmation': 3, 'sound_active_high': False})
        with tempfile.TemporaryDirectory() as tmp, patch.object(db, 'DB_PATH', str(Path(tmp,'db.sqlite'))):
            db.init()
            db.save_sensor_controls(settings)
            restored = SensorControls()
            restored.configure(db.load_sensor_controls())
            self.assertEqual(restored.settings(), settings)
