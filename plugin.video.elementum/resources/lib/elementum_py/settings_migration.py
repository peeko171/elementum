"""Reset Elementum settings only when the settings schema changes."""

import hashlib
import os
import xml.etree.ElementTree as ET


MARKER_NAME = 'settings-schema.sha256'


def schema_fingerprint(settings_path):
    """Hash setting definitions, including IDs, types, defaults and options."""
    root = ET.parse(settings_path).getroot()
    digest = hashlib.sha256()
    for setting in root.iter('setting'):
        # ElementTree's serialization includes child options and all attributes.
        digest.update(ET.tostring(setting, encoding='utf-8'))
        digest.update(b'\n')
    return digest.hexdigest()


def apply_settings_schema(addon, settings_path, profile_path):
    """Apply defaults once when the installed settings schema differs.

    A missing marker is treated as an upgrade from the pre-migration schema,
    so existing installations receive the new defaults once. New installations
    already have defaults; setting them again is harmless.
    """
    fingerprint = schema_fingerprint(settings_path)
    os.makedirs(profile_path, exist_ok=True)
    marker = os.path.join(profile_path, MARKER_NAME)

    try:
        with open(marker, 'r', encoding='ascii') as handle:
            previous = handle.read().strip()
    except OSError:
        previous = ''

    if previous == fingerprint:
        return False

    root = ET.parse(settings_path).getroot()
    for setting in root.iter('setting'):
        setting_id = setting.get('id')
        if not setting_id:
            continue
        default = setting.get('default', '')
        result = addon.setSetting(setting_id, default)
        if result is False:
            raise RuntimeError('Kodi could not reset setting: ' + setting_id)

    temporary = marker + '.tmp'
    with open(temporary, 'w', encoding='ascii') as handle:
        handle.write(fingerprint + '\n')
    os.replace(temporary, marker)
    return True
