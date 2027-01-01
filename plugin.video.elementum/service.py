import os
import sys

import xbmc
import xbmcaddon
import xbmcvfs
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'resources', 'site-packages'))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'resources', 'lib'))
from elementum_py.kodi_service import run
from elementum_py.settings_migration import apply_settings_schema

if __name__ == '__main__':
    addon = xbmcaddon.Addon('plugin.video.elementum')
    settings_path = os.path.join(addon.getAddonInfo('path'), 'resources', 'settings.xml')
    profile_path = xbmcvfs.translatePath(addon.getAddonInfo('profile'))
    try:
        if apply_settings_schema(addon, settings_path, profile_path):
            xbmc.log('Elementum: settings schema changed; all add-on settings reset to defaults', xbmc.LOGNOTICE)
    except Exception as error:
        xbmc.log('Elementum: settings migration failed: {}'.format(error), xbmc.LOGERROR)
    run()
