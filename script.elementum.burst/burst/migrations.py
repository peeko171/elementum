# -*- coding: utf-8 -*-

"""One-time settings changes for installations that keep their own saved values.

Changing a default in resources/settings.xml only reaches a fresh install: Kodi
writes every default into the profile on first use, so an existing profile keeps
the old value forever. These migrations change that value once and leave a
marker, so a choice made later in the settings dialog is never touched again.
"""

import os

import xbmcvfs

from elementum.provider import get_setting, set_setting, log

# Bump the id (or add a new one) to make a change reach existing profiles again.
MIGRATION_ID = 'custom-dns-default'

CHANGES = (
    # Resolve through dns_public_list instead of the platform resolver, which on
    # Android can stall for tens of seconds per blocked provider host.
    ('use_custom_dns', 'true'),
    # With custom DNS on, OpenNIC would fetch a server list from its API on every
    # provider run, adding a network dependency to the very path this fixes.
    ('use_opennic_dns', 'false'),
)


def _profile_path():
    profile = xbmcvfs.translatePath('special://profile/addon_data/script.elementum.burst')
    if not os.path.isdir(profile):
        profile = xbmcvfs.translatePath('special://temp')
    return os.path.join(profile, 'settings-migrations.txt')


def _applied():
    try:
        with open(_profile_path(), 'r', encoding='utf-8') as handle:
            return handle.read().split()
    except (OSError, ValueError):
        return []


def apply():
    """Apply the pending setting changes once, then record that they are done."""
    applied = _applied()
    if MIGRATION_ID in applied:
        return False

    path = _profile_path()
    try:
        for setting_id, value in CHANGES:
            if get_setting(setting_id, str) == value:
                continue
            if set_setting(setting_id, value) is False:
                raise RuntimeError('Kodi could not save setting: ' + setting_id)
            log.info("Set %s to %s once for existing profiles" % (setting_id, value))

        with open(path, 'a', encoding='utf-8') as handle:
            handle.write(MIGRATION_ID + '\n')
    except Exception as error:
        # A failed migration must not stop a search; it is retried next run.
        log.error("Settings migration %s failed: %s" % (MIGRATION_ID, repr(error)))
        return False
    return True
