# Peeko171 Kodi Add-on Repository

This repository contains source for Elementum, Burst, and a Kodi repository installer.

## Repository layout

- `repository.peeko171-1.0.0.zip` — install this ZIP in Kodi first.
- `repository/addons.xml` — Kodi add-on catalog.
- `repository/addons.xml.md5` — catalog checksum.
- `repository/plugin.video.elementum/` — versioned Elementum packages.
- `repository/script.elementum.burst/` — versioned Burst packages.

## Installation

1. Download and install `repository.peeko171-1.0.0.zip` in Kodi using **Install from zip file**.
2. Open **Install from repository**.
3. Select **Peeko171 Add-on Repository** and install the add-ons.

The repository installer reads its catalog and package URLs from the public raw-content URLs for this GitHub repository.

## Publishing requirement

The GitHub repository must be publicly readable for a normal Kodi installation. This repository is currently private, so the generated repository URLs will not be reachable by Kodi until the repository is made public or the `repository/` output is hosted on another public static host.

## Builds

GitHub Actions validates Python syntax, packages both add-ons, generates the catalog and checksum, and builds the repository-installer ZIP whenever the add-on sources change.
