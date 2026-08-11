# Website

Source for [projectscamshield.pages.dev](https://projectscamshield.pages.dev),
deployed via Cloudflare Pages.

- `index.html` - single-page download site with a Windows/Linux toggle.
  The download buttons expect `ScamShield.zip` and `ScamShieldLinux.zip`
  to be sitting in the same deployed folder (built from `windows/` and
  `linux/` respectively - this repo doesn't include pre-built zips, since
  they're just archives of the platform folders above).
- `latest.json` - the file the app's auto-update checker polls. Bump
  `latest_version` here (and update `download_url`/`notes`) whenever you
  cut a new release; see the platform READMEs for what the app compares
  it against.

No build step - both files can be deployed as-is to any static host.
