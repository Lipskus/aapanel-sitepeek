# SitePeek for aaPanel

SitePeek helps you find which website was busy when your server slowed down. Start with a time window, inspect traffic and HTTP errors, then compare them with PHP slow traces and database activity. You can export the findings as JSON.

**0.9.3 is a pre-release for test servers.** Take a restorable snapshot first. Large site inventories can make scans slow. Direct App Store connectivity and startup under the standard panel service still need wider testing.

## Install

1. Download **SitePeek-0.9.3.zip** and **SHA256SUMS** from [Releases](https://github.com/Lipskus/aapanel-sitepeek/releases). GitHub's automatic source archives are not installable plugins.
2. Run `sha256sum -c SHA256SUMS` in the download directory. Stop if verification fails.
3. Sign in as the aaPanel administrator. Use the local plugin import option in App Store to upload the ZIP intact. Avoid concurrent plugin operations.
4. Open SitePeek and check source coverage before interpreting the charts. Appearance follows aaPanel.

Remove it through aaPanel's plugin manager. If removal or an upgrade fails, restore your snapshot. Only use the in-app 0.9.2 rollback suggestion if you already have a verified earlier package.

## Reading the results

- Nginx, Apache and OpenLiteSpeed support depends on recognizable site configuration and existing logs. Missing coverage does not mean zero traffic.
- Shared PHP-FPM pools cannot give exact per-domain CPU or RAM totals. A stack trace shows where PHP was sampled. Time overlap with SQL does not establish a cause. LSAPI does not expose PHP-FPM status.
- Diagnostics read local data without editing web server configuration. Review exported reports before sharing them. Redact domains, paths and log details from issue reports.

## Build and test

On Linux with Python 3.12, Git and Bash, run the following from the source directory.

```sh
python3 -B -m unittest discover -s tests
git clone https://github.com/Lipskus/aapanel-plugin-devkit.git devkit
git -C devkit checkout --detach 79ee73363b5f8a6bc75d73396b3299c40078a470
python3 tools/build_host.py devkit SitePeek-0.9.3.zip
python3 tools/verify_zip.py SitePeek-0.9.3.zip
```

[Changes](CHANGELOG.md) · [MPL 2.0 and 0BSD icon](LICENSING.md)
