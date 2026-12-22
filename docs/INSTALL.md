# Installing Sweep

For anyone installing Sweep on a Mac. No developer tools needed.

## Before you start

- **macOS 14 (Sonoma) or later.** Apple menu → About This Mac shows your version.
- Apple Silicon or Intel. Both work.

## 1. Download

Go to the [Releases page](https://github.com/Udhayveer101/Sweep/releases) and download the
`.dmg` of the newest release.

## 2. Install

1. Double-click the downloaded disk image. If macOS refuses to open the image itself, allow it the
   same way as the app, in step 3.
2. A window opens with the Sweep icon and an Applications folder.
3. Drag **Sweep** onto **Applications**.
4. Eject the disk image (click the ⏏ next to "Sweep" in the Finder sidebar).

## 3. First launch

Sweep is signed with an Apple Developer ID certificate but is **not notarized**: the build is not
sent to Apple. macOS therefore blocks the first open of a copy downloaded in a browser. To allow
it, once:

1. Open Sweep from Applications. macOS says it cannot verify it. Close the message; do not choose
   **Move to Trash**.
2. Open **System Settings → Privacy & Security**, scroll to **Security**, and click **Open Anyway**
   beside the line about Sweep.
3. Confirm with your password or Touch ID, and open Sweep.

The **Open Anyway** button is offered for about an hour after step 1. If it is gone, do step 1
again. Do this only for a copy from the Releases page above, and leave Gatekeeper on.

### Updates

Sweep looks for a newer release once a day. When you click **Update**, it downloads it, checks the
published checksum and the developer's signature, replaces itself and reopens. None of the steps
above are needed. If Sweep cannot replace itself where it is, it opens the new disk image for you
to drag over the old copy, and macOS then asks for the steps above once more.

**If you have 1.1.0 or earlier**, it has no updater. Install 1.2.0 by hand once, as above,
replacing the old app.

## 4. Permissions

The first time Sweep scans, macOS may ask for access to your **Desktop**, **Documents**, and
**Downloads** folders. Sweep asks for these because it looks there for old installers, old
screenshots, and large files you have not opened in a long time. Click **Allow**, or don't;
Sweep still works and simply finds less.

### Full Disk Access is optional

Some caches and logs are hidden from apps unless you grant Full Disk Access. Sweep does not
require it and never nags for it. If a scan reports folders it could not read and you want
those included:

1. **System Settings → Privacy & Security → Full Disk Access**
2. Click **+**, choose **Sweep** from Applications, and switch it on.
3. Quit and reopen Sweep.

You can revoke it at any time in the same place.

## 5. Using it

1. Open Sweep. Click **Scan**.
2. Wait for the scan. You can cancel at any point.
3. Review the results. **Only items Sweep considers safe are pre-selected.** Anything it is
   unsure about, and anything you created yourself, is listed but never ticked for you.
4. Click any item to see exactly why Sweep flagged it.
5. Click **Clean…** and confirm. Items go to the Trash, not straight to deletion.
6. If you change your mind, click **Put Back**, which restores everything from that cleanup.

The only exception is emptying the Trash itself, which is permanent by nature. Sweep says so
before doing it.

## Uninstalling Sweep

Drag `/Applications/Sweep.app` to the Trash. Sweep installs no helper tool, no background agent,
and no login item.

To also remove its data, first use **Put Back** on anything in quarantine that you want to keep:
the quarantined files are inside this folder and go with it.

```bash
rm -rf ~/Library/Application\ Support/Sweep ~/Library/Caches/com.sweep.app
```

Its signing keys are in Keychain Access under `com.sweep.app`. If you granted permissions, remove
them under **System Settings → Privacy & Security** in the Files and Folders and Full Disk Access
lists.

## Troubleshooting

**macOS will not open Sweep**
"Cannot be verified" is expected once for a browser download: follow step 3. "Is damaged and can't
be opened" is not expected: the download is probably incomplete, so delete it and download again.
To check a download, put the `.sha256` file from the same release beside it and run this in that
folder:

```bash
shasum -a 256 -c Sweep-*.dmg.sha256
```

**Scan finds far less than expected**
macOS is hiding folders from Sweep. Grant Full Disk Access (step 4) and scan again. Sweep
lists unreadable folders explicitly rather than pretending they were empty.

**macOS keeps re-asking for folder permissions after an update**
This affects only builds you make yourself without a signing identity: each has a different
signature, so macOS treats it as a new app. Releases keep the same Developer ID identity.

**A cleanup reported skipped items**
Sweep lists each skipped item with the specific reason. Usually the file was in use, changed
between the scan and the cleanup, or macOS denied access. Nothing was silently ignored.

**Free space has not grown after a cleanup**
Items go to the Trash, which still occupies disk space until it is emptied. Sweep calls that
"moved to Trash", not "freed".
