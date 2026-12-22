# Installing Sweep

For friends installing Sweep on their own Mac. No developer tools needed. You need **macOS 14
(Sonoma) or later**, on Apple Silicon or Intel.

## 1. Install

1. From the [Releases page](https://github.com/Udhayveer101/Sweep/releases), download the `.dmg`
   of the newest release and open it.
2. Drag **Sweep** onto **Applications**, then eject the disk image.
3. Open Sweep. macOS says it cannot verify it, because Sweep is signed with a Developer ID
   certificate but **not notarized** (not sent to Apple). Close the message; do not choose
   **Move to Trash**.
4. Open **System Settings → Privacy & Security**, scroll to **Security**, click **Open Anyway**
   beside the line about Sweep, confirm with your password or Touch ID, and open Sweep.

You do this once. The **Open Anyway** button is offered for about an hour after step 3; if it is
gone, do step 3 again. If macOS refuses to open the disk image itself, allow it the same way. Do
this only for a copy from the Releases page above, and leave Gatekeeper on.

## 2. Grant Full Disk Access

Optional, but without it macOS hides some folders and Sweep finds less.

1. **System Settings → Privacy & Security → Full Disk Access**
2. Click **+**, choose **Sweep** from Applications, and switch it on.
3. Quit and reopen Sweep.

You can switch it off again in the same place.

## 3. What Sweep never touches

Cleaning never removes any of these:

- Anything outside your home folder. Some system locations are shown, never removed.
- Keychains, and passwords, keys and tokens (`.ssh`, `.gnupg`, `.aws`, `.netrc`, 1Password and the
  like), and cryptocurrency wallets.
- The iCloud Drive folder, and Dropbox, OneDrive, Google Drive and Box folders.
- Mail, Messages, Safari, Calendars, accounts, and iPhone or iPad backups.
- Photos, music, TV, video and audio-project libraries, and Lightroom catalogues.
- Browser and editor profiles. Only their caches are listed, never pre-selected.
- App preferences and Sweep's own files.
- Shared app data (Group Containers), except Microsoft Office's shared cache, which is never
  pre-selected.
- Anything belonging to an app that is running.
- Anything you add under **Settings → Protected paths**.

If your Desktop and Documents are kept in iCloud, files there can still be listed. Removing one
removes it from all your devices.

Nothing is removed until you press **Clean…** and confirm, it goes to the Trash, and **Put Back**
brings it back. The one permanent removal is emptying items already in the Trash.

The malware check (**Protection**, off unless you switch it on) is separate. It moves only the items
you confirm, into a quarantine you can restore from, and those can be outside your home folder,
such as an app in Applications.

---

Everything below is detail you can read when you need it.

## Updates

Sweep looks for a newer release once a day. When you click **Update**, it downloads it, checks the
published checksum and the developer's signature, replaces itself and reopens. None of the steps
under Install are needed. If Sweep cannot replace itself where it is, it opens the new disk image for you
to drag over the old copy, and macOS then asks for steps 3 and 4 under Install once more.

**If you have 1.1.0 or earlier**, it has no updater. Install 1.2.0 by hand once, as under Install,
replacing the old app.

## Folder permissions

The first time Sweep scans, macOS may ask for access to your **Desktop**, **Documents**, and
**Downloads** folders. Sweep asks for these because it looks there for old installers, old
screenshots, and large files you have not opened in a long time. Click **Allow**, or don't;
Sweep still works and simply finds less.

## Using it

1. Open Sweep. Click **Scan**.
2. Wait for the scan. You can cancel at any point.
3. Review the results. **Only items Sweep considers safe are pre-selected.** Anything it is
   unsure about, and anything you created yourself, is listed but never ticked for you.
4. Click any item to see exactly why Sweep flagged it.
5. Click **Clean…** and confirm. Items go to the Trash, not straight to deletion.
6. If you change your mind, click **Put Back**, which restores everything from that cleanup.

The only exception is emptying the Trash itself, which is permanent by nature. Sweep says so
before doing it.

To remove another app, choose **Uninstall an App…**. It lists the app and its files, and moves what
you leave ticked to the Trash.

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
"Cannot be verified" is expected once for a browser download: follow steps 3 and 4 under
Install. "Is damaged and can't be opened" is not expected: the download is probably incomplete, so delete it and download again.
To check a download, put the `.sha256` file from the same release beside it and run this in that
folder:

```bash
shasum -a 256 -c Sweep-*.dmg.sha256
```

**Scan finds far less than expected**
macOS is hiding folders from Sweep. Grant Full Disk Access (section 2) and scan again. Sweep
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
