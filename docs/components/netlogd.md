# systemd-netlogd

Debian's `systemd-netlogd`, which forwards the access point's journal to the site's syslog collector, rebuilt with one fix.

## What it does on the access point

It sends the whole journal to `LOG_SERVER` over UDP in RFC 5424 format, starting once the management network is routable and forwarding what was logged before from the journal. See [Operations](../operations.md#logs).

## The fix

`pkg/netlogd/journal-rotation-cursor.patch` keeps the last cursor when the current journal entry was rotated away. When journald rotates the file holding the current entry and nothing has been read since, `sd_journal_get_cursor()` fails. Without the fix, the forwarder would log `Failed to get cursor` for every journal event until the next entry arrived, and drop the cursor it saves. The last cursor is still the right one in that case, so it is kept and the condition is logged at debug level only.

## The build

`pkg/netlogd/build.sh` builds `pkg/netlogd/out/systemd-netlogd_<version>+u6e1_arm64.deb`, which `mkrootfs.sh` installs and holds. It runs as root, on arm64 or with qemu-user binfmt.

| Input | Value |
|---|---|
| Source | Debian's `systemd-netlogd` 1.4.4-1, fetched from snapshot.debian.org and checked against each file's SHA-256 |
| Package version | `1.4.4-1+u6e1` |
| Build options | `nocheck nodoc` |

To build a new version, change `VER` and `DEB` (and the checksums), or `REV` for a change to the patch, in the script; `deploy.sh` rebuilds when the version changes.
