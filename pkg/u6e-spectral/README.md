# u6e-spectral

The access point's spectrum helper. It runs a radio's spectral scan for the agent, decodes the radio's FFT samples into dBm per frequency bin, and hands the agent at most 8 frames a second per radio. The scan's debugfs files are root's own, so this helper runs as root, without capabilities, in a sandbox that shows it only those files.

**Contents:** [Commands](#commands) · [How it runs](#how-it-runs) · [How a scan works](#how-a-scan-works) · [Protocol](#protocol) · [Limits](#limits) · [Failure behaviour](#failure-behaviour)

## Commands

```text
u6e-spectral serve                     # serve the socket systemd listens on; end after 10 s without a client
u6e-spectral record <radio> <seconds>  # scan one radio for at most 10 s, raw samples to stdout
u6e-spectral disable-all               # stop every radio's scan (the unit's last step)
```

`record` writes the raw samples (the tests' fixtures) to stdout, and on stderr what they held and what they cost.

## How it runs

`u6e-spectral.socket` listens on `/run/u6e-spectral/sock` (`root:u6e-agent`, 0660) and starts `u6e-spectral.service` on the first connection.

| Aspect | Value |
|---|---|
| User | root, with no capabilities |
| Files | A `/sys/kernel/debug` holding each radio's four spectral files and nothing else: `spectral_scan0` read-only; `spectral_scan_ctl`, `spectral_bins` and `spectral_count` writable |
| Network | `PrivateNetwork=yes`, `IPAddressDeny=any`; `AF_UNIX` only |
| Users | `PrivateUsers=identity`, so the agent's group, which the helper checks on each client, reads as itself |
| Last step | `u6e-spectral disable-all`, however it ended |

Every other sandbox setting is at its most restrictive (`ProtectSystem=strict`, `PrivateDevices=yes`, `DevicePolicy=closed`, `ProcSubset=pid`, `MemoryDenyWriteExecute=yes`, a `@system-service` system call filter).

## How a scan works

- **On the radio's own channel**, while it serves clients. ath11k's files live under the radio's stable name (`/sys/kernel/debug/ieee80211/<radio>/ath11k/`). The helper writes only these files, and only with its own values.
- **Bounded rate.** ath11k's `background` mode samples without end (about 2300 samples a second on a busy 5 GHz radio), which costs the kernel a third of a core. The helper uses `manual` mode instead, triggering 8 samples per frame, so it chooses the rate: 64 samples a second.
- **FFT.** 256 points, of which the 128 in-band bins are reported, about 157 bytes a frame on the wire: a bin is 156 kHz of a 20 MHz channel, 625 kHz of 80 MHz and 1.25 MHz of 160 MHz. At 512 points the 2.4 GHz radio (IPQ5018, 20 MHz) reports every bin 0, whatever it hears.
- **Decoding.** Each sample states the in-band power (`noise + rssi`, dBm) and each bin's magnitude. A bin's power is its share of the total, as the driver's `FFT_eval` tool computes it:

  ```text
  dBm(i) = noise + rssi + 20·log10(bin(i)) − 10·log10(Σ bin(j)²)   (a 0 counted as 1)
  ```

- **Peak hold.** Each frame period (125 ms) holds every bin at the highest power it saw.
- **Empty samples**, with every bin 0, hold a power but no spectrum: they are skipped and counted, never drawn as a flat line.
- **Malformed samples** are skipped and counted, never trusted; the journal says how many when the scan ends. One of another type, or malformed, is skipped by the length it states; when that length is beyond any sample, the rest of the read is dropped, since the stream's framing is lost. The buffer never holds more than one read and one sample.

## Protocol

The agent asks with a text line, `start <radio>` or `stop <radio>` (`radio24`, `radio5` or `radio6`), and gets back length-prefixed `AgentMsg` frames in the link's own encoding (see [u6e-proto](../u6e-proto/README.md)), which it forwards as they are:

- a `SpectrumState` answering each request, and when a scan ends by itself;
- the scan's `Spectrum` frames, at most one per radio every 125 ms.

Anything else is refused before any debugfs file is touched. The agent opens a connection per scan, and closing it stops the scan. One thread, one `poll`: nothing blocks.

## Limits

| Bound | Value |
|---|---|
| Clients | Members of the agent's group only, at most 4 at once |
| Requests | A burst of 5, then one a second |
| Request line | 32 bytes |
| Scans per radio | One client at a time |
| Frame rate | One per radio every 125 ms (8 a second) |
| Waiting for a client | 16 KiB, about 50 frames; past it its frames are dropped, past twice as much the client is. An answer, or the end of a scan, is never dropped alone |
| Idle | The service ends 10 s after its last client |
| `record` | At most 10 s |

The agent adds its own bounds (10 frames a second, 600 bytes each, 10 minutes per scan, ended with the session), and the controller stops a scan nobody watches; see [u6e-agent](../u6e-agent/README.md#spectrum-scans).

## Failure behaviour

A scan stops when its client asks, disconnects or misbehaves, when the radio's driver stops it, when the radio gives only empty samples for 2 s (`stopped: no data, the radio reports every bin 0`, which the controller's page shows), and when the helper ends. `disable-all` runs as the unit's last step whatever ended it, so no radio is left scanning.
