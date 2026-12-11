# scsinonrw

Shows the SCSI commands that are **not** plain reads or writes, and how long the device took to answer each one.

Normal I/O tools hide these, but they matter: a slow `SYNCHRONIZE_CACHE` is what makes your `fsync()` hurt, a burst of `UNMAP` (TRIM) can stall a cheap SSD, and repeated `TEST_UNIT_READY` / `START_STOP_UNIT` often means a disk is spinning down and up again.

## How it works

Two tracepoints from the SCSI layer:

- `scsi:scsi_dispatch_cmd_start` saves a timestamp, keyed by `host:channel:id:lun` + opcode. READ/WRITE opcodes (`0x08 0x28 0x88 0x0A 0x2A 0x8A`) are skipped right away.
- `scsi:scsi_dispatch_cmd_done` looks up the start time, computes latency and sends an event to userspace.

Python maps the SCSI address to a block device name via `/sys/class/scsi_device/.../device/block/` and translates a few known opcodes to names.

## Running

```bash
cd scsinonrw
sudo ./scsinonrw.py
```

Run from this folder. `Ctrl+C` to stop.

## Output

One line per command:

```
TIME       DEVICE   OPCODE   COMMAND_NAME         LATENCY (ms)    RESULT
```

- **DEVICE**: `sda`, `sdb`, etc. Falls back to `hostN` if the sysfs lookup fails
- **OPCODE / COMMAND_NAME**: names are known for TEST_UNIT_READY, REQUEST_SENSE, INQUIRY, START_STOP_UNIT, VERIFY, SYNCHRONIZE_CACHE, UNMAP and PERSISTENT_RESERVE. Everything else is `UNKNOWN`, check the hex opcode
- **RESULT**: `OK` if the SCSI result was 0, `FAILED` otherwise

## Things to keep in mind

- Only devices that go through the SCSI layer show up: SATA/SAS disks (`sdX`), USB storage, iSCSI, many virtual disks. **NVMe does not**, it has its own stack.
- If the same command to the same device is in flight twice at once, they share one map key, so the timing of one of them gets lost.
- Totally quiet output is normal on an idle box. Try `sync` or `fstrim -v /` in another terminal to see something.
- The file header in the script calls it `scsisnoop`, same tool.
