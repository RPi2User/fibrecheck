# fibrecheck

A terminal measurement report for SFP transceivers on a point-to-point fibre path.
Both ends of the path are plugged into the measuring host. fibrecheck reads what the
transceivers and HBAs report and shows it, like `smartctl` or a lab report. **It does not
judge the data.** Interpreting it is up to you.

Supported HBAs: **NVIDIA/Mellanox ConnectX** (`mlx5_core`) and **Emulex LPe** (`lpfc`).
v1 reads SFP/SFP+/SFP28 modules (SFF-8472). QSFP is not supported.

![fibrecheck report of a 16G FC path between the two ports of an LPe16002 on dolores01, after a speed test](screenshot.png)

*Screenshot: real data, LPe16002 port 0 ⇄ port 1 with two HP/Brocade QK724A at 16 Gbit, after a speed test.*

## Requirements

- Linux, root (reading the module EEPROM needs `CAP_NET_ADMIN`)
- Python ≥ 3.9, standard library only
- `ethtool`, `iproute2`, `pciutils` (`lspci`)
- `iperf3`, only for the ConnectX speed test

## Install and run

```
install -m 755 fibrecheck.py /usr/local/bin/fibrecheck
fibrecheck                                    # list the pairs found on this host
fibrecheck host7 host2                        # interactive report, auto refresh every 5 s
fibrecheck host7 host2 -i 1                   # ... every second
fibrecheck enP65p1s0f0np0 enP65p1s0f1np1 --once
fibrecheck host7 host2 --json                 # one JSON record on stdout
fibrecheck --cleanup                          # remove a netns left by an aborted speed test
```

Ports are mlx5 netdev names or lpfc SCSI hosts (`hostN`). Keys: **[r]** read everything
again (a swapped module shows up with its new serial number), **[t]** speed test, **[s]**
save, **[q]** quit. The interactive report also refreshes itself every `-i N` seconds
(default 5, `-i 0` turns it off). Note that an lpfc port takes about 0.4 s per read.
Other options: `--duration N` (speed test, default 60 s) and `--log FILE`
(default `./fibrecheck-log.jsonl`).

## Preparing the host

fibrecheck warns, but still measures, when a port is not set up like this. Without this setup,
speed test results are probably not meaningful.

**Cabling:** port A goes directly to port B, with no switch in between.

**Emulex (lpfc):** use point-to-point topology only and auto-negotiated link speed.

```
# at runtime (resets the link; I/O over this port pauses briefly)
echo 2 > /sys/class/scsi_host/hostN/lpfc_topology
echo 0 > /sys/class/scsi_host/hostN/lpfc_link_speed
# persistent
echo "options lpfc lpfc_topology=2 lpfc_link_speed=0" > /etc/modprobe.d/lpfc.conf
update-initramfs -u
```

**ConnectX (mlx5):** keep the ports up with auto-negotiation on. They must have no IP address
and must not be a member of a bridge or bond.

```
ip link set <if> up
ethtool -s <if> autoneg on
```

Tip: FC SFP+ modules in a ConnectX cage get no link with auto-negotiation. On dolores01, two
HP/Brocade QK724A (16G FC SW) came up as Gigabit Ethernet with a fixed speed, and the speed
test measured 0.94 Gbit/s in both directions. fibrecheck warns about the disabled
auto-negotiation but still measures. Undo the setting afterwards with `ethtool -s <if> autoneg on`.

```
ethtool -s <if> speed 1000 duplex full autoneg off
```

## What the fields mean

| Field | Source / meaning |
| --- | --- |
| Module lines | SFF-8472 page A0h (mlx5, via `ethtool -m raw on`) or `lpfc_xcvr_data` (lpfc): vendor, part number, revision, serial, date code, connector, wavelength, Ethernet and FC speed codes; for mlx5 also encoding, baud rate, reach per fibre type, checksums (CC) and calibration type |
| Val | Digital diagnostics (DOM/DDM), SFF-8472 page A2h. Units: temperature 1/256 °C, Vcc 100 µV, bias 2 µA, power 0.1 µW |
| Mod warn / Mod alarm | The module's own warning and alarm thresholds, shown as low…high |
| `*` | lpfc does not expose thresholds. The tool fills in defaults per module class, read from real modules: 8G SW from a Brocade 57-1000117-01, 16G SW from an HP/Brocade QK724A. Other classes show `—` |
| Cond | `OK` within *Mod warn*, `WARN` outside *Mod warn* but within *Mod alarm*, `ALARM` outside *Mod alarm*, `n/a` without thresholds |
| `<-40` | No light, or the power is below the module's measuring range |
| Flags (mlx5) | LOS, TX_FAULT, TX_DISABLE and the latched alarm/warning flags reported by the module |
| Counters | Cumulative since driver load or counter reset. mlx5: `ethtool -S` `*_phy`. lpfc: `/sys/class/fc_host/hostN/statistics` |
| Capable | Speeds the modules and the ports support, next to the negotiated link speed |
| Peer | FC: proven when each port sees the other's WWPN as remote port. ConnectX: assumed until a speed test has moved traffic across the path |
| Loss | TX power of one end minus RX power of the other. SFF-8472 only requires ±3 dB accuracy per DOM value, so small or negative values are normal. Compare relative values (same module pair, before and after cleaning) rather than absolute ones |

## Speed test

- **ConnectX:** port B is moved into a network namespace `fibrecheck`. Port A gets
  198.18.0.1/30 and port B 198.18.0.2/30 (RFC 2544 benchmark range). Then `iperf3 -P 4` runs
  half the duration in each direction. The result shows throughput and TCP retransmits per
  direction, the counter deltas, and TX/RX min/avg/max. The namespace is deleted afterwards,
  also on Ctrl-C or SIGTERM, which returns port B to the host. If a port has an IP address or a
  master, the throughput part is skipped, because moving the port would disrupt the host.
- **Emulex:** the counter deltas and TX/RX min/avg/max over the duration. The receiver checks
  every transmission word, idle fill words included, so an idle FC link is tested at the full
  line rate. From the invalid words the report gives an upper bound of the bit error rate. With
  0 errors in N bits the bound is BER < 3/N at 95 % confidence (rule of three).

## Log

**[s]** asks for an optional note (for example `RZ1→RZ2 fibre 7` or `box B, slot 3`) and then
appends one JSON line to the log. The line holds the time, host, kernel, the note, both ports
with all values (mlx5 also with the raw 512-byte EEPROM as hex) and the last speed test.
The log is the inventory. Read it with `python3 -m json.tool` or `jq`.

## Known limitations (driver data, shown as is)

- `lpfc_xcvr_data` cuts the vendor name to 15 characters, for example `HP-A     BROCAD` instead of
  `HP-A     BROCADE`.
- lpfc fills `fc_host/hostN/supported_speeds` when the driver loads. After a runtime change of
  `lpfc_link_speed` or a module swap it can be stale. On dolores01 a LPe16002 showed
  `port 8/4/2G` while the link ran at 16 Gbit. Reloading the driver refreshes it.
- 16GFC uses 64B/66B coding. The BER bound uses the 14.025 GBd line rate and the invalid
  transmission word counter as reported by lpfc.

## License

GNU Affero General Public License v3.0, see [LICENSE](LICENSE).
