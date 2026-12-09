# PULSAR-V

Update-commit-bound co-attestation of CPU and I/O isolation state on a low-end
RISC-V SoC.

A device that has just applied a firmware update can prove *which* image it
installed. It cannot normally prove the image was still intact when the report
was signed. On an SoC with more than one bus master, an agent outside the
attested processor can write update-critical memory after the update commits,
and firmware-hash, lifecycle and even CPU-side PMP evidence all stay valid,
because CPU memory protection only mediates accesses issued by the core.

PULSAR-V binds the update commit to commit-time and attestation-time snapshots
of **both** gates: the CPU's live PMP/ePMP configuration and a DMA-mediation
unit's live I/O policy. The verifier decodes those snapshots into what each
gate actually permits. A device whose committed image is *writable* by an
unmediated master is rejected whether or not anyone has written it yet.

This repository is the artifact: RTL, attestation firmware, remote verifier,
the scripts that reproduce the measurements on a Xilinx ZCU102, and the raw
logs of the measurement campaign.

## Layout

    hw/         RTL, eleven self-checking testbenches, Vivado scripts, constraints
    firmware/   attestation firmware (board payload and QEMU model)
    verifier/   remote verifier, policy decoder, platform contracts, enrolment,
                coverage table, unit tests
    scripts/    board orchestration
    demos/      board-free reproductions under QEMU
    spec/       the measurement campaign: reports, raw console logs, Vivado reports

## Dependencies

CV32E40S is not vendored. Clone it into `cv32e40s/`:

    git clone https://github.com/openhwgroup/cv32e40s.git

GHDL (`--std=08`), `riscv64-unknown-elf-gcc`, `qemu-system-riscv32`, Python 3.10+
with `pyserial`. Vivado 2022.2 for the board flow only (2024.2 also builds it).

## Without a board

    make -C firmware hw mem           # board image + BRAM image (one testbench reads it)
    make -C hw all                    # eleven self-checking testbenches
    (cd verifier && python3 -m unittest)       # decoder and signed-field-order tests
    ./demos/run_loop.sh               # firmware -> QEMU -> signed report -> enrol -> verify
    python3 verifier/attack_table.py  # the evidence ablation table

The firmware build fails if a linked image disagrees with its platform
contract (`firmware/tools/check_platform.py`), and the test suite fails if the
field order the firmware signs and the one the verifier checks ever diverge.

Four testbenches carry the security argument:

- `sim-attest-enforce` checks that the attested registers are the ones that
  actually enforce, rather than a shadow copy.
- `sim-reset-window` demonstrates that a reset inside the commit-to-attestation
  window clears the gate's lock, then catches it with the reset counter.
- `sim-lock-hole` covers the same escape *without* a reset. If `LOCK` guarded
  only the region table, leaving `CTRL` writable, one store would clear
  `ENABLE|LOCK` and the gate could be opened mid-window and restored with both
  snapshots identical, the lock set at both ends and the reset counter
  unmoved, so all four evidence checks would pass on a writable device. `LOCK`
  freezes the whole configuration; this testbench replays the escape and
  checks that every step is refused.
- `sim-commit-latch` checks that the gate latches its own configuration and
  reset count at the commit, one-shot until reset, so a reopened gate cannot be
  re-latched to hide it and the commit-time values never pass through firmware.

The third complements the first: `sim-attest-enforce` cannot detect that
escape, because with `ENABLE` clear the attested snapshot predicts *allow* and
enforcement also allows, so attested still equals enforced while the gate is
open. "Attested equals enforced" and "the lock holds" are separate properties.

## The commit and the evidence

`firmware/evidence.c` is shared by the board payload and the QEMU model, so
both commit in the same order:

1. program the I/O gate for the active slot, and lock it;
2. sample the CPU gate;
3. hash the active slot (the digest the report carries from here on);
4. strobe the gate's one-shot commit latch.

The gate is final before the slot is read, so the recorded digest and the
latched configuration describe the same instant. At attestation the device
samples the I/O gate's live bank and its latched bank, both reset counts, and
the CPU gate again.

Each sample is reported **raw** and as a digest, both signed: the CPU gate as
21 words (`pmpcfg0..3`, `pmpaddr0..15`, `mseccfg`; 84 bytes), the I/O gate as
14 words (`CTRL`, `NREGIONS`, then base, mask and permissions per region;
56 bytes). The digest pins a sample to the enrolled configuration; the raw
words let the verifier work out what it permits.

`verifier/policy_decode.py` decodes every sample against the update-critical
ranges named by the **platform contract** (`verifier/platform_zcu102.json`,
embedded in the reference by `enroll.py`, never read from the report) into
two facts per range: can the gate's master write it, and can the
configuration change that without a reset. The CPU gate follows RISC-V PMP
with Smepmp for M-mode (lowest-numbered match decides, an entry binds M-mode
only when locked, `mseccfg.RLB` undoes locks); the I/O gate follows
`hw/iopu.vhd`. Configurations outside what is modelled (`mseccfg.MML`, the
reserved `R=0,W=1` encoding) fail the check rather than being guessed. The
flags the attester derives from its own samples are cross-checked against the
decoding, and a report that contradicts its own configuration is rejected.

## On a ZCU102

    make -C firmware hw mem
    make -C hw impl                    # synthesis -> route -> bitstream (~50 min)
    make -C hw area                    # the out-of-context area reports
    PULSARV_FLASH=... PULSARV_POWER_OFF=... \
      python3 scripts/board_session.py --campaigns 5

`board_session.py` runs every campaign in one pass and powers the board off
afterwards, including on failure. It re-flashes before each scenario, because
the firmware presents its scenario menu once per PL reset. The two helpers it
calls are lab-specific and not part of this repository: `PULSARV_FLASH` is a
script that power-cycles the board and loads a `.bit` over PCAP from U-Boot,
`PULSARV_POWER_OFF` one that powers it off.

Three board-specific constraints:

- **JTAG cannot load the bitstream.** ZynqMP locks PL configuration via JTAG
  once the FSBL has run. Vivado Hardware Manager, `xsdb fpga -f` and OpenOCD
  `pld load` all report success and do nothing. The only working path is PCAP,
  driven from U-Boot: `tftpboot` the `.bit`, then `fpga loadb`.
- **Two consoles.** The PS/U-Boot console is CP2108 interface `if00`; the PL
  fabric console, where PULSAR-V's UART appears, is `if02`. Address them by
  `/dev/serial/by-id/`, since `ttyUSBn` numbering shifts between boots.
- **The PS must be running.** It supplies the fabric clock, so a PCAP-loaded
  bitstream only works while the PS is up. Allow ≥5 s between power off and on,
  and ~25 s after power-on before touching the board.

### Scenarios

| | I/O policy for the active slot | External write |
|---|---|---|
| `d` defended | read-only, locked | blocked; ADMA reports `DONE_ERR` |
| `x` exposed | DMA-writable, locked | **not issued** |
| `o` open | DMA-writable, locked | lands, 256-byte region |
| `t` toctou | read-only but unlocked at commit, reopened after | lands, 256-byte region |
| `r` tidied | DMA-writable and unlocked at commit, restored to read-only and locked before attestation | lands, 256-byte region |
| `y` tidied, no write | as `r` | **not issued** |

The external master is the ZynqMP ADMA engine, programmed by the ARM, so the
corrupting transactions are issued by a DMA controller rather than by any CPU
executing instructions. `--attack store` instead issues a single 32-bit store
from the ARM core. The guard's DECERR propagates into the DMA controller's own status
register, so a blocked transfer is visible to the attacker's hardware.

`exposed` is the scenario that separates this from damage detection: the image
is byte-identical and no write ever occurs, yet the device is rejected on its
attested policy alone.

`tidied` is the adversary who cleans up: the gate is open at the commit, the
write lands, and the golden configuration and `LOCK` are restored before
attestation. At attestation the configuration matches, is locked, and no reset
occurred, so only the configuration the gate latched at the commit reveals it
(freshness). `y` shows the same verdict with the image intact.

### Conditional re-hash

Re-hashing the image is `O(n)`, so paying it on every attestation discards the
advantage of constant-cost policy evidence. It is only needed where the
evidence does not prove the slot was denied to the external master for the
whole window, that is, unless it was denied at both ends, unchanged, locked,
and no reset occurred. The device re-hashes in every other case, and the
verifier derives the same obligation from the decoded samples, so an attester
that omits a required re-hash is rejected.

| Evidence | Re-hash | Verdict |
|---|---|---|
| slot denied throughout the window | skipped | accept, `O(1)` |
| exposed, declared in reference, digest matches | required | accept |
| exposed, declared, digest differs | required | **reject** (region was written) |
| exposed, undeclared | required | **reject** on policy |

A deployment that legitimately needs a region reachable declares it by name
(`enroll.py --permit active_slot`) and keeps an integrity verdict for that
region, paying `O(n)` only there. `board_session.py` enrols both a strict
reference from each campaign's defended run and a declaring one from its
exposed run, so the same measured reports are appraised both ways.

## Verifying a report

    python3 verifier/enroll.py spec/campaigns/campaign_1/session_d.json \
            --platform verifier/platform_zcu102.json > reference.json
    python3 verifier/pulsar_verifier.py spec/campaigns/campaign_1/session_o.json \
            reference.json --profile P4 --nonce <nonce from the report>

Evidence profiles are cumulative. Signature, device identity, the verifier's
challenge and the boot-code hashes are checked at every profile; **P0** adds
the recorded image digest, **P1** slot and version, **P2** update lifecycle
and rollback state, **P3** live CPU PMP/ePMP state (decoded), **P4** the
update-bound I/O policy (decoded).

## Results

Five campaigns, each running the six scenarios on a fresh bitstream load with a
fresh 128-bit challenge: 30 runs. Every verdict, and every failing check, was
identical across the five campaigns (`spec/campaigns/summary.json`).

| | P0–P3 | P4 | failing P4 checks |
|---|---|---|---|
| defended | accept | accept | — |
| exposed | accept | **reject** | `iopmp.dma_safe` |
| open | accept | **reject** | `iopmp.dma_safe`, `image.rehash_when_exposed` |
| toctou | accept | **reject** | `iopmp.dma_safe`, `iopmp.no_toctou`, `iopmp.immutable`, `image.rehash_when_exposed` |
| tidied | accept | **reject** | `iopmp.no_toctou`, `image.rehash_when_exposed` |
| tidied, no write | accept | **reject** | `iopmp.no_toctou` |

Against a reference that *declares* the slot exposure, the same measured reports
give opposite verdicts, decided by digests the board computed:

| | verdict | reason |
|---|---|---|
| exposed, region intact | accept | re-hash matches the recorded digest |
| open, region written | **reject** | re-hash differs from the recorded digest |
| toctou | **reject** | the configuration drifted and was never locked |

`python3 verifier/attack_table.py` mutates the defended report of campaign 1
into ten attack classes and appraises each at P0–P4.

**Cost**, in core cycles from `mcycle`. Each figure is identical to the cycle
across all runs of a scenario (only UART transmission varies):

| | cycles |
|---|---:|
| I/O gate at attestation (live + latched bank, reset counts) | 28,601 |
| CPU gate at attestation | 14,492 |
| **isolation evidence per attestation** | **43,093** |
| CPU gate at the commit (once per update) | 14,491 |
| slot re-hash at attestation, 4 KiB (only when required) | 444,514 |
| HMAC-SHA256 signature (without / with the re-hash digest) | 229,598 / 237,412 (237,440 for `tidied`) |
| re-hash benchmark, 1 / 4 / 16 KiB | 115,880 / 443,720 / 1,755,080 |

The attestation re-hash reads the slot memory and hex-encodes the digest for
the report; the benchmark hashes the image memory and times the hash alone,
hence 444,514 against 443,720 for the same 4 KiB.

The defended device skips the re-hash, so it pays 43,093 cycles per
attestation where re-hashing unconditionally would cost 487,607 (11.3× less).
At 16 KiB, re-hashing costs 40.7× the isolation evidence.

**Area** (`spec/vivado/`): I/O protection unit and write guard 261 LUTs /
492 FF, plus the commit latch 175 LUTs / 449 FF (436 / 941 together,
out of context). The CV32E40S with the SoC's 16 PMP regions is 10,143 LUTs
against 5,127 with none, ≈314 LUTs per PMP region. Full SoC post-route
(Vivado 2022.2, `util_zcu102.rpt`, `timing_zcu102.rpt`): 9,398 LUTs, 4,439 FF,
18 BRAM, 3 DSP, closing timing with 8.441 ns of slack at 25 MHz over 8,814
endpoints. The bitstream the campaigns ran on was rebuilt from the same RTL
with the current firmware image, using Vivado 2024.2
(`*_zcu102_campaign.rpt`): 9,355 LUTs, 4,439 FF, 18 BRAM, 3 DSP, 6.123 ns of
slack over the same 8,814 endpoints.

**Window timing.** While the window is open the attested core polls the first
and last byte the 256-byte write targets. The poll period is 42 cycles while
neither byte has changed: 42.000 in every run where no write lands
(`summary.json`). Once a byte is seen to change, its comparison is
short-circuited out of the loop body and the iteration gets cheaper, so the run
mean in the runs that write falls to 37.97–37.98 cycles (campaign 1
`session_o.pl.log`: 223,813,798 cycles over 5,893,316 iterations). That mean
mixes two loop costs and is not the sampling period.

In the fifteen runs where the write landed, the first and last byte changed
either 46 cycles apart (6 runs) or 81 (9 runs), and nothing in between. The
35-cycle step between those two values is one poll period of the loop once the
first byte has been detected; the residual ~11 cycles is the distance between
the two byte reads inside the body. The raw 46 and 81 are therefore one and two
poll periods on that grid; they are not cycle-accurate separations. The write completes
within two poll periods, under 5 µs at 25 MHz, over 3,500 times shorter than
the 444,514-cycle slot re-hash that could reveal it. The seconds between the
window opening and the first byte are the host's U-Boot scripting, not the
attack.

## Raw data

`spec/campaigns/campaign_N/` holds, per scenario, the signed report
(`session_S.json`), the attested device's raw console
(`session_S.pl.log`, including every `[cost]` and `[window]` line) and the
U-Boot session that programmed the DMA engine (`session_S.ps.log`, including
its status register), plus both references enrolled in that campaign.
`spec/vivado/` holds the post-route utilization and timing reports of both
builds and the out-of-context area reports `make -C hw area` produces; the
build host's name is replaced in their headers. `spec/report.example.json` and
`spec/reference_policy.example.json` are campaign 1's defended report and its
reference. The remaining files in `spec/` are written by the QEMU demos.

## Status

A research prototype, not a deployable attester. It signs with HMAC-SHA256
under a key compiled into the image, standing in for an asymmetric signature
rooted in device-held key material. It mediates one external master per
configuration. Mediation completeness follows from the block design rather than
from a proof. The reset counter survives core reset but not power cycling. Only
the I/O gate latches its commit-time state; the CPU gate's commit sample, the
image digest and the lifecycle state are carried by firmware.
