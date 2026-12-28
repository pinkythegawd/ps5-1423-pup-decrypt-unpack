# hvdump — PS5 14.22 Hypervisor-Region-Scanner

**ELF-Payload** (SHA-256 `b5d47b9129f56237a4248adfae5a8096becc93c86f3355c466ce83d50673468c`)
für die PS5, kompiliert mit ps5-payload-sdk v0.50 (prospero-clang, `-O2`).

Scannt die **physischen Speicherregionen** (aus `vm_phys_segs` im 14.22-Runtime-BSS)
nach **AMD-SVM-Hypervisor-Signaturen** und streamt Treffer über TCP 9997.

## SVM-Signatur-Filter (korrigiert, AMD64 APM Vol. 2)

### HV-Diskriminator (NUR im Hypervisor):
| Instruktion | Opcode | Bedeutung |
|---|---|---|
| **VMRUN** | `0F 01 D8` | Startet Gast — **der Kernel hat diese NIEMALS** (er ist der Gast!) |
| **VMLOAD** | `0F 01 DA` | Lädt Gast-Status (Host-seitig) |
| **SKINIT** | `0F 01 DE` | Secure-Init (Host-seitig) |

### Gast-Signaturen (auch im Kernel, nur Info-Log):
| Instruktion | Opcode | Bedeutung |
|---|---|---|
| VMMCALL | `0F 01 D9` | Hypercall — der Kernel ruft den HV auf |
| VMSAVE | `0F 01 DB` | Speichert Gast-Status |
| STGI | `0F 01 DC` | Global-Interrupt-Enable |
| CLGI | `0F 01 DD` | Global-Interrupt-Disable |
| INVLPGA | `0F 01 DF` | TLB-Invalidierung |

**Verifikation gegen den 14.22-Kernel:** VMRUN = **0 Treffer** im kernel.elf ✓
(das Kernel ist der Gast — nur der HV enthält VMRUN).

## Zielregionen

| Region | Adresse | Größe | Scan-Strategie |
|---|---|---:|---|
| **primary** (HV-Kandidat) | `0x64000000-0x6482C000` | 8,17 MB | jede 16-KB-Seite (523 Seiten) |
| aeolia (EMC/Sicherheit) | `0x7A200000-0x7F800000` | 86 MB | erste 16 KB je MB (86 Proben) |
| gpu_mgmt (GPU/EMC) | `0x34C00000-0x60C00000` | 704 MB | erste 16 KB je 16 MB (88 Proben) |

## SVM-Signatur-Filter

| Signatur | Bytes | Bedeutung |
|---|---|---|
| **VMRUN** | `0F 01 D8` | AMD SVM — startet einen Gast (NUR im HV!) |
| VMLOAD | `0F 01 DA` | AMD SVM — lädt Gast-Status (Host-seitig) |
| SKINIT | `0F 01 DE` | AMD SVM — Secure-Init (Host-seitig) |
| VMMCALL | `0F 01 D9` | Hypercall (auch im Kernel, Info-Log) |
| VMSAVE | `0F 01 DB` | speichert Gast-Status (auch im Kernel, Info-Log) |
| STGI | `0F 01 DC` | Interrupt-Enable (auch im Kernel, Info-Log) |
| CLGI | `0F 01 DD` | Interrupt-Disable (auch im Kernel, Info-Log) |
| INVLPGA | `0F 01 DF` | TLB-Invalidierung (auch im Kernel, Info-Log) |

**VMRUN ist der ultimative Diskriminator:** Der Kernel enthält 0 VMRUN-Treffer
(verifiziert gegen kernel.elf) — nur der Hypervisor führt VMRUN aus.

## Verwendung

```bash
# 1. Payload an die PS5 senden (Loader auf 9020):
nc -w 3 <PS5_IP> 9020 < hvdump.elf

# 2. Receiver auf dem PC starten:
python recv_hvdump.py <PS5_IP>

# 3. Warten — Treffer erscheinen live + werden gespeichert
```

Der Receiver speichert Treffer-Seiten in `hvdump_out/` als `.bin`-Dateien.

## Bei einem Treffer

- **HV-Region bestätigt** → komplette Region dumpen (8,17 MB)
- **kernel.bin vollständig entschlüsselt**: Kernel (via kdump) + HV (via hvdump)
- NPT-Strukturen analysieren → Kernel-Patching auf tieferer Ebene

## Dateien

| Datei | Beschreibung |
|---|---|
| `hvdump.elf` | vorkompiliertes Payload (direkt sendbar) |
| `ps5_hvdump.c` | Quellcode (C, prospero-clang) |
| `build.sh` | Build-Skript (benötigt `PS5_PAYLOAD_SDK`) |
| `recv_hvdump.py` | PC-Receiver (TCP 9997, speichert Treffer) |

## Voraussetzungen

- PS5 mit Jailbreak (elfldr läuft auf TCP 9020/9021)
- Kernel-R/W (für `/dev/dmem0`-Zugriff — die Kette liefert das)
- PC im gleichen Netzwerk wie die PS5

## Lizenz

GPL-3.0 (wie das Hauptprojekt). Keine Sony-Binaries, keine Keys.
Nur auf eigener Konsole / zu Forschungszwecken.
