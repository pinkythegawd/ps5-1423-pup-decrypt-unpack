# hvdump — PS5 14.22 Hypervisor-Region-Scanner

**ELF-Payload** (SHA-256 `5dc37746410d64477ebf148790c528e2dc493a262a67b64849bb9f9af3eea7d8`)
für die PS5, kompiliert mit ps5-payload-sdk v0.50 (prospero-clang, `-O2`).

Scannt die **physischen Speicherregionen** (aus `vm_phys_segs` im 14.22-Runtime-BSS)
nach **AMD-SVM-Hypervisor-Signaturen** und streamt Treffer über TCP 9997.

## SVM-Signatur-Filter (AMD64 APM Vol. 2, disassembly-verifiziert)

### HV-only Opcodes (alle 7 gleichwertige HV-Indikatoren):

| Instruktion | Opcode | Bedeutung |
|---|---|---|
| **VMRUN** | `0F 01 D8` | HV startet Gast |
| **VMLOAD** | `0F 01 DA` | HV lädt Gast-Status |
| **VMSAVE** | `0F 01 DB` | HV speichert Gast-Status |
| **STGI** | `0F 01 DC` | HV: Global-Interrupt-Enable |
| **CLGI** | `0F 01 DD` | HV: Global-Interrupt-Disable |
| **SKINIT** | `0F 01 DE` | HV: Secure-Init |
| **INVLPGA** | `0F 01 DF` | HV: Gast-TLB-Invalidierung |

### Gast-Hypercall (nur Info-Log, kein HV-Beweis):
| Instruktion | Opcode | Bedeutung |
|---|---|---|
| VMMCALL | `0F 01 D9` | Gast ruft HV (Hypercall) |

### Verifikation gegen kernel.elf (Disassembly):
- **VMRUN: 0 Treffer** ✓ (nur der HV führt VMRUN aus)
- **VMSAVE: 0 echte Treffer** ✓ (2 .text-Treffer = LEA-Displacement-Fehltreffer,
  bewiesen: `lea rax, [rip + disp32]` — die `0F 01` Bytes sind Teil der Displacement)
- **CLGI/INVLPGA: 0 echte Treffer** ✓ (nur Daten-Rauschen in .data)
- **VMMCALL: 10 echte Treffer** ✓ (Hypercall-Stubs: `push rbp; mov rbp,rsp; mov eax,nr; vmmcall; pop rbp; ret`)

**Fazit: Der Kernel enthält als echte SVM-Instruktion nur VMMCALL. Alle 7 anderen
SVM-Opcodes tauchen im Kernel-Image überhaupt nicht auf — sie sind reine
HV-Instruktionen und damit perfekte Diskriminatoren.**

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
