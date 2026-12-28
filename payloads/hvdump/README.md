# hvdump — PS5 14.22 Hypervisor-Region-Scanner

**ELF-Payload** (99.656 B, SHA-256 `2093ebc795c2452a502254e60914b8caaaf0da3bc0064192e763f451e09bfe10`)
für die PS5, kompiliert mit ps5-payload-sdk v0.50 (prospero-clang, `-O2`).

Scannt die **physischen Speicherregionen** (aus `vm_phys_segs` im 14.22-Runtime-BSS)
nach **AMD SVM-Hypervisor-Signaturen** und streamt Treffer über TCP 9997.

## Zielregionen

| Region | Adresse | Größe | Scan-Strategie |
|---|---|---:|---|
| **primary** (HV-Kandidat) | `0x64000000-0x6482C000` | 8,17 MB | jede 16-KB-Seite (523 Seiten) |
| aeolia (EMC/Sicherheit) | `0x7A200000-0x7F800000` | 86 MB | erste 16 KB je MB (86 Proben) |
| gpu_mgmt (GPU/EMC) | `0x34C00000-0x60C00000` | 704 MB | erste 16 KB je 16 MB (88 Proben) |

## SVM-Signatur-Filter

| Signatur | Bytes | Bedeutung |
|---|---|---|
| **VMRUN** | `0F 01 C4` | AMD SVM — startet einen Gast |
| VMSAVE | `0F 01 C2` | speichert Gast-Status |
| VMLOAD | `0F 01 C0` | lädt Gast-Status |
| INVLPGA | `0F 01 CF` | invalidiert Gast-TLB-Eintrag |
| SKINIT/STGI | `0F 01 D6` | Secure-Init / interrupt-gated |

Diese Instruktionen existieren **nur in Hypervisor-Code** — ein Treffer
bestätigt die HV-Region.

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
