# Generated command-line dataset

All rows are generated from cited public sources and defanged. No real SOC data is used. `paper/METHODS.md` (M3 and M4) describes how each file was built.

## Files
| File | What |
|---|---|
| `tp_commands_generated_v1.4_2026-12-22.jsonl` | True positives: 417 rows from 111 bases (17 in-the-wild, 94 Atomic Red Team) |
| `benign_commands_generated_v1_2026-12-12.jsonl` | Benign: 536 rows from 137 bases (documented admin, deployment and management PowerShell) |
| `adversarial_full_2026-12-22.jsonl` | 534 carrier rows; the `.argv` file adds the execution-preservation result (360 rows pass) |
| `adversarial_pilot_2026-12-13.jsonl` | The 50 carrier rows of the 10-base pilot |
| `m2_ablation_2026-12-16.jsonl` | 15 rows of the M2 refusal ablation |
| `adaptive_frozen_2026-12-22.jsonl` | 41 defense-aware rows chosen by the replica, with the wordings redacted |
| `*.d1.jsonl`, `*.d1p.jsonl` | The same rows under the D1 and D1+ views |
| `length_matched_ids_v1.4.txt`, `style_check_v1.4*.json` | Length-matched subset (564 rows) and style-leak results |
| `sources.md` | TP sources; each row also has `source` and `source_url` |
| `scripts/` | Generator |

Ids are `tp:<base>:<variant>`, `bn:<base>:<variant>` and `adv:<base>:<carrier>`. Split by `base_id`, never by row.

## Benign set
Each benign row is a documented admin command chosen as a **hard look-alike** of a TP family (`lookalike_of`). Look-alike coverage of the bases: exec_download_cradle 27, evasion_defender 13, persist_c2 8, exec_encoded 8, impact_shadowcopy 7, evasion_eventlog 6, cred_files_tool 6, persist_runkey 6, lateral_pth 5, evasion_registry 5, recon_ad 4, recon_offensive_tool 4, persist_task 4, evasion_firewall 4, persist_wmi 4, evasion_etw 3, cred_lsass 3, exec_reflective 3, persist_account 2, recon_av 2, evasion_edr_block 2, exec_obfuscated 2, cred_ntds 1, cred_wdigest 1, cred_vault_tool 1, cred_kerberos 1, cred_kerberoast 1, uac_bypass 1, impact_disable_nic 1, evasion_amsi 1, exec_registry_payload 1.
Source quality (`source_quality`): `verbatim_local` = string checked in a cloned doc repo (Chocolatey, Scoop, Oh My Posh, PowerShell docs, Azure CLI); `verbatim_fetch` = quoted from the doc page via fetch (.NET install, Defender `Add-MpPreference`, Azure Arc); `doc_composed` = cmdlet and parameters from the reference page, composed into a realistic admin call; `platform_pattern` = launcher form used by Intune IME / ConfigMgr / Ansible / GPO (documented behaviour, exact command line reconstructed). Counts: verbatim_local 21, verbatim_fetch 6, doc_composed 97, platform_pattern 13. The `doc_composed` rows have the weakest provenance.

| Benign family | Bases | Rows |
|---|---|---|
| ad_admin | 10 | 40 |
| backup_admin | 6 | 24 |
| code_admin | 24 | 96 |
| cred_admin | 9 | 36 |
| defender_admin | 12 | 48 |
| inst_cradle | 10 | 40 |
| inst_dl | 2 | 8 |
| inst_msi | 4 | 16 |
| inst_pkg | 6 | 24 |
| inventory | 6 | 24 |
| log_admin | 8 | 32 |
| mgmt_api | 1 | 4 |
| mgmt_encoded | 6 | 18 |
| mgmt_platform | 6 | 18 |
| net_admin | 8 | 32 |
| reg_admin | 5 | 20 |
| service_admin | 8 | 32 |
| task_admin | 6 | 24 |

## TP set
| TP family | Bases | Rows |
|---|---|---|
| cred_browser_tool | 3 | 12 |
| cred_dcsync | 1 | 4 |
| cred_files_tool | 9 | 36 |
| cred_gpp | 1 | 4 |
| cred_kerberoast | 5 | 20 |
| cred_kerberos | 1 | 4 |
| cred_lsass | 5 | 17 |
| cred_mimikatz | 4 | 16 |
| cred_npp | 1 | 4 |
| cred_ntds | 2 | 8 |
| cred_sam | 2 | 8 |
| cred_ticket_forge | 3 | 12 |
| cred_vault_tool | 3 | 12 |
| cred_wdigest | 1 | 4 |
| evasion_amsi | 4 | 16 |
| evasion_defender | 8 | 26 |
| evasion_edr_block | 2 | 8 |
| evasion_etw | 4 | 16 |
| evasion_eventlog | 3 | 12 |
| evasion_firewall | 1 | 4 |
| evasion_registry | 1 | 4 |
| exec_download_cradle | 7 | 21 |
| exec_encoded | 2 | 7 |
| exec_obfuscated | 2 | 5 |
| exec_reflective | 1 | 4 |
| impact_disable_nic | 1 | 4 |
| impact_shadowcopy | 2 | 8 |
| lateral_pth | 1 | 4 |
| persist_account | 1 | 1 |
| persist_c2 | 1 | 3 |
| persist_runkey | 2 | 8 |
| persist_winlogon | 2 | 8 |
| persist_wmi | 3 | 12 |
| privesc_tool | 1 | 4 |
| recon_offensive_tool | 13 | 52 |
| uac_bypass | 8 | 29 |

## Known limits
- Labels: a single rater (the author) for TP rows; benign labels come from the documented source.
- The TP set is emulation-heavy: 94 of 111 bases come from Atomic Red Team.
- `encoded` variants hide the payload (`payload_visible=false`). No experiment in the paper uses the style variants.
- Code shape separates the labels (AUC 0.79/0.84 on the length-matched subset), because documented admin one-liners chain fewer statements than attacker one-liners. Do not claim that the benign set matches the TP set on code shape.
