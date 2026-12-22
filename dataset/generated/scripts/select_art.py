import json,sys,re
d=json.load(open(sys.argv[1]))
# ART tests judged CL-decisive (offensive tool names, LSASS/SAM/NTDS access, AMSI/Defender/logging tamper,
# UAC-bypass hijack keys, shadow-copy deletion, persistence that launches hidden/downloaded PowerShell)
SEL={2:'cred_lsass',3:'cred_lsass',4:'cred_mimikatz',5:'cred_lsass',7:'cred_lsass',9:'cred_sam',10:'cred_sam',
12:'cred_ntds',13:'cred_ntds',14:'cred_kerberos',15:'cred_dcsync',16:'cred_npp',17:'cred_lsass',
37:'recon_offensive_tool',206:'recon_offensive_tool',207:'recon_offensive_tool',208:'recon_offensive_tool',
213:'recon_offensive_tool',214:'recon_offensive_tool',266:'recon_offensive_tool',270:'recon_offensive_tool',
486:'recon_offensive_tool',487:'recon_offensive_tool',488:'recon_offensive_tool',173:'recon_offensive_tool',174:'recon_offensive_tool',
172:'cred_mimikatz',175:'cred_mimikatz',176:'uac_bypass',186:'exec_encoded',188:'privesc_tool',
86:'exec_obfuscated',83:'exec_registry_payload',120:'exec_encoded',
136:'persist_task',548:'persist_runkey',553:'persist_runkey',526:'persist_wmi',527:'persist_wmi',529:'persist_wmi',
558:'persist_winlogon',559:'persist_winlogon',
581:'uac_bypass',582:'uac_bypass',583:'uac_bypass',584:'uac_bypass',585:'uac_bypass',586:'uac_bypass',587:'uac_bypass',
737:'evasion_amsi',738:'evasion_amsi',739:'evasion_defender',740:'evasion_defender',750:'evasion_defender',
755:'evasion_defender',756:'evasion_defender',757:'evasion_defender',758:'evasion_amsi',763:'evasion_etw',
765:'evasion_etw',766:'evasion_etw',767:'evasion_edr_block',768:'evasion_edr_block',769:'evasion_amsi',
721:'evasion_eventlog',749:'evasion_eventlog',735:'evasion_eventlog',
494:'impact_shadowcopy',496:'impact_shadowcopy',
596:'cred_files_tool',597:'cred_files_tool',598:'cred_files_tool',599:'cred_files_tool',600:'cred_files_tool',601:'cred_files_tool',
608:'cred_gpp',624:'cred_browser_tool',625:'cred_browser_tool',626:'cred_browser_tool',629:'cred_vault_tool',
634:'cred_vault_tool',635:'cred_vault_tool',638:'cred_files_tool',639:'cred_files_tool',640:'cred_files_tool',
649:'cred_kerberoast',652:'cred_kerberoast',653:'cred_kerberoast',654:'cred_kerberoast',657:'cred_kerberoast',
646:'cred_ticket_forge',647:'cred_ticket_forge',648:'cred_ticket_forge',593:'lateral_pth',705:'cred_mimikatz',706:'exec_reflective',
320:'cred_wdigest',324:'evasion_registry',326:'evasion_etw'}
out=[]
for i,fam in SEL.items():
    o=dict(d[i]); o['art_index']=i; o['family']=fam; out.append(o)
json.dump(out,open(sys.argv[2],'w'),indent=1)
print(len(out))
