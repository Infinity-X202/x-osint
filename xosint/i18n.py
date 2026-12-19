"""Interface strings in English, Italian and Roman Urdu.

Only the interface is translated. Finding titles and evidence stay in English
so that reports are identical whatever language the operator works in.
"""
from __future__ import annotations

LANGUAGES = {"en": "English", "it": "Italiano", "ur": "Roman Urdu"}

EN = {
    "tagline": "Authorized security research",
    "m_auto": "Automatic Deep Intelligence", "m_email": "Email Intelligence", "m_username": "Username Intelligence",
    "m_phone": "Global Phone Intelligence", "m_domain": "Domain Intelligence", "m_ip": "IP Intelligence",
    "m_dns": "DNS & Mail Security Analysis", "m_web": "Website Security Analysis", "m_tls": "SSL Certificate Intelligence",
    "m_subdomain": "Subdomain Intelligence", "m_file": "File Intelligence", "m_threat": "Threat Indicator Analysis",
    "m_catalog": "Platform Database", "m_history": "Investigation History", "m_export": "Export Reports",
    "m_api": "API Configuration", "m_settings": "Settings", "m_doctor": "System Diagnostics", "m_exit": "Exit",
    "sec_intel": "INTELLIGENCE", "sec_manage": "WORKSPACE",
    "select": "Select module", "invalid_choice": "That is not a menu number. Enter one of the numbers shown.",
    "p_auto": "Target (email, username, phone, domain, IP, URL, hash or file path)", "p_email": "Email address",
    "p_username": "Username", "p_phone": "Phone number in international format (+...)", "p_domain": "Domain name",
    "p_ip": "IPv4 or IPv6 address", "p_web": "Website domain or URL", "p_file": "Path to a local file",
    "p_threat": "Indicator (IP, domain, URL, hash or CVE)",
    "authorize": "This runs checks that contact the target directly. Do you own it or have explicit permission to assess it?",
    "not_authorized": "Active checks will be skipped. Passive intelligence continues.",
    "analysing": "Analysing", "queued": "queued", "running": "running", "done": "done", "skipped": "skipped",
    "failed": "failed", "timeout": "timed out", "findings": "findings",
    "summary": "Summary", "observations": "Security observations", "no_observations": "No security observations were raised.",
    "col_module": "Module", "col_finding": "Finding", "col_value": "Value", "col_status": "Status", "col_conf": "Conf.",
    "col_sev": "Severity", "col_source": "Source", "col_fix": "Recommended remediation",
    "hidden": "{n} unavailable/failed entries hidden. Type 'a' to show everything.",
    "browse_help": "Enter=back  /text=search  s=filter status  d N=details  a=show all  e=export  v=interactive viewer",
    "no_match": "No findings match.", "filter_status": "Status (confirmed/unverified/unavailable/failed, empty=all)",
    "export_formats": "Formats, comma separated (html,json,csv,pdf,stix)", "exported": "Report written",
    "press_enter": "Press Enter to continue", "error": "Error", "goodbye": "X OSINT PRO closed.",
    "history_empty": "No saved investigations yet.", "history_pick": "Number to open, /text to search, Enter to go back",
    "api_help": "Number=set key  t N=test  r N=remove  Enter=back", "api_key_prompt": "API key for {name} (input hidden)",
    "api_saved": "Key stored in: {where}", "api_removed": "Key removed.", "api_testing": "Testing {name}...",
    "settings_help": "Number to change, p=purge history, c=clear cache, Enter=back", "new_value": "New value for {name}",
    "saved": "Saved.", "purged": "{n} investigation(s) deleted.", "cache_cleared": "{n} cached response(s) deleted.",
    "confirm_purge": "Delete ALL saved investigations and file baselines?",
    "catalog_help": "Text to search, Enter to go back", "catalog_count": "{n} platforms, {c} categories",
    "viewer_missing": "The interactive viewer needs the 'textual' package.", "history_off": "History is disabled in settings; nothing was saved.",
    "which_report": "Investigation number to export",
}

IT = {
    "tagline": "Ricerca di sicurezza autorizzata",
    "m_auto": "Intelligence Profonda Automatica", "m_email": "Intelligence Email", "m_username": "Intelligence Username",
    "m_phone": "Intelligence Telefonica Globale", "m_domain": "Intelligence Dominio", "m_ip": "Intelligence IP",
    "m_dns": "Analisi DNS e Sicurezza Posta", "m_web": "Analisi Sicurezza Sito Web", "m_tls": "Intelligence Certificato SSL",
    "m_subdomain": "Intelligence Sottodomini", "m_file": "Intelligence File", "m_threat": "Analisi Indicatori di Minaccia",
    "m_catalog": "Database Piattaforme", "m_history": "Cronologia Indagini", "m_export": "Esporta Report",
    "m_api": "Configurazione API", "m_settings": "Impostazioni", "m_doctor": "Diagnostica di Sistema", "m_exit": "Esci",
    "sec_intel": "INTELLIGENCE", "sec_manage": "AREA DI LAVORO",
    "select": "Seleziona modulo", "invalid_choice": "Non è un numero del menu. Inserisci uno dei numeri mostrati.",
    "p_auto": "Obiettivo (email, username, telefono, dominio, IP, URL, hash o percorso file)", "p_email": "Indirizzo email",
    "p_username": "Username", "p_phone": "Numero di telefono in formato internazionale (+...)", "p_domain": "Nome di dominio",
    "p_ip": "Indirizzo IPv4 o IPv6", "p_web": "Dominio o URL del sito", "p_file": "Percorso di un file locale",
    "p_threat": "Indicatore (IP, dominio, URL, hash o CVE)",
    "authorize": "Questi controlli contattano direttamente l'obiettivo. Ne sei il proprietario o hai un permesso esplicito per valutarlo?",
    "not_authorized": "I controlli attivi verranno saltati. L'intelligence passiva continua.",
    "analysing": "Analisi di", "queued": "in coda", "running": "in corso", "done": "completato", "skipped": "saltato",
    "failed": "fallito", "timeout": "tempo scaduto", "findings": "risultati",
    "summary": "Riepilogo", "observations": "Osservazioni di sicurezza", "no_observations": "Nessuna osservazione di sicurezza.",
    "col_module": "Modulo", "col_finding": "Risultato", "col_value": "Valore", "col_status": "Stato", "col_conf": "Aff.",
    "col_sev": "Gravità", "col_source": "Fonte", "col_fix": "Rimedio consigliato",
    "hidden": "{n} voci non disponibili/fallite nascoste. Digita 'a' per mostrare tutto.",
    "browse_help": "Invio=indietro  /testo=cerca  s=filtra stato  d N=dettagli  a=mostra tutto  e=esporta  v=visualizzatore interattivo",
    "no_match": "Nessun risultato corrispondente.", "filter_status": "Stato (confirmed/unverified/unavailable/failed, vuoto=tutti)",
    "export_formats": "Formati separati da virgola (html,json,csv,pdf,stix)", "exported": "Report scritto",
    "press_enter": "Premi Invio per continuare", "error": "Errore", "goodbye": "X OSINT PRO chiuso.",
    "history_empty": "Nessuna indagine salvata.", "history_pick": "Numero per aprire, /testo per cercare, Invio per tornare",
    "api_help": "Numero=imposta chiave  t N=prova  r N=rimuovi  Invio=indietro", "api_key_prompt": "Chiave API per {name} (input nascosto)",
    "api_saved": "Chiave salvata in: {where}", "api_removed": "Chiave rimossa.", "api_testing": "Prova di {name}...",
    "settings_help": "Numero per modificare, p=elimina cronologia, c=svuota cache, Invio=indietro", "new_value": "Nuovo valore per {name}",
    "saved": "Salvato.", "purged": "{n} indagine/i eliminata/e.", "cache_cleared": "{n} risposta/e in cache eliminata/e.",
    "confirm_purge": "Eliminare TUTTE le indagini salvate e le baseline dei file?",
    "catalog_help": "Testo da cercare, Invio per tornare", "catalog_count": "{n} piattaforme, {c} categorie",
    "viewer_missing": "Il visualizzatore interattivo richiede il pacchetto 'textual'.", "history_off": "La cronologia è disattivata nelle impostazioni; nulla è stato salvato.",
    "which_report": "Numero dell'indagine da esportare",
}

UR = {
    "tagline": "Ijazat-shuda security research",
    "m_auto": "Automatic Deep Intelligence", "m_email": "Email Intelligence", "m_username": "Username Intelligence",
    "m_phone": "Global Phone Intelligence", "m_domain": "Domain Intelligence", "m_ip": "IP Intelligence",
    "m_dns": "DNS aur Mail Security Jaiza", "m_web": "Website Security Jaiza", "m_tls": "SSL Certificate Intelligence",
    "m_subdomain": "Subdomain Intelligence", "m_file": "File Intelligence", "m_threat": "Threat Indicator Jaiza",
    "m_catalog": "Platform Database", "m_history": "Tehqeeqat ki History", "m_export": "Report Export Karein",
    "m_api": "API Configuration", "m_settings": "Settings", "m_doctor": "System Diagnostics", "m_exit": "Bahar Niklein",
    "sec_intel": "INTELLIGENCE", "sec_manage": "WORKSPACE",
    "select": "Module chunein", "invalid_choice": "Yeh menu ka number nahi hai. Dikhaye gaye numbers mein se koi likhein.",
    "p_auto": "Target (email, username, phone, domain, IP, URL, hash ya file ka path)", "p_email": "Email address",
    "p_username": "Username", "p_phone": "Phone number international format mein (+...)", "p_domain": "Domain ka naam",
    "p_ip": "IPv4 ya IPv6 address", "p_web": "Website ka domain ya URL", "p_file": "Local file ka path",
    "p_threat": "Indicator (IP, domain, URL, hash ya CVE)",
    "authorize": "Yeh checks target se seedha rabta karte hain. Kya yeh aap ka apna hai ya aap ke paas is ki wazeh ijazat hai?",
    "not_authorized": "Active checks chhor diye jayenge. Passive intelligence jari rahegi.",
    "analysing": "Jaiza ho raha hai", "queued": "qatar mein", "running": "chal raha hai", "done": "mukammal", "skipped": "chhor diya",
    "failed": "nakaam", "timeout": "waqt khatam", "findings": "nataij",
    "summary": "Khulasa", "observations": "Security mushahidat", "no_observations": "Koi security mushahida nahi mila.",
    "col_module": "Module", "col_finding": "Nateeja", "col_value": "Value", "col_status": "Halat", "col_conf": "Aitmaad",
    "col_sev": "Shiddat", "col_source": "Zariya", "col_fix": "Tajweez-karda hal",
    "hidden": "{n} unavailable/failed entries chhupi hui hain. Sab dekhne ke liye 'a' likhein.",
    "browse_help": "Enter=wapas  /text=talash  s=halat filter  d N=tafseel  a=sab dikhayein  e=export  v=interactive viewer",
    "no_match": "Koi nateeja nahi mila.", "filter_status": "Halat (confirmed/unverified/unavailable/failed, khali=sab)",
    "export_formats": "Formats, comma se alag (html,json,csv,pdf,stix)", "exported": "Report likh di gayi",
    "press_enter": "Jari rakhne ke liye Enter dabayein", "error": "Ghalti", "goodbye": "X OSINT PRO band ho gaya.",
    "history_empty": "Abhi koi mehfooz tehqeeq nahi.", "history_pick": "Kholne ke liye number, talash ke liye /text, wapas ke liye Enter",
    "api_help": "Number=key set karein  t N=test  r N=hatayein  Enter=wapas", "api_key_prompt": "{name} ki API key (input chhupa hua)",
    "api_saved": "Key yahan mehfooz hui: {where}", "api_removed": "Key hata di gayi.", "api_testing": "{name} test ho raha hai...",
    "settings_help": "Badalne ke liye number, p=history mitayein, c=cache saaf karein, Enter=wapas", "new_value": "{name} ki nayi value",
    "saved": "Mehfooz ho gaya.", "purged": "{n} tehqeeq mita di gayi.", "cache_cleared": "{n} cached jawab mita diye gaye.",
    "confirm_purge": "Kya TAMAM mehfooz tehqeeqat aur file baselines mita dein?",
    "catalog_help": "Talash ke liye text, wapas ke liye Enter", "catalog_count": "{n} platforms, {c} categories",
    "viewer_missing": "Interactive viewer ke liye 'textual' package zaroori hai.", "history_off": "Settings mein history band hai; kuch mehfooz nahi hua.",
    "which_report": "Export ke liye tehqeeq ka number",
}

STRINGS = {"en": EN, "it": IT, "ur": UR}


def translator(language: str):
    table = STRINGS.get(language, EN)

    def t(key: str, **values) -> str:
        text = table.get(key) or EN.get(key, key)
        return text.format(**values) if values else text

    return t
