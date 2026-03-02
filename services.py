import base64
import requests
import config
import hashlib
import re

def check_url_vt(url):
    """
    בודק URL ספציפי מול VirusTotal.
    """
    if not config.VT_API_KEY:
        return False, ""
    
    try:
        # קידוד ה-URL לפורמט ש-VT דורש (Base64 ללא סימני =)
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        api_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
        headers = {"x-apikey": config.VT_API_KEY}
        
        response = requests.get(api_url, headers=headers, timeout=5)
        
        if response.status_code == 200:
            stats = response.json()['data']['attributes']['last_analysis_stats']
            malicious = stats.get('malicious', 0)
            
            if malicious > 0:
                return True, f"Threat Intel: Link flagged by {malicious} engines."
    
    except Exception as e:
        print(f"[!] VT URL Service Error: {e}")
        
    return False, ""

def check_content_vt(body_text):
    """
    סורק את תוכן המייל כולו. 
    מבצע בדיקה על החתימה (Hash) של הטקסט כדי לזהות תבניות פישינג מוכרות.
    """
    if not config.VT_API_KEY or not body_text:
        return False, ""

    try:
        # 1. יצירת חתימה דיגיטלית (SHA-256) לתוכן המייל
        content_hash = hashlib.sha256(body_text.encode()).hexdigest()
        
        # 2. בדיקה ב-VirusTotal אם ה-Hash הזה מוכר כזדוני (קובץ/תוכן)
        api_url = f"https://www.virustotal.com/api/v3/files/{content_hash}"
        headers = {"x-apikey": config.VT_API_KEY}
        
        response = requests.get(api_url, headers=headers, timeout=5)
        
        if response.status_code == 200:
            stats = response.json()['data']['attributes']['last_analysis_stats']
            malicious = stats.get('malicious', 0)
            
            if malicious > 0:
                return True, f"Content Match: This email template is flagged as malicious ({malicious} hits)."

    except Exception as e:
        print(f"[!] VT Content Service Error: {e}")

    return False, ""