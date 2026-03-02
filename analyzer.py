import asyncio
import re
import logging
from abc import ABC, abstractmethod
from typing import List, Dict, Any
import config

# הגדרת לוגר (Logger) למעקב אחרי סריקות בזמן אמת
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class BaseInspector(ABC):
    """מחלקה מופשטת עבור כל מפקחי האבטחה"""
    @abstractmethod
    async def inspect(self, data: Dict[str, Any]) -> List[Dict[str, Any]]:
        pass

class ContentInspector(BaseInspector):
    """ניתוח תוכן וזיהוי הנדסה חברתית (Social Engineering)"""
    # קומפילציה של Regex מראש לשיפור ביצועים
    PATTERNS = {
        "Urgency": (re.compile(r"urgent|immediately|דחוף|מיידי|הושעה|suspended", re.IGNORECASE), 
                   "Urgent language or account suspension notice detected."),
        "Credential Phishing": (re.compile(r"password|verify|security alert|סיסמה", re.IGNORECASE), 
                               "The email requests sensitive credentials or account verification."),
        "Financial Bait": (re.compile(r"winner|lottery|claim prize|זכית", re.IGNORECASE), 
                          "Financial lure or reward patterns detected.")
    }

    async def inspect(self, data: Dict[str, Any]) -> List[Dict[str, Any]]:
        signals = []
        text = data.get('body', '')
        
        for name, (pattern, desc) in self.PATTERNS.items():
            if pattern.search(text):
                # חישוב ניקוד לפי הקונפיגורציה
                score = config.CONTENT_PHISHING_POINTS if name == "Urgency" else \
                        25 if name == "Credential Phishing" else 30
                
                signals.append({"name": name, "description": desc, "score": score})
        return signals

class MetadataInspector(BaseInspector):
    """ניתוח מטא-דאטה: כותרות אימות וסיומות דומיין"""
    SUSPICIOUS_TLDS = {".xyz", ".top", ".club", ".info", ".biz", ".online", ".site"}

    async def inspect(self, data: Dict[str, Any]) -> List[Dict[str, Any]]:
        signals = []
        headers = data.get('headers', {})
        auth = headers.get("Authentication-Results", "").lower()
        sender = data.get('sender', '').lower()
        
        # בדיקת כישלון אימות זהות (DMARC)
        if "fail" in auth:
            signals.append({
                "name": "Identity Risk", 
                "description": "DMARC authentication failed. Possible impersonation.", 
                "score": config.DMARC_FAIL_POINTS
            })
        
        # בדיקת דומיינים בסיומת חשודה
        if any(sender.endswith(tld) for tld in self.SUSPICIOUS_TLDS):
            signals.append({
                "name": "High-Risk Domain", 
                "description": "Sender uses a TLD extension frequently used for phishing.", 
                "score": config.SUSPICIOUS_TLD_POINTS
            })
            
        return signals

class HomographInspector(BaseInspector):
    """זיהוי דומיינים מתחזים (Typosquatting/Homograph)"""
    # רשימת מותגים מוגנים (כולל ישראליים)
    PROTECTED_BRANDS = [
        "google", "microsoft", "apple", "paypal", "facebook", 
        "leumi", "poalim", "discount", "mizrahi-tefahot", "isracard"
    ]

    async def inspect(self, data: Dict[str, Any]) -> List[Dict[str, Any]]:
        signals = []
        sender = data.get('sender', '').lower()
        if '@' not in sender: return []
        
        domain = sender.split('@')[1]
        
        for brand in self.PROTECTED_BRANDS:
            # אם המותג מופיע בתוך הדומיין אבל זה לא הדומיין הרשמי (למשל: leumi-security.com)
            if brand in domain and not (domain.endswith(f"{brand}.co.il") or domain.endswith(f"{brand}.com")):
                signals.append({
                    "name": "Brand Impersonation",
                    "description": f"The domain '{domain}' looks like a fake version of '{brand}'.",
                    "score": 55
                })
        return signals

class AttachmentInspector(BaseInspector):
    """ניתוח שמות וסוגי קבצים מצורפים"""
    async def inspect(self, data: Dict[str, Any]) -> List[Dict[str, Any]]:
        signals = []
        attachments = data.get('attachments', [])
        
        for att in attachments:
            filename = att.get('name', '').lower()
            
            # בדיקת סיומת כפולה (למשל image.jpg.exe)
            if re.search(r"\.\w+\.(exe|vbs|bat|scr|js|jar)$", filename):
                signals.append({
                    "name": "Dangerous Extension",
                    "description": f"Suspicious double extension detected: '{filename}'.",
                    "score": 65
                })
            
            # בדיקת קבצים דחוסים (ZIP/RAR)
            if any(filename.endswith(ext) for ext in ['.zip', '.rar', '.7z']):
                signals.append({
                    "name": "Encapsulated Content",
                    "description": "Email contains a compressed archive which may hide malware.",
                    "score": 20
                })
                
        return signals

class LinkInspector(BaseInspector):
    """ניתוח כמות וצפיפות לינקים"""
    async def inspect(self, data: Dict[str, Any]) -> List[Dict[str, Any]]:
        signals = []
        urls = data.get('urls', [])
        if urls:
            count = len(urls)
            pts = min(count * 5, config.MAX_LINK_SCORE)
            signals.append({
                "name": "Link Analysis", 
                "description": f"Email contains {count} external links. High density is a risk factor.", 
                "score": pts
            })
        return signals

class RiskEngine:
    """המנוע המרכזי שמנהל את כל המפקחים"""
    def __init__(self):
        # רישום כל המפקחים - קל להרחבה
        self.inspectors = [
            ContentInspector(), 
            MetadataInspector(), 
            LinkInspector(),
            HomographInspector(),
            AttachmentInspector()
        ]

    async def run_analysis(self, data: Dict[str, Any]) -> Dict[str, Any]:
        logger.info(f"Analyzing email from: {data.get('sender')}")
        
        # הרצה מקבילית של כל המפקחים לביצועים מקסימליים
        tasks = [ins.inspect(data) for ins in self.inspectors]
        results = await asyncio.gather(*tasks)
        
        # איחוד כל הסיגנלים לרשימה אחת
        all_signals = [sig for sublist in results for sig in sublist]
        
        # חישוב הציון הסופי (Base Score + כל האיומים)
        total_score = config.BASE_SCORE + sum(s['score'] for s in all_signals)
        
        # בונוס על אימות זהות תקין (DMARC Pass)
        auth = data.get('headers', {}).get("Authentication-Results", "").lower()
        if "dmarc=pass" in auth: 
            total_score -= 20

        # הגבלת הציון בין 0 ל-100
        final_score = int(max(0, min(total_score, 100)))
        
        # קביעת Verdict
        verdict = "MALICIOUS" if final_score >= config.THRESHOLD_MALICIOUS else \
                  "SUSPICIOUS" if final_score >= config.THRESHOLD_SUSPICIOUS else "SAFE"
        
        # ניקוי השדות הפנימיים (score) לפני שליחה ל-Frontend
        clean_signals = [{"name": s['name'], "description": s['description']} for s in all_signals]

        # הוספת "סימנים ירוקים" במקרה של SAFE
        if verdict == "SAFE":
            if "dmarc=pass" in auth:
                clean_signals.append({
                    "name": "Verified Identity", 
                    "description": "Sender identity is cryptographically confirmed."
                })
            if not any(s['name'] in ["Urgency", "Credential Phishing"] for s in all_signals):
                clean_signals.append({
                    "name": "Clean Content", 
                    "description": "No social engineering patterns detected."
                })

        logger.info(f"Result for {data.get('sender')}: {verdict} ({final_score})")
        
        return {
            "total_score": final_score,
            "verdict": verdict,
            "signals": clean_signals
        }