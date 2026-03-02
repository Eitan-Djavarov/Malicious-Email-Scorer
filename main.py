import uvicorn
import config
from fastapi import FastAPI, Request
from pydantic import BaseModel
from typing import List, Dict, Any
from database import init_db, save_scan, fetch_history
from analyzer import RiskEngine
import services

# שינוי השם של האפליקציה
app = FastAPI(title="SentinelShield Security Engine")
engine = RiskEngine()

# Initialize the database on startup
init_db()

class AnalysisRequest(BaseModel):
    headers: Dict[str, Any]
    urls: List[str]
    body: str
    attachments: List[Dict[str, Any]]
    is_blacklisted: bool
    sender: str

@app.post("/analyze")
async def analyze(request_data: AnalysisRequest):
    # 1. Manual Blacklist Check (User-managed policy)
    if request_data.is_blacklisted:
        return {
            "total_score": 100, 
            "verdict": "MALICIOUS", 
            "signals": [{"name": "User Blacklist", "description": "This sender is manually blocked in your settings."}]
        }

    # 2. VirusTotal Reputation Check (Full Scan: All URLs + Content)
    
    # בדיקת כל הלינקים שנמצאו (לא רק הראשון)
    if request_data.urls:
        for url in request_data.urls:
            is_mal, vt_desc = services.check_url_vt(url)
            if is_mal:
                # שמירה להיסטוריה ועצירה מידית אם נמצא לינק זדוני
                save_scan(request_data.sender, request_data.headers.get("Subject", "No Subject"), 100, "MALICIOUS")
                return {
                    "total_score": 100, 
                    "verdict": "MALICIOUS", 
                    "signals": [{"name": f"VirusTotal Match: {url}", "description": vt_desc}]
                }

    # בדיקת כל תוכן גוף המייל (Body)
    # הערה: וודא שקיימת פונקציה check_content_vt בקובץ services.py
    is_body_mal, body_desc = services.check_content_vt(request_data.body)
    if is_body_mal:
        save_scan(request_data.sender, request_data.headers.get("Subject", "No Subject"), 100, "MALICIOUS")
        return {
            "total_score": 100, 
            "verdict": "MALICIOUS", 
            "signals": [{"name": "VirusTotal Content Match", "description": body_desc}]
        }

    # 3. Execute Asynchronous Risk Engine (Modular Analysis)
    # אם הכל עבר את הבדיקות המוקדמות, עוברים לניתוח המעמיק של המנוע
    analysis_result = await engine.run_analysis(request_data.model_dump())
    
    # Save results to local scan history
    save_scan(
        request_data.sender, 
        request_data.headers.get("Subject", "No Subject"), 
        analysis_result["total_score"], 
        analysis_result["verdict"]
    )
    
    return analysis_result

@app.get("/history")
async def get_history():
    """Retrieves the history of actions for the management console."""
    rows = fetch_history()
    return {"history": [{"sender": r[0], "subject": r[1], "score": r[2], "verdict": r[3], "time": r[4]} for r in rows]}

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8080)