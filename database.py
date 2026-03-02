import sqlite3
import config

def init_db():
    """Initializes the scan history table if it does not already exist in the system."""
    try:
        conn = sqlite3.connect(config.DB_NAME)
        cursor = conn.cursor()
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sender TEXT,
                subject TEXT,
                score INTEGER,
                verdict TEXT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        conn.commit()
        conn.close()
        print(f"[*] Database '{config.DB_NAME}' initialized.")
    except Exception as e:
        print(f"[!] DB Init Error: {e}")

def save_scan(sender, subject, score, verdict):
    """Saves each scan result to the database for historical tracking and display."""
    try:
        conn = sqlite3.connect(config.DB_NAME)
        conn.execute('INSERT INTO scan_history (sender, subject, score, verdict) VALUES (?, ?, ?, ?)', 
                     (sender, subject, score, verdict))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"[!] DB Save Error: {e}")

def fetch_history():
    """Retrieves the last 10 scan actions performed in the system."""
    try:
        conn = sqlite3.connect(config.DB_NAME)
        rows = conn.execute('SELECT sender, subject, score, verdict, timestamp FROM scan_history ORDER BY timestamp DESC LIMIT 10').fetchall()
        conn.close()
        return rows
    except Exception as e:
        print(f"[!] DB Fetch Error: {e}")
        return []