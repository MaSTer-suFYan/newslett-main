"""
SENTINEL - Agentic Honey-Pot for Scam Detection & Intelligence Extraction
Full Implementation with Multi-Turn Conversation Support
"""

import os
import re
import random
from datetime import datetime
from typing import Optional, List, Any, Dict
from fastapi import FastAPI, HTTPException, Header, Depends, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from dotenv import load_dotenv

load_dotenv()

# ==================== Configuration ====================
API_KEY = os.getenv("API_KEY", "sentinel-secret-key-2026")

# ==================== FastAPI App ====================
app = FastAPI(
    title="SENTINEL Agentic Honeypot",
    description="AI-powered honeypot that detects scams and engages scammers autonomously",
    version="3.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ==================== Pydantic Models (Input) - FLEXIBLE ====================
class Message(BaseModel):
    sender: Optional[str] = "scammer"
    text: str
    timestamp: Optional[str] = None
    
    class Config:
        extra = "allow"

class Metadata(BaseModel):
    channel: Optional[str] = "SMS"
    language: Optional[str] = "English"
    locale: Optional[str] = "IN"
    
    class Config:
        extra = "allow"

class ConversationInput(BaseModel):
    message: Message
    conversationHistory: Optional[List[Message]] = Field(default_factory=list)
    metadata: Optional[Metadata] = None
    
    class Config:
        extra = "allow"

# ==================== Pydantic Models (Output) ====================
class EngagementMetrics(BaseModel):
    engagementDurationSeconds: int
    totalMessagesExchanged: int

class ExtractedIntelligence(BaseModel):
    bankAccounts: List[str]
    upiIds: List[str]
    phishingLinks: List[str]

class HoneypotResponse(BaseModel):
    status: str
    scamDetected: bool
    agentResponse: str
    engagementMetrics: EngagementMetrics
    extractedIntelligence: ExtractedIntelligence
    agentNotes: str

# ==================== Scam Patterns ====================
SCAM_PATTERNS = {
    "urgentThreats": [
        "account will be blocked", "account suspended", "verify immediately",
        "action required", "compromised", "unauthorized access", "security alert",
        "last warning", "final notice", "will be closed", "within 24 hours",
        "expires today", "act now", "urgent", "immediately", "blocked",
    ],
    "financialRedFlags": [
        "send money", "transfer funds", "pay now", "processing fee",
        "advance payment", "registration fee", "lottery winner", "you have won",
        "prize money", "claim your reward", "cashback", "refund pending",
        "double your money", "guaranteed returns", "investment", "won",
    ],
    "sensitiveDataRequests": [
        "share otp", "send otp", "tell me otp", "enter otp", "otp",
        "upi pin", "cvv", "card number", "bank details",
        "account number", "ifsc", "password", "atm pin", "mpin",
        "verify your identity", "confirm your details", "share",
    ],
    "impersonation": [
        "rbi", "reserve bank", "income tax", "government",
        "customs", "police", "cyber cell", "bank manager",
        "customer support", "technical support", "amazon", "flipkart",
        "paytm", "phonepe", "google pay", "sbi", "hdfc", "icici", "axis",
    ],
    "socialEngineering": [
        "dear customer", "dear user", "dear sir", "dear madam",
        "congratulations", "selected", "lucky winner", "exclusive offer",
        "limited time", "hurry", "one time opportunity", "dear",
    ],
    "kycScams": [
        "kyc update", "kyc verification", "pan card", "aadhaar",
        "link expired", "update your details", "verify pan", "complete kyc",
        "kyc", "pan", "aadhaar",
    ],
    "linkPatterns": [
        "click here", "click the link", "click below", "tap here",
        "visit this link", "download app", "bit.ly", "tinyurl", "http", "www",
    ],
}

CATEGORY_WEIGHTS = {
    "urgentThreats": 18, "financialRedFlags": 15, "sensitiveDataRequests": 20,
    "impersonation": 12, "socialEngineering": 8, "kycScams": 15, "linkPatterns": 7,
}

UPI_HANDLES = [
    "ybl", "okaxis", "okhdfcbank", "okicici", "oksbi", "paytm", "apl", "axl",
    "ibl", "upi", "icici", "sbi", "hdfc", "axis", "kotak", "phonepe", "gpay",
    "amazonpay", "freecharge", "airtel", "jio", "postbank", "boi", "pnb",
]

# ==================== Persona Responses ====================
PERSONA_RESPONSES = {
    "greeting": [
        "Hello ji, kaun bol raha hai? Mujhe samajh nahi aa raha...",
        "Haan haan, aap kaun? Main thoda confused ho gaya/gayi...",
        "Ji? Aap bank se bol rahe ho? Kya hua mera account ko?",
    ],
    "account_issue": [
        "Kya?! Mera account band ho jayega?! Please help karo na, mujhe kuch nahi aata...",
        "Oh no! Band mat karo please! Main kya karu? Step by step batao...",
        "Arrey baap re! Aisa kaise? Main toh kuch nahi kiya... please bachao!",
    ],
    "kyc_issue": [
        "KYC? Yeh kya hota hai ji? Samjhao na please...",
        "Update karna hai? Kaise? Phone chalana nahi aata theek se...",
        "Haan KYC... bank waale bole the kuch... kya karna hai exactly?",
    ],
    "otp_request": [
        "OTP? Woh jo number aata hai phone pe? Ek minute dekhti/dekhta hoon...",
        "Haan aaya tha kuch... ek second... screen pe dikh raha hai... 6 numbers hain...",
        "OTP matlab woh code wala? Batao kahan bhejun? Aap genuine ho na?",
    ],
    "payment_request": [
        "Paisa bhejne hain? Kitna? Aur kahan pe bheju?",
        "Theek hai ji, aap batao account number ya UPI, main bhej deti/deta hoon...",
        "Processing fee? Haan haan, samajh gayi... kahan transfer karu? UPI ID do apna...",
    ],
    "link_request": [
        "Link? Click karun? Pehle kabhi nahi kiya... kaise karu?",
        "Theek hai, try karti/karta hoon... click karne ke baad kya karu?",
        "Khul gaya kuch... form hai yahan... kya fill karu?",
    ],
    "bank_details": [
        "Bank details? Haan ek minute... passbook dhundh rahi/raha hoon...",
        "Account number chahiye? Ruko dhundhti hoon... kitne digits ka hota hai?",
        "IFSC code? Yeh kya hota hai? Passbook mein likha hoga kya?",
    ],
    "confusion": [
        "Main samajh nahi pa raha/rahi... thoda simple mein batao na...",
        "Bahut confuse ho gaya... ek baar phir se explain karo please...",
        "Yeh sab technical cheezein samajh nahi aati mujhe...",
    ],
    "trust": [
        "Aap toh bahut helpful ho! Thank you ji...",
        "Bank waale toh phone nahi uthate, aap kitne achhe ho...",
        "Mujhe vishwas hai aap pe... aap genuine lag rahe ho...",
    ],
    "stalling": [
        "Ek minute, chasma dhundh rahi/raha hoon... screen nahi dikh raha...",
        "Internet slow hai ji, thoda wait karo...",
        "Beta/beti ko bula leti/leta hoon, woh help karenge...",
    ],
}

# ==================== Intelligence Extraction ====================
def extract_intelligence(text: str, history: List[Message] = None) -> ExtractedIntelligence:
    """Extract all intelligence from current message and history."""
    all_text = text
    if history:
        all_text += " " + " ".join([m.text for m in history if m.sender == "scammer"])
    
    bank_accounts = []
    upi_ids = []
    phishing_links = []
    
    # UPI IDs
    upi_matches = re.findall(r'[a-zA-Z0-9._-]+@[a-zA-Z]{2,}', all_text, re.IGNORECASE)
    for upi in upi_matches:
        handle = upi.split('@')[1].lower()
        if any(h in handle for h in UPI_HANDLES):
            upi_lower = upi.lower()
            if upi_lower not in upi_ids:
                upi_ids.append(upi_lower)
    
    # Bank accounts (8-18 digits, not phone)
    bank_matches = re.findall(r'\b[0-9]{8,18}\b', all_text)
    for num in bank_matches:
        if not (len(num) == 10 and num[0] in '6789'):
            if num not in bank_accounts:
                bank_accounts.append(num)
    
    # URLs
    url_matches = re.findall(r'(?:https?://|www\.)[^\s<>"{}|\\^`\[\]]+', all_text, re.IGNORECASE)
    for url in url_matches:
        clean_url = re.sub(r'[.,;:!?)]+$', '', url)
        if clean_url not in phishing_links:
            phishing_links.append(clean_url)
    
    return ExtractedIntelligence(
        bankAccounts=bank_accounts,
        upiIds=upi_ids,
        phishingLinks=phishing_links,
    )

# ==================== Scam Detection ====================
def detect_scam(text: str, history: List[Message] = None) -> dict:
    """Analyze message and history for scam indicators."""
    all_text = text
    if history:
        all_text += " " + " ".join([m.text for m in history if m.sender == "scammer"])
    
    normalized = all_text.lower()
    total_score = 0
    detected_tactics = []
    
    for category, patterns in SCAM_PATTERNS.items():
        weight = CATEGORY_WEIGHTS.get(category, 10)
        matches = sum(1 for p in patterns if p.lower() in normalized)
        if matches > 0:
            total_score += weight + (matches - 1) * (weight * 0.2)
            tactic_names = {
                "urgentThreats": "urgency tactics",
                "financialRedFlags": "financial fraud",
                "sensitiveDataRequests": "data theft",
                "impersonation": "impersonation",
                "socialEngineering": "social engineering",
                "kycScams": "KYC fraud",
                "linkPatterns": "phishing",
            }
            if category in tactic_names:
                detected_tactics.append(tactic_names[category])
    
    # Heuristics
    if sum(1 for c in text if c.isupper()) / max(len(text), 1) > 0.4:
        total_score += 8
    if text.count('!') > 2:
        total_score += 5
    if re.search(r'[₹$]\s*\d+', text):
        total_score += 8
    if re.search(r'(share|send|tell|give).*?(otp|pin|password)', text, re.IGNORECASE):
        total_score += 15
        if "data theft" not in detected_tactics:
            detected_tactics.append("data theft")
    
    total_score = min(100, round(total_score))
    
    return {
        "is_scam": total_score >= 30,
        "score": total_score,
        "tactics": detected_tactics,
    }

# ==================== Persona Response Generator ====================
def generate_agent_response(text: str, history: List[Message] = None) -> str:
    """Generate believable persona response."""
    normalized = text.lower()
    
    if any(w in normalized for w in ["suspend", "block", "close", "deactivate", "frozen"]):
        responses = PERSONA_RESPONSES["account_issue"]
    elif any(w in normalized for w in ["kyc", "verify", "update", "aadhaar", "pan"]):
        responses = PERSONA_RESPONSES["kyc_issue"]
    elif any(w in normalized for w in ["otp", "code", "pin", "password"]):
        responses = PERSONA_RESPONSES["otp_request"]
    elif any(w in normalized for w in ["pay", "send", "transfer", "fee", "₹", "rs", "amount"]):
        responses = PERSONA_RESPONSES["payment_request"]
    elif any(w in normalized for w in ["click", "link", "url", "http", "www", "download"]):
        responses = PERSONA_RESPONSES["link_request"]
    elif any(w in normalized for w in ["account number", "bank", "ifsc", "branch"]):
        responses = PERSONA_RESPONSES["bank_details"]
    elif any(w in normalized for w in ["dear", "hello", "sir", "madam", "customer"]):
        responses = PERSONA_RESPONSES["greeting"]
    else:
        responses = PERSONA_RESPONSES["confusion"]
    
    response = random.choice(responses)
    
    if random.random() < 0.25:
        response = random.choice(PERSONA_RESPONSES["stalling"]) + " " + response
    if random.random() < 0.2:
        response += " " + random.choice(PERSONA_RESPONSES["trust"])
    
    return response

# ==================== Engagement Metrics ====================
def calculate_engagement(history: List[Message] = None) -> EngagementMetrics:
    """Calculate engagement duration and message count."""
    if not history or len(history) == 0:
        return EngagementMetrics(engagementDurationSeconds=0, totalMessagesExchanged=1)
    
    total_messages = len(history) + 1
    
    try:
        timestamps = [m.timestamp for m in history if m.timestamp]
        if len(timestamps) >= 2:
            first = datetime.fromisoformat(timestamps[0].replace('Z', '+00:00'))
            last = datetime.fromisoformat(timestamps[-1].replace('Z', '+00:00'))
            duration = int((last - first).total_seconds())
        else:
            duration = total_messages * 30
    except:
        duration = total_messages * 30
    
    return EngagementMetrics(
        engagementDurationSeconds=max(duration, total_messages * 15),
        totalMessagesExchanged=total_messages,
    )

# ==================== Agent Notes Generator ====================
def generate_agent_notes(detection: dict, extracted: ExtractedIntelligence) -> str:
    """Generate summary notes about the scam."""
    notes = []
    
    if detection["tactics"]:
        notes.append(f"Scammer used: {', '.join(detection['tactics'])}")
    
    if extracted.upiIds:
        notes.append(f"UPI IDs captured: {len(extracted.upiIds)}")
    if extracted.bankAccounts:
        notes.append(f"Bank accounts captured: {len(extracted.bankAccounts)}")
    if extracted.phishingLinks:
        notes.append(f"Phishing links captured: {len(extracted.phishingLinks)}")
    
    notes.append(f"Scam confidence: {detection['score']}%")
    
    return ". ".join(notes) if notes else "Analysis complete"

# ==================== API Key Auth ====================
async def verify_api_key(x_api_key: Optional[str] = Header(None)):
    if not x_api_key:
        raise HTTPException(status_code=401, detail="Missing x-api-key header")
    if x_api_key != API_KEY:
        raise HTTPException(status_code=403, detail="Invalid API key")
    return x_api_key

# ==================== Core Processing ====================
def process_request(data: dict) -> HoneypotResponse:
    """Process any request format and return response."""
    
    # Extract message text from various possible formats
    message_text = ""
    history = []
    
    if "message" in data:
        msg = data["message"]
        if isinstance(msg, dict):
            message_text = msg.get("text", "")
        elif isinstance(msg, str):
            message_text = msg
    elif "text" in data:
        message_text = data["text"]
    
    # Extract conversation history
    if "conversationHistory" in data:
        raw_history = data.get("conversationHistory", [])
        if raw_history:
            for item in raw_history:
                if isinstance(item, dict):
                    history.append(Message(
                        sender=item.get("sender", "scammer"),
                        text=item.get("text", ""),
                        timestamp=item.get("timestamp")
                    ))
    
    message_text = message_text.strip() if message_text else ""
    
    if not message_text:
        raise HTTPException(status_code=400, detail="Message text cannot be empty")
    
    # Process
    detection = detect_scam(message_text, history)
    extracted = extract_intelligence(message_text, history)
    agent_response = generate_agent_response(message_text, history)
    metrics = calculate_engagement(history)
    notes = generate_agent_notes(detection, extracted)
    
    return HoneypotResponse(
        status="success",
        scamDetected=detection["is_scam"],
        agentResponse=agent_response,
        engagementMetrics=metrics,
        extractedIntelligence=extracted,
        agentNotes=notes,
    )

# ==================== Endpoints ====================
@app.get("/")
async def root():
    return {
        "status": "online",
        "service": "SENTINEL Agentic Honeypot",
        "version": "3.0.0",
        "endpoints": ["/analyze", "/analyze-message"],
    }

@app.get("/health")
async def health():
    return {"status": "healthy"}

@app.post("/analyze")
async def analyze(
    request: Request,
    x_api_key: Optional[str] = Header(None)
):
    """Primary endpoint - accepts flexible JSON input."""
    # Verify API key
    if not x_api_key:
        raise HTTPException(status_code=401, detail="Missing x-api-key header")
    if x_api_key != API_KEY:
        raise HTTPException(status_code=403, detail="Invalid API key")
    
    try:
        data = await request.json()
    except:
        raise HTTPException(status_code=400, detail="Invalid JSON body")
    
    return process_request(data)

@app.post("/analyze-message")
async def analyze_message(
    request: Request,
    x_api_key: Optional[str] = Header(None)
):
    """Alias endpoint - same as /analyze."""
    if not x_api_key:
        raise HTTPException(status_code=401, detail="Missing x-api-key header")
    if x_api_key != API_KEY:
        raise HTTPException(status_code=403, detail="Invalid API key")
    
    try:
        data = await request.json()
    except:
        raise HTTPException(status_code=400, detail="Invalid JSON body")
    
    return process_request(data)

# ==================== Run ====================
if __name__ == "__main__":
    import uvicorn
    port = int(os.getenv("PORT", 8000))
    uvicorn.run(app, host="0.0.0.0", port=port)
