# SENTINEL - Scam Intelligence API

Fast, lightweight API for scam detection and intelligence extraction.

## Quick Start

```bash
# Install dependencies
pip install -r requirements.txt

# Run server
uvicorn main:app --host 0.0.0.0 --port 8000
```

## API Usage

### Endpoint
```
POST /analyze-message
```

### Headers
```
Content-Type: application/json
x-api-key: sentinel-secret-key-2024
```

### Request Body
```json
{
  "message": "Dear Customer, your account has been suspended..."
}
```

### Response
```json
{
  "is_scam": true,
  "extracted_info": {
    "upi_id": "scammer@ybl",
    "bank_account": "12345678901234",
    "ifsc": "SBIN0001234",
    "phone_number": "+919876543210",
    "phishing_link": "http://bit.ly/scam-link"
  },
  "conversation_summary": "Threat Level: Confirmed Scam (Score: 75/100)..."
}
```

## Deploy to Render

1. Push to GitHub
2. Create new Web Service on Render
3. Set build command: `pip install -r requirements.txt`
4. Set start command: `uvicorn main:app --host 0.0.0.0 --port $PORT`
5. Add environment variable: `API_KEY=your-secret-key`

## Deploy to Railway

1. Push to GitHub
2. Create new project from repo
3. Railway auto-detects Python
4. Add environment variable: `API_KEY=your-secret-key`
