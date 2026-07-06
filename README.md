# 🛡️ AI-Powered Web Application Firewall (WAF)

A production-grade WAF using DistilBERT for real-time HTTP request classification.

## Architecture

```
Client → WAF Gateway (8000) → Backend App (8002)
              ↓                      
         ML Service (8001)    
              ↓                      
       Logging Service (8003) → MongoDB
              ↓
         Dashboard (8501)
```

| Service          | Port | Description                              |
|------------------|------|------------------------------------------|
| WAF Gateway      | 8000 | Intercepts, classifies, proxies requests |
| ML Service       | 8001 | DistilBERT inference + rule fallback     |
| Backend App      | 8002 | Demo application behind the WAF          |
| Logging Service  | 8003 | Structured log storage (MongoDB)         |
| Dashboard        | 8501 | Real-time Streamlit visualization        |

## Quick Start

### Prerequisites
- Docker + Docker Compose v2
  ```bash
  docker --version        # 20.10+
  docker compose version  # v2+
  ```

### 1. Build and Start All Services
```bash
docker compose up --build -d
```

### 2. Verify Services Are Running
```bash
docker compose ps
curl http://localhost:8000/health
curl http://localhost:8001/health
curl http://localhost:8003/health
```

### 3. (Optional) Train the DistilBERT Model
The ML service uses rule-based fallback by default. To train the model:
```bash
# Inside the ml-service container
docker exec -it waf-ml-service python train.py

# Or locally
cd ml-service
pip install -r requirements.txt
DATA_PATH=../data/training_data.csv python train.py
```

### 4. Seed Demo Data
```bash
pip install requests
python scripts/seed_logs.py --count 300
```

### 5. Run Attack Tests
```bash
python scripts/test_waf.py
```

### 6. Open Dashboard
Navigate to: **http://localhost:8501**

---

## WAF Features

### Request Classification
- **normal** — legitimate traffic
- **sqli** — SQL injection attacks
- **xss** — Cross-site scripting
- **command_injection** — OS command injection

### Rate Limiting
- 60 requests/minute per IP (configurable)
- Returns HTTP 429 on breach

### Auto IP Blocking
- IPs with ≥5 malicious requests are auto-blocked
- Manual block/unblock via API or dashboard

---

## API Reference

### WAF Gateway
```
GET  /_waf/status          — WAF status and blocked IPs
POST /_waf/block/{ip}      — Block an IP
DELETE /_waf/block/{ip}    — Unblock an IP
```

### ML Service
```
POST /classify             — Classify a request
  Body: {"request_text": "GET /page?id=1 OR 1=1 HTTP/1.1"}
  
GET  /health               — Health check
```

### Logging Service
```
POST /logs                 — Store a log entry
GET  /logs                 — Query logs (filters: decision, attack_type, ip)
GET  /logs/stats           — Aggregated statistics
GET  /logs/recent-attacks  — Recent blocked requests
```

---

## Configuration (Environment Variables)

| Variable              | Default                        | Description                    |
|-----------------------|--------------------------------|--------------------------------|
| BLOCK_THRESHOLD       | 0.75                           | Min confidence to block        |
| RATE_LIMIT_REQUESTS   | 60                             | Max requests per window        |
| RATE_LIMIT_WINDOW     | 60                             | Rate limit window (seconds)    |
| AUTO_BLOCK_THRESHOLD  | 5                              | Malicious hits before auto-block|
| ML_SERVICE_URL        | http://ml-service:8001         | ML service endpoint            |
| BACKEND_URL           | http://backend-app:8002        | Backend app endpoint           |
| LOGGING_SERVICE_URL   | http://logging-service:8003    | Logging service endpoint       |
| MONGO_URL             | mongodb://mongodb:27017        | MongoDB connection string      |

---

## Project Structure

```
dt firewall/
├── waf-gateway/          # FastAPI WAF proxy + rate limiting
│   ├── main.py
│   ├── requirements.txt
│   └── Dockerfile
├── ml-service/           # DistilBERT inference + rule fallback
│   ├── main.py
│   ├── train.py
│   ├── requirements.txt
│   └── Dockerfile
├── backend-app/          # Demo application behind WAF
│   ├── main.py
│   ├── requirements.txt
│   └── Dockerfile
├── logging-service/      # MongoDB-backed log storage
│   ├── main.py
│   ├── requirements.txt
│   └── Dockerfile
├── dashboard/            # Streamlit real-time dashboard
│   ├── app.py
│   ├── requirements.txt
│   └── Dockerfile
├── data/
│   └── training_data.csv # Labeled WAF training dataset
├── scripts/
│   ├── test_waf.py       # Attack simulation test suite
│   └── seed_logs.py      # Demo data seeder
└── docker-compose.yml
```

---

## ML Model Details

- **Base model**: `distilbert-base-uncased` (66M parameters)
- **Task**: 4-class sequence classification
- **Classes**: normal (0), sqli (1), xss (2), command_injection (3)
- **Input**: Raw HTTP request text (truncated to 128 tokens)
- **Fallback**: Regex rule engine when model is not trained

### Training
```bash
cd ml-service
EPOCHS=5 DATA_PATH=../data/training_data.csv python train.py
```

---

## Stopping Services
```bash
docker compose down
docker compose down -v  # also removes MongoDB volume
```
