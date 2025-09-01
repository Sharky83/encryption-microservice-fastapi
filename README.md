# Encryption Microservice

A robust FastAPI microservice for encrypting and decrypting data, files, or messages using AES and RSA algorithms. Includes key management, full API documentation, and Docker support.

## Features
- REST API for encryption and decryption
- Key management endpoints (create, retrieve)
- Support for AES (CBC, 256-bit) and RSA (2048-bit) algorithms
- Unit and integration tests (pytest)
- Dockerized for easy deployment
- Swagger/OpenAPI documentation

## API Endpoints
- `POST /encrypt` — Encrypt data (AES or RSA)
- `POST /decrypt` — Decrypt data (AES or RSA)
- `POST /keys` — Create a new key (AES or RSA)
- `GET /keys/{key_id}` — Retrieve key info (public key for RSA)

## Usage
1. Install dependencies: `pip install -r requirements.txt`
2. Run the service locally: `uvicorn app.encryption_service:service --reload --port 3004`
3. Access docs: [http://localhost:3004/docs](http://localhost:3004/docs)

## Environment Variables
See `.env.example` for configuration options:
- `SECRET_KEY` — Service secret (not used for encryption)
- `AES_KEY_SIZE` — AES key size (default: 32 bytes)
- `RSA_KEY_SIZE` — RSA key size (default: 2048 bits)

## Testing
Run all tests (API and direct function tests):
```
pytest tests/test_encryption.py
```
Or inside Docker:
```
docker compose exec encryption-service env PYTHONPATH=/app pytest tests/test_encryption.py
```

## Docker
Build and run the service:
```
docker compose up --build
```
Service will be available at `http://localhost:3004`

## Example: Encrypt/Decrypt Roundtrip
```
POST /encrypt {"data": "hello", "algorithm": "AES"} → returns encrypted, key_id
POST /decrypt {"encrypted": "...", "algorithm": "AES", "key_id": "..."} → returns decrypted
```

## Project Structure
- `app/` — Source code (FastAPI app, encryption logic, config)
- `tests/` — Unit and integration tests
- `.env.example` — Example environment variables
- `requirements.txt` — Dependencies
- `Dockerfile`, `docker-compose.yml` — Containerization
- `README.md` — Documentation
