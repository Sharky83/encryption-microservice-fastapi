
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from typing import Optional
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import padding as sym_padding
import base64
import os
from app.config import settings

service = FastAPI(title="Encryption Microservice")

class EncryptRequest(BaseModel):
    data: str
    algorithm: str
    key_id: Optional[str] = None

class DecryptRequest(BaseModel):
    encrypted: str
    algorithm: str
    key_id: Optional[str] = None

class KeyCreateRequest(BaseModel):
    algorithm: str
    key_size: Optional[int] = None

class KeyInfo(BaseModel):
    key_id: str
    algorithm: str
    public_key: Optional[str] = None

# In-memory key store (for demo; use secure storage in production)
key_store = {}

def generate_aes_key(key_size=32):
    key = os.urandom(key_size)
    key_id = base64.urlsafe_b64encode(os.urandom(8)).decode()
    key_store[key_id] = {"algorithm": "AES", "key": key}
    return key_id, key

def generate_rsa_key(key_size=2048):
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size,
        backend=default_backend()
    )
    key_id = base64.urlsafe_b64encode(os.urandom(8)).decode()
    key_store[key_id] = {
        "algorithm": "RSA",
        "private_key": private_key,
        "public_key": private_key.public_key()
    }
    return key_id, private_key

def get_key(key_id, algorithm):
    key_info = key_store.get(key_id)
    if not key_info or key_info["algorithm"] != algorithm:
        raise HTTPException(status_code=404, detail="Key not found")
    return key_info

def aes_encrypt(data: str, key: bytes) -> str:
    iv = os.urandom(16)
    padder = sym_padding.PKCS7(128).padder()
    padded_data = padder.update(data.encode()) + padder.finalize()
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ct = encryptor.update(padded_data) + encryptor.finalize()
    return base64.b64encode(iv + ct).decode()

def aes_decrypt(encrypted: str, key: bytes) -> str:
    raw = base64.b64decode(encrypted)
    iv = raw[:16]
    ct = raw[16:]
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    padded_data = decryptor.update(ct) + decryptor.finalize()
    unpadder = sym_padding.PKCS7(128).unpadder()
    data = unpadder.update(padded_data) + unpadder.finalize()
    return data.decode()

def rsa_encrypt(data: str, public_key) -> str:
    ct = public_key.encrypt(
        data.encode(),
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    return base64.b64encode(ct).decode()

def rsa_decrypt(encrypted: str, private_key) -> str:
    ct = base64.b64decode(encrypted)
    data = private_key.decrypt(
        ct,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    return data.decode()

@service.post("/encrypt")
def encrypt(req: EncryptRequest):
    if req.algorithm.upper() == "AES":
        if not req.key_id:
            key_id, key = generate_aes_key(settings.AES_KEY_SIZE)
        else:
            key_info = get_key(req.key_id, "AES")
            key = key_info["key"]
            key_id = req.key_id
        encrypted = aes_encrypt(req.data, key)
        return {"encrypted": encrypted, "key_id": key_id, "algorithm": "AES"}
    elif req.algorithm.upper() == "RSA":
        if not req.key_id:
            key_id, private_key = generate_rsa_key(settings.RSA_KEY_SIZE)
            public_key = private_key.public_key()
        else:
            key_info = get_key(req.key_id, "RSA")
            public_key = key_info["public_key"]
            key_id = req.key_id
        encrypted = rsa_encrypt(req.data, public_key)
        return {"encrypted": encrypted, "key_id": key_id, "algorithm": "RSA"}
    else:
        raise HTTPException(status_code=400, detail="Unsupported algorithm")

@service.post("/decrypt")
def decrypt(req: DecryptRequest):
    if req.algorithm.upper() == "AES":
        if not req.key_id:
            raise HTTPException(status_code=400, detail="key_id required for AES decryption")
        key_info = get_key(req.key_id, "AES")
        key = key_info["key"]
        decrypted = aes_decrypt(req.encrypted, key)
        return {"decrypted": decrypted, "algorithm": "AES"}
    elif req.algorithm.upper() == "RSA":
        if not req.key_id:
            raise HTTPException(status_code=400, detail="key_id required for RSA decryption")
        key_info = get_key(req.key_id, "RSA")
        private_key = key_info["private_key"]
        decrypted = rsa_decrypt(req.encrypted, private_key)
        return {"decrypted": decrypted, "algorithm": "RSA"}
    else:
        raise HTTPException(status_code=400, detail="Unsupported algorithm")

@service.post("/keys", response_model=KeyInfo)
def create_key(req: KeyCreateRequest):
    if req.algorithm.upper() == "AES":
        key_size = req.key_size or settings.AES_KEY_SIZE
        key_id, key = generate_aes_key(key_size)
        return KeyInfo(key_id=key_id, algorithm="AES")
    elif req.algorithm.upper() == "RSA":
        key_size = req.key_size or settings.RSA_KEY_SIZE
        key_id, private_key = generate_rsa_key(key_size)
        public_key = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode()
        return KeyInfo(key_id=key_id, algorithm="RSA", public_key=public_key)
    else:
        raise HTTPException(status_code=400, detail="Unsupported algorithm")

@service.get("/keys/{key_id}", response_model=KeyInfo)
def get_key_info(key_id: str):
    key_info = key_store.get(key_id)
    if not key_info:
        raise HTTPException(status_code=404, detail="Key not found")
    if key_info["algorithm"] == "AES":
        return KeyInfo(key_id=key_id, algorithm="AES")
    elif key_info["algorithm"] == "RSA":
        public_key = key_info["public_key"].public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode()
        return KeyInfo(key_id=key_id, algorithm="RSA", public_key=public_key)
    else:
        raise HTTPException(status_code=400, detail="Unsupported algorithm")
