import pytest
from fastapi.testclient import TestClient
from app.encryption_service import service

client = TestClient(service)

def test_encrypt_endpoint():
    response = client.post("/encrypt", json={"data": "hello", "algorithm": "AES"})
    assert response.status_code == 200
    assert "encrypted" in response.json()

def test_decrypt_endpoint():
    # First, encrypt some data
    enc_response = client.post("/encrypt", json={"data": "hello", "algorithm": "AES"})
    assert enc_response.status_code == 200
    enc_json = enc_response.json()
    encrypted = enc_json["encrypted"]
    key_id = enc_json["key_id"]
    # Now, decrypt using the returned encrypted value and key_id
    dec_response = client.post("/decrypt", json={"encrypted": encrypted, "algorithm": "AES", "key_id": key_id})
    assert dec_response.status_code == 200
    dec_json = dec_response.json()
    assert "decrypted" in dec_json
    assert dec_json["decrypted"] == "hello"


def test_aes_encrypt_decrypt_direct():
    from app.encryption_service import aes_encrypt, aes_decrypt
    key = b"a" * 32  # 256-bit key
    data = "testdata"
    encrypted = aes_encrypt(data, key)
    decrypted = aes_decrypt(encrypted, key)
    assert decrypted == data

def test_rsa_encrypt_decrypt_direct():
    from app.encryption_service import rsa_encrypt, rsa_decrypt
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.backends import default_backend
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )
    public_key = private_key.public_key()
    data = "testdata"
    encrypted = rsa_encrypt(data, public_key)
    decrypted = rsa_decrypt(encrypted, private_key)
    assert decrypted == data
