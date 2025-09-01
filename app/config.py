import os
from dotenv import load_dotenv

load_dotenv()

class Settings:
    SECRET_KEY = os.getenv("SECRET_KEY", "default_secret")
    AES_KEY_SIZE = int(os.getenv("AES_KEY_SIZE", "32"))
    RSA_KEY_SIZE = int(os.getenv("RSA_KEY_SIZE", "2048"))

settings = Settings()
