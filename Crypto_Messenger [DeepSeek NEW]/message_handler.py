"""
Handles message encryption/decryption and key exchange
FIXED: Ensures Key Consistency by reusing existing keys during handshake
"""
import json
import base64
import uuid
import os
from datetime import datetime
from crypto.rsa import RSA
from crypto.diffie_hellman import DiffieHellman
from crypto.aes import AES
from crypto.des import DES
from storage import Storage
from network import MessageClient

class MessageHandler:
    """Handles all message processing and encryption"""
    
    def __init__(self, username, host, port):
        self.username = username
        self.host = host
        self.port = port
        self.rsa_keys = None
        self.dh = None
        self.conversations = {}
        
    def generate_rsa_keys(self):
        """Generate RSA key pair for this instance"""
        if not self.rsa_keys:
            self.rsa_keys = RSA.generate_keys()
        return self.rsa_keys
    
    def init_diffie_hellman(self):
        """Initialize Diffie-Hellman for key exchange"""
        self.dh = DiffieHellman()
        public_key = self.dh.generate_keys()
        return public_key
    
    def encrypt_with_aes(self, message, key):
        """Encrypt message with AES"""
        try:
            aes = AES(key)
            encrypted = aes.encrypt(message)
            return base64.b64encode(encrypted).decode('utf-8')
        except Exception as e:
            print(f"DEBUG ERROR in AES encryption: {str(e)}")
            raise
    
    def decrypt_with_aes(self, encrypted_b64, key):
        """Decrypt AES-encrypted message"""
        aes = AES(key)
        encrypted = base64.b64decode(encrypted_b64)
        decrypted = aes.decrypt(encrypted)
        return decrypted.decode('utf-8')
    
    def encrypt_with_des(self, message, key):
        """Encrypt message with DES"""
        if len(key) > 8: key = key[:8]
        elif len(key) < 8: key = key.ljust(8, b'\0')
        des = DES(key)
        encrypted = des.encrypt(message)
        return base64.b64encode(encrypted).decode('utf-8')
    
    def decrypt_with_des(self, encrypted_b64, key):
        """Decrypt DES-encrypted message"""
        if len(key) > 8: key = key[:8]
        elif len(key) < 8: key = key.ljust(8, b'\0')
        des = DES(key)
        encrypted = base64.b64decode(encrypted_b64)
        decrypted = des.decrypt(encrypted)
        return decrypted.decode('utf-8')
    
    def perform_rsa_key_exchange(self, other_user, other_host, other_port):
        """Perform RSA-based key exchange"""
        if not self.rsa_keys:
            self.generate_rsa_keys()
        
        public_key = self.rsa_keys[0]
        
        key_exchange_msg = {
            "type": "key_exchange_init",
            "algorithm": "RSA",
            "public_key": {
                "n": str(public_key[0]),
                "e": str(public_key[1])
            },
            "from_user": self.username,
            "from_host": self.host,
            "from_port": self.port
        }
        
        success, response = MessageClient.send_http_post(
            other_host, other_port, "", key_exchange_msg
        )
        
        if not success:
            return False, f"Failed to send key exchange: {response}"
        
        if response.get("type") == "key_exchange_response":
            return self._handle_key_exchange_response(response, other_user)
        
        return True, "Key exchange initiated"
    
    def perform_dh_key_exchange(self, other_user, other_host, other_port):
        """Perform Diffie-Hellman key exchange"""
        public_key = self.init_diffie_hellman()
        
        key_exchange_msg = {
            "type": "key_exchange_init",
            "algorithm": "DH",
            "public_key": str(public_key),
            "from_user": self.username,
            "from_host": self.host,
            "from_port": self.port
        }
        
        success, response = MessageClient.send_http_post(
            other_host, other_port, "", key_exchange_msg
        )
        
        if not success:
            return False, f"Failed to send key exchange: {response}"
        
        if response.get("type") == "key_exchange_response":
            return self._handle_key_exchange_response(response, other_user)
        
        return True, "Diffie-Hellman key exchange initiated"
    
    def _handle_key_exchange_response(self, data, other_user):
        """Handle key exchange response"""
        algorithm = data.get("algorithm")
        target_algo = "AES"
        
        if algorithm == "RSA":
            encrypted_key_b64 = data.get("encrypted_key")
            if not self.rsa_keys or not encrypted_key_b64:
                return False, "Invalid RSA response"
            
            try:
                encrypted_key = base64.b64decode(encrypted_key_b64)
                symmetric_key_hex = RSA.decrypt_string(encrypted_key, self.rsa_keys[1])
                symmetric_key = bytes.fromhex(symmetric_key_hex)
                
                Storage.save_symmetric_key(self.username, other_user, symmetric_key, target_algo)
                return True, "Key exchange completed"
            except Exception as e:
                return False, f"Failed to decrypt key: {str(e)}"
            
        elif algorithm == "DH":
            try:
                other_public_key = int(data.get("public_key"))
                shared_secret = self.dh.compute_shared_secret(other_public_key)
                Storage.save_symmetric_key(self.username, other_user, shared_secret, target_algo)
                return True, "DH Key exchange completed"
            except Exception as e:
                return False, f"DH Error: {str(e)}"
        
        return False, f"Unknown algorithm: {algorithm}"
    
    def handle_incoming(self, data):
        """Handle incoming messages"""
        msg_type = data.get("type")
        if msg_type == "key_exchange_init":
            return self._handle_key_exchange_init(data)
        elif msg_type == "key_exchange_response":
            return self._handle_key_exchange_response_incoming(data)
        elif msg_type == "encrypted_message":
            return self._handle_encrypted_message(data)
        return {"status": "error", "message": "Unknown message type"}
    
    def _handle_key_exchange_init(self, data):
        """Handle incoming key exchange initiation"""
        algorithm = data.get("algorithm")
        from_user = data.get("from_user")
        target_algo = "AES"
        
        if algorithm == "RSA":
            try:
                other_public_key = (int(data["public_key"]["n"]), int(data["public_key"]["e"]))
                
                # CRITICAL FIX: Check if we already have a key for this user.
                # If we do, reuse it to avoid synchronization issues.
                existing_key = Storage.get_symmetric_key(self.username, from_user, target_algo)
                
                if existing_key:
                    symmetric_key = existing_key
                    print(f"DEBUG: Reusing existing symmetric key for {from_user}")
                else:
                    symmetric_key = os.urandom(16)
                    print(f"DEBUG: Generated NEW symmetric key for {from_user}")
                    # Save it locally immediately
                    Storage.save_symmetric_key(self.username, from_user, symmetric_key, target_algo)

                # Encrypt the key with sender's public key
                encrypted_key = RSA.encrypt_string(
                    symmetric_key.hex(),
                    other_public_key
                )
                
                return {
                    "type": "key_exchange_response",
                    "algorithm": "RSA",
                    "encrypted_key": base64.b64encode(encrypted_key).decode('utf-8'),
                    "symmetric_algorithm": target_algo,
                    "from_user": self.username
                }
            except Exception as e:
                return {"status": "error", "message": str(e)}
            
        elif algorithm == "DH":
            try:
                other_public_key = int(data["public_key"])
                if not self.dh: self.init_diffie_hellman()
                
                shared_secret = self.dh.compute_shared_secret(other_public_key)
                Storage.save_symmetric_key(self.username, from_user, shared_secret, target_algo)
                
                return {
                    "type": "key_exchange_response",
                    "algorithm": "DH",
                    "public_key": str(self.dh.get_public_key()),
                    "from_user": self.username
                }
            except Exception as e:
                return {"status": "error", "message": str(e)}
        
        return {"status": "error", "message": "Unknown algorithm"}
    
    def _handle_key_exchange_response_incoming(self, data):
        return {"status": "received", "message": "Key exchange response received"}
    
    def _handle_encrypted_message(self, data):
        """Handle incoming encrypted message"""
        from_user = data.get("from_user")
        enc_content = data.get("content")
        algo = data.get("algorithm")
        msg_id = data.get("message_id")
        
        # Deduplication Check
        existing_conv = Storage.get_conversation(self.username, from_user)
        if existing_conv and "messages" in existing_conv:
            for m in existing_conv["messages"]:
                if m.get("message_id") == msg_id:
                    return {"status": "success", "message": "Duplicate ignored"}
        
        key = Storage.get_symmetric_key(self.username, from_user, algo)
        if not key:
            key = Storage.get_symmetric_key(self.username, from_user, "AES")
            
        if not key:
            return {"status": "error", "message": "No symmetric key found"}
        
        try:
            if algo == "AES": decrypted = self.decrypt_with_aes(enc_content, key)
            elif algo == "DES": decrypted = self.decrypt_with_des(enc_content, key)
            else: return {"status": "error", "message": "Unknown algo"}
            
            message_entry = {
                "sender": from_user,
                "receiver": self.username,
                "content": decrypted,
                "encrypted_content": enc_content,
                "algorithm": algo,
                "timestamp": datetime.now().isoformat(),
                "message_id": msg_id
            }
            Storage.save_conversation(self.username, from_user, [message_entry])
            return {"status": "success", "message": "Message decrypted"}
        except Exception as e:
            return {"status": "error", "message": str(e)}
    
    def send_message(self, to_user, host, port, message, algo="AES"):
        """Send an encrypted message"""
        key = Storage.get_symmetric_key(self.username, to_user, algo)
        if not key:
            # Fallback
            key = Storage.get_symmetric_key(self.username, to_user, "AES")
            
        if not key:
            return False, "No encryption key found. Please perform Key Exchange."
        
        try:
            if algo == "AES": enc = self.encrypt_with_aes(message, key)
            elif algo == "DES": enc = self.encrypt_with_des(message, key)
            else: return False, "Unknown algo"
            
            msg_id = str(uuid.uuid4())
            payload = {
                "type": "encrypted_message",
                "from_user": self.username,
                "content": enc,
                "algorithm": algo,
                "message_id": msg_id
            }
            
            success, response = MessageClient.send_http_post(host, port, "", payload)
            
            if success:
                # Save locally
                message_entry = {
                    "sender": self.username,
                    "receiver": to_user,
                    "content": message,
                    "encrypted_content": enc,
                    "algorithm": algo,
                    "timestamp": datetime.now().isoformat(),
                    "message_id": msg_id
                }
                Storage.save_conversation(self.username, to_user, [message_entry])
                return True, "Sent"
            return False, f"Failed: {response}"
        except Exception as e:
            return False, str(e)