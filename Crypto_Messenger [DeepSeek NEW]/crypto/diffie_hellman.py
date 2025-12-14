"""
Diffie-Hellman Key Exchange Implementation from Scratch
"""
import random
import hashlib

class DiffieHellman:
    """Diffie-Hellman key exchange implementation"""
    
    # Default parameters (similar to RFC 3526)
    DEFAULT_PRIME = int(
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
        "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
        "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
        "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
        "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
        "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
        "670C354E4ABC9804F1746C08CA237327FFFFFFFFFFFFFFFF", 16
    )
    DEFAULT_GENERATOR = 2
    
    def __init__(self, prime=None, generator=None):
        """Initialize DH with parameters"""
        self.p = prime or self.DEFAULT_PRIME
        self.g = generator or self.DEFAULT_GENERATOR
        self.private_key = None
        self.public_key = None
        self.shared_secret = None
    
    def generate_keys(self):
        """Generate private and public keys"""
        # Generate private key (a random number 1 < a < p-1)
        self.private_key = random.randint(2, self.p - 2)
        
        # Generate public key: g^a mod p
        self.public_key = pow(self.g, self.private_key, self.p)
        
        return self.public_key
    
    def compute_shared_secret(self, other_public_key):
        """Compute shared secret using other party's public key"""
        if not self.private_key:
            raise ValueError("Private key not generated")
        
        # Compute shared secret: (other_public_key)^a mod p
        self.shared_secret = pow(other_public_key, self.private_key, self.p)
        
        # Convert to bytes and hash for symmetric key
        shared_bytes = self.shared_secret.to_bytes((self.shared_secret.bit_length() + 7) // 8, 'big')
        
        # Use SHA-256 to get 256-bit key (we'll use first 16 bytes for AES-128)
        hashed = hashlib.sha256(shared_bytes).digest()
        return hashed[:16]  # 16 bytes = 128 bits for AES
    
    def get_public_key(self):
        """Get public key"""
        return self.public_key
    
    def get_shared_secret(self):
        """Get shared secret"""
        return self.shared_secret