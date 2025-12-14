"""
RSA Public Key Cryptography Implementation from Scratch
"""
import random
import os

class RSA:
    @staticmethod
    def is_prime(n, k=5):
        if n < 2: return False
        if n in (2, 3): return True
        if n % 2 == 0: return False
        r, d = 0, n - 1
        while d % 2 == 0:
            r += 1
            d //= 2
        for _ in range(k):
            a = random.randint(2, n - 2)
            x = pow(a, d, n)
            if x == 1 or x == n - 1: continue
            for _ in range(r - 1):
                x = pow(x, 2, n)
                if x == n - 1: break
            else: return False
        return True

    @staticmethod
    def generate_prime(bits):
        while True:
            p = random.getrandbits(bits)
            p |= (1 << (bits - 1)) | 1
            if RSA.is_prime(p): return p

    @staticmethod
    def extended_euc(a, b):
        if a == 0: return b, 0, 1
        gcd, x1, y1 = RSA.extended_euc(b % a, a)
        x = y1 - (b // a) * x1
        y = x1
        return gcd, x, y

    @staticmethod
    def mod_inverse(a, m):
        gcd, x, _ = RSA.extended_euc(a, m)
        if gcd != 1: raise ValueError("No modular inverse exists")
        return x % m

    @staticmethod
    def generate_keys(bits=1024):
        p = RSA.generate_prime(bits // 2)
        q = RSA.generate_prime(bits // 2)
        while p == q: q = RSA.generate_prime(bits // 2)
        n = p * q
        phi = (p - 1) * (q - 1)
        e = 65537
        while phi % e == 0: e = random.randint(2, phi - 1)
        d = RSA.mod_inverse(e, phi)
        return (n, e), (n, d)

    @staticmethod
    def _pad_pkcs1(message_bytes, target_length):
        # Simplified PKCS#1 v1.5 padding: 00 02 [random non-zero] 00 [message]
        if len(message_bytes) > target_length - 11:
            raise ValueError("Message too long for key size")
        
        padding_len = target_length - 3 - len(message_bytes)
        padding = b""
        while len(padding) < padding_len:
            byte = os.urandom(1)
            if byte != b'\x00': padding += byte
            
        return b'\x00\x02' + padding + b'\x00' + message_bytes

    @staticmethod
    def _unpad_pkcs1(padded_message):
        # Remove padding
        try:
            # Skip first 2 bytes (00 02)
            if padded_message[:2] != b'\x00\x02':
                # Sometimes the leading zero is lost in integer conversion
                if padded_message[0] == 2:
                    padded_message = b'\x00' + padded_message
                else:
                    return padded_message # Fallback
            
            # Find the 00 separator
            sep_index = padded_message.find(b'\x00', 2)
            if sep_index == -1: return padded_message
            return padded_message[sep_index+1:]
        except:
            return padded_message

    @staticmethod
    def encrypt_string(message, public_key):
        n, e = public_key
        key_len = (n.bit_length() + 7) // 8
        message_bytes = message.encode('utf-8') if isinstance(message, str) else bytes.fromhex(message)
        
        # Add Padding
        padded = RSA._pad_pkcs1(message_bytes, key_len)
        m_int = int.from_bytes(padded, 'big')
        c_int = pow(m_int, e, n)
        return c_int.to_bytes((c_int.bit_length() + 7) // 8, 'big')

    @staticmethod
    def decrypt_string(ciphertext, private_key):
        n, d = private_key
        key_len = (n.bit_length() + 7) // 8
        c_int = int.from_bytes(ciphertext, 'big')
        m_int = pow(c_int, d, n)
        
        decrypted_bytes = m_int.to_bytes(key_len, 'big')
        # Remove Padding
        unpadded = RSA._unpad_pkcs1(decrypted_bytes)
        
        try:
            return unpadded.decode('utf-8')
        except:
            return unpadded.hex()