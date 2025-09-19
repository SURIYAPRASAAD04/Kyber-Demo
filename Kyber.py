import os
import time
import oqs
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend

def derive_aes_keys(shared_secret):
    """Derive AES key and IV from shared secret using HKDF"""
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=48,  
        salt=None,
        info=b'aes_key_derivation',
        backend=default_backend()
    )
    key_material = hkdf.derive(shared_secret)
    return key_material[:32], key_material[32:48]

def aes_encrypt(message, key, iv):
    """AES-256 encryption in CBC mode"""
    padder = padding.PKCS7(128).padder()
    padded = padder.update(message) + padder.finalize()
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    return encryptor.update(padded) + encryptor.finalize()

def aes_decrypt(ciphertext, key, iv):
    """AES-256 decryption in CBC mode"""
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()

def kyber_encapsulate_aes_key():
    """Generate Kyber key pair and encapsulate AES key"""
    print("=== Kyber AES Key Encapsulation ===")
    
    original_aes_key = os.urandom(32)
    aes_iv = os.urandom(16)
    
    print(f"Original AES Key: {original_aes_key.hex()}")
    print(f"AES IV: {aes_iv.hex()}")
    
    with oqs.KeyEncapsulation("Kyber768") as kem:
        public_key = kem.generate_keypair()
        private_key = kem.export_secret_key()
        
        print(f"Kyber Public Key Length: {len(public_key)} bytes")
        print(f"Kyber Private Key Length: {len(private_key)} bytes")
        
        start_time = time.time()
        ciphertext, shared_secret = kem.encap_secret(public_key)
        encapsulation_time = time.time() - start_time
        
        print(f"Kyber Ciphertext Length: {len(ciphertext)} bytes")
        print(f"Shared Secret: {shared_secret.hex()}")
        print(f"Encapsulation Time: {encapsulation_time:.6f} seconds")
        
        enc_key, enc_iv = derive_aes_keys(shared_secret)
        
        cipher = Cipher(algorithms.AES(enc_key), modes.CFB(enc_iv), backend=default_backend())
        encryptor = cipher.encryptor()
        encrypted_aes_key = encryptor.update(original_aes_key) + encryptor.finalize()
        
        print(f"Encrypted AES Key: {encrypted_aes_key.hex()}")
        
        return {
            'public_key': public_key,
            'private_key': private_key,
            'ciphertext': ciphertext,
            'encrypted_aes_key': encrypted_aes_key,
            'aes_iv': aes_iv,
            'original_aes_key': original_aes_key
        }

def kyber_decapsulate_aes_key(encapsulation_data):
    """Decapsulate the AES key using Kyber private key"""
    print("\n=== Kyber AES Key Decapsulation ===")
    
    with oqs.KeyEncapsulation("Kyber768", secret_key=encapsulation_data['private_key']) as kem:
        start_time = time.time()
        shared_secret = kem.decap_secret(encapsulation_data['ciphertext'])
        decapsulation_time = time.time() - start_time
        
        print(f"Decapsulated Shared Secret: {shared_secret.hex()}")
        print(f"Decapsulation Time: {decapsulation_time:.6f} seconds")
        
    
        dec_key, dec_iv = derive_aes_keys(shared_secret)
        
   
        cipher = Cipher(algorithms.AES(dec_key), modes.CFB(dec_iv), backend=default_backend())
        decryptor = cipher.decryptor()
        decrypted_aes_key = decryptor.update(encapsulation_data['encrypted_aes_key']) + decryptor.finalize()
        
        print(f"Decrypted AES Key: {decrypted_aes_key.hex()}")
        print(f"Original AES Key: {encapsulation_data['original_aes_key'].hex()}")
        
     
        if decrypted_aes_key == encapsulation_data['original_aes_key']:
            print("AES Key successfully recovered!")
            return decrypted_aes_key
        else:
            print("AES Key recovery failed!")
            return None

def test_aes_encryption_decryption(aes_key, aes_iv):
    """Test AES encryption/decryption with the recovered key"""
    print("\n=== Testing AES Encryption/Decryption ===")
    
    
    message = b"Sur@690476"
    print(f"Original Message: {message.decode()}")
    

    encrypted = aes_encrypt(message, aes_key, aes_iv)
    print(f"Encrypted Message Length: {len(encrypted)} bytes")

    decrypted = aes_decrypt(encrypted, aes_key, aes_iv)
    print(f"Decrypted Message: {decrypted.decode()}")
    
 
    if message == decrypted:
        print("AES Encryption/Decryption successful!")
    else:
        print("AES Encryption/Decryption failed!")

def main():
    """Main function to demonstrate Kyber AES key encapsulation"""
    
 
    encapsulation_data = kyber_encapsulate_aes_key()
    
   
    recovered_aes_key = kyber_decapsulate_aes_key(encapsulation_data)
    
    if recovered_aes_key is not None:
      
        test_aes_encryption_decryption(recovered_aes_key, encapsulation_data['aes_iv'])
    
    print("\n=== Summary ===")
    print("Kyber768 successfully encapsulated and protected the AES-256 key")
    print("The AES key can be securely transmitted alongside encrypted data")
    print("Only someone with the Kyber private key can recover the AES key")

if __name__ == "__main__":
    main()