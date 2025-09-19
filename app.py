import os
import time
import oqs
from flask import Flask, request, jsonify
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend

app = Flask(__name__)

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

@app.route('/api/generate-keys', methods=['GET'])
def generate_keys():
    """Generate Kyber key pair and return public key"""
    try:
        with oqs.KeyEncapsulation("Kyber768") as kem:
            public_key = kem.generate_keypair()
            private_key = kem.export_secret_key()
            
            return jsonify({
                'public_key': public_key.hex(),
                'private_key': private_key.hex(),
                'message': 'Keys generated successfully'
            }), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/encapsulate', methods=['POST'])
def encapsulate():
    """Encapsulate an AES key using Kyber public key"""
    try:
        data = request.get_json()
        if not data or 'public_key' not in data:
            return jsonify({'error': 'Public key is required'}), 400
        
        public_key = bytes.fromhex(data['public_key'])
        original_aes_key = os.urandom(32)
        aes_iv = os.urandom(16)
        
        with oqs.KeyEncapsulation("Kyber768") as kem:
            ciphertext, shared_secret = kem.encap_secret(public_key)
            enc_key, enc_iv = derive_aes_keys(shared_secret)
            
            cipher = Cipher(algorithms.AES(enc_key), modes.CFB(enc_iv), backend=default_backend())
            encryptor = cipher.encryptor()
            encrypted_aes_key = encryptor.update(original_aes_key) + encryptor.finalize()
            
            return jsonify({
                'ciphertext': ciphertext.hex(),
                'encrypted_aes_key': encrypted_aes_key.hex(),
                'aes_iv': aes_iv.hex(),
                'message': 'AES key encapsulated successfully'
            }), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/decapsulate', methods=['POST'])
def decapsulate():
    """Decapsulate the AES key using Kyber private key"""
    try:
        data = request.get_json()
        required_fields = ['private_key', 'ciphertext', 'encrypted_aes_key']
        if not data or any(field not in data for field in required_fields):
            return jsonify({'error': 'Private key, ciphertext, and encrypted AES key are required'}), 400
        
        private_key = bytes.fromhex(data['private_key'])
        ciphertext = bytes.fromhex(data['ciphertext'])
        encrypted_aes_key = bytes.fromhex(data['encrypted_aes_key'])
        
        with oqs.KeyEncapsulation("Kyber768", secret_key=private_key) as kem:
            shared_secret = kem.decap_secret(ciphertext)
            dec_key, dec_iv = derive_aes_keys(shared_secret)
            
            cipher = Cipher(algorithms.AES(dec_key), modes.CFB(dec_iv), backend=default_backend())
            decryptor = cipher.decryptor()
            decrypted_aes_key = decryptor.update(encrypted_aes_key) + decryptor.finalize()
            
            return jsonify({
                'decrypted_aes_key': decrypted_aes_key.hex(),
                'message': 'AES key decapsulated successfully'
            }), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/encrypt', methods=['POST'])
def encrypt_data():
    """Encrypt data using AES key"""
    try:
        data = request.get_json()
        required_fields = ['aes_key', 'aes_iv', 'message']
        if not data or any(field not in data for field in required_fields):
            return jsonify({'error': 'AES key, IV, and message are required'}), 400
        
        aes_key = bytes.fromhex(data['aes_key'])
        aes_iv = bytes.fromhex(data['aes_iv'])
        message = data['message'].encode('utf-8')
        
        encrypted = aes_encrypt(message, aes_key, aes_iv)
        
        return jsonify({
            'encrypted_message': encrypted.hex(),
            'message': 'Data encrypted successfully'
        }), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/decrypt', methods=['POST'])
def decrypt_data():
    """Decrypt data using AES key"""
    try:
        data = request.get_json()
        required_fields = ['aes_key', 'aes_iv', 'encrypted_message']
        if not data or any(field not in data for field in required_fields):
            return jsonify({'error': 'AES key, IV, and encrypted message are required'}), 400
        
        aes_key = bytes.fromhex(data['aes_key'])
        aes_iv = bytes.fromhex(data['aes_iv'])
        encrypted_message = bytes.fromhex(data['encrypted_message'])
        
        decrypted = aes_decrypt(encrypted_message, aes_key, aes_iv)
        
        return jsonify({
            'decrypted_message': decrypted.decode('utf-8'),
            'message': 'Data decrypted successfully'
        }), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/full-demo', methods=['GET'])
def full_demo():
    """Complete demonstration of the Kyber AES key encapsulation process"""
    try:
        # Step 1: Generate Kyber keys
        with oqs.KeyEncapsulation("Kyber768") as kem:
            public_key = kem.generate_keypair()
            private_key = kem.export_secret_key()
            
            # Step 2: Generate random AES key and IV
            original_aes_key = os.urandom(32)
            aes_iv = os.urandom(16)
            
            # Step 3: Encapsulate AES key
            ciphertext, shared_secret = kem.encap_secret(public_key)
            enc_key, enc_iv = derive_aes_keys(shared_secret)
            
            cipher = Cipher(algorithms.AES(enc_key), modes.CFB(enc_iv), backend=default_backend())
            encryptor = cipher.encryptor()
            encrypted_aes_key = encryptor.update(original_aes_key) + encryptor.finalize()
            
            # Step 4: Decapsulate AES key
            with oqs.KeyEncapsulation("Kyber768", secret_key=private_key) as kem2:
                decapped_shared_secret = kem2.decap_secret(ciphertext)
                dec_key, dec_iv = derive_aes_keys(decapped_shared_secret)
                
                cipher = Cipher(algorithms.AES(dec_key), modes.CFB(dec_iv), backend=default_backend())
                decryptor = cipher.decryptor()
                decrypted_aes_key = decryptor.update(encrypted_aes_key) + decryptor.finalize()
            
            # Step 5: Test AES encryption/decryption
            test_message = b"Sur@690476"
            encrypted_message = aes_encrypt(test_message, decrypted_aes_key, aes_iv)
            decrypted_message = aes_decrypt(encrypted_message, decrypted_aes_key, aes_iv)
            
            success = (decrypted_aes_key == original_aes_key) and (decrypted_message == test_message)
            
            return jsonify({
                'kyber_public_key': public_key.hex(),
                'kyber_private_key': private_key.hex(),
                'original_aes_key': original_aes_key.hex(),
                'aes_iv': aes_iv.hex(),
                'kyber_ciphertext': ciphertext.hex(),
                'encrypted_aes_key': encrypted_aes_key.hex(),
                'decrypted_aes_key': decrypted_aes_key.hex(),
                'test_message': test_message.decode('utf-8'),
                'encrypted_test_message': encrypted_message.hex(),
                'decrypted_test_message': decrypted_message.decode('utf-8'),
                'success': success,
                'message': 'Full demonstration completed successfully' if success else 'Full demonstration failed'
            }), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/')
def index():
    """Root endpoint with API information"""
    return jsonify({
        'message': 'Kyber AES Key Encapsulation API',
        'endpoints': {
            'GET /api/generate-keys': 'Generate Kyber key pair',
            'POST /api/encapsulate': 'Encapsulate AES key using Kyber public key',
            'POST /api/decapsulate': 'Decapsulate AES key using Kyber private key',
            'POST /api/encrypt': 'Encrypt data using AES key',
            'POST /api/decrypt': 'Decrypt data using AES key',
            'GET /api/full-demo': 'Complete demonstration of the process'
        }
    }), 200

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port, debug=False)