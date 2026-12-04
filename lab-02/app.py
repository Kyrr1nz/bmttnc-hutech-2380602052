from flask import Flask, render_template, request, json
from cipher.caesar import CaesarCipher
from cipher.vigenere import VigenereCipher
from cipher.railfence import RailFenceCipher
from cipher.playfair import PlayFairCipher
from cipher.transposition import TranspositionCipher

app = Flask(__name__)

@app.before_request
def validate_cipher_input():
    fields = {
        'caesar_encrypt': ('inputPlainText', 'inputKeyPlain'),
        'caesar_decrypt': ('inputCipherText', 'inputKeyCipher'),
        'railfence_encrypt': ('inputPlainText', 'inputKeyPlain'),
        'railfence_decrypt': ('inputCipherText', 'inputKeyCipher'),
        'transposition_encrypt': ('inputPlainText', 'inputKeyPlain'),
        'transposition_decrypt': ('inputCipherText', 'inputKeyCipher'),
        'playfair_encrypt': ('inputPlainText', 'inputKeyPlain'),
        'playfair_decrypt': ('inputCipherText', 'inputKeyCipher')
    }
    if request.endpoint not in fields:
        return
    algorithm = request.endpoint.split('_')[0]
    text_field, key_field = fields[request.endpoint]
    text = request.form.get(text_field, '')
    key = request.form.get(key_field, '')
    upper_text = text.upper()
    error = None
    if algorithm in ('caesar', 'playfair') and not (upper_text.isascii() and upper_text.isalpha()):
        error = f'{algorithm.capitalize()} accepts letters A-Z only. Remove spaces, numbers, accents and punctuation.'
    elif algorithm in ('caesar', 'railfence', 'transposition'):
        try:
            numeric_key = int(key)
        except ValueError:
            error = 'Enter a whole number for the key.'
        else:
            if algorithm == 'caesar':
                if not 1 <= numeric_key <= 25:
                    error = 'Caesar key must be between 1 and 25.'
            elif len(text) < 3:
                error = 'Enter at least 3 characters to use a key smaller than the text length.'
            elif not 2 <= numeric_key < len(text):
                error = f'Key must be between 2 and {len(text) - 1} for a text of {len(text)} characters.'
    elif not (key.upper().isascii() and key.upper().isalpha()):
        error = 'Enter a Playfair keyword using letters A-Z only.'
    else:
        matrix = PlayFairCipher().create_playfair_matrix(key)
        letters = ''.join(''.join(row) for row in matrix)
        normalized_text = text.replace('J', 'I').upper() if request.endpoint == 'playfair_encrypt' else upper_text
        if len(letters) != 25 or set(letters) != set('ABCDEFGHIKLMNOPQRSTUVWXYZ'):
            error = 'Use a keyword without repeated letters. Replace J/j with I in the keyword.'
        elif 'J' in normalized_text:
            error = 'Replace J/j with I in the Playfair text.'
        elif request.endpoint == 'playfair_decrypt' and len(upper_text) % 2:
            error = 'Playfair cipher text must contain an even number of letters.'
    if error:
        return render_template(f'{algorithm}.html', error=error), 400

@app.route("/")
def home():
    return render_template('index.html')

@app.route("/caesar")
def caesar():
    return render_template('caesar.html')

@app.route("/encrypt", methods=['POST'])
def caesar_encrypt():
    text = request.form['inputPlainText']
    key = int(request.form['inputKeyPlain'])
    Caesar = CaesarCipher()
    encrypted_text = Caesar.encrypt_text(text, key)
    return render_template('caesar.html', result=encrypted_text, operation='encrypt')

@app.route("/decrypt", methods=['POST'])
def caesar_decrypt():
    text = request.form['inputCipherText']
    key = int(request.form['inputKeyCipher'])
    Caesar = CaesarCipher()
    decrypted_text = Caesar.decrypt_text(text, key)
    return render_template('caesar.html', result=decrypted_text, operation='decrypt')

@app.route("/vigenere")
def vigenere():
    return render_template('vigenere.html')

@app.route("/vigenere/encrypt", methods=['POST'])
def vigenere_encrypt():
    text = request.form['inputPlainText']
    key = request.form['inputKeyPlain']
    Vigenere = VigenereCipher()
    encrypted_text = Vigenere.vigenere_encrypt(text, key)
    return render_template('vigenere.html', result=encrypted_text, operation='encrypt')

@app.route("/vigenere/decrypt", methods=['POST'])
def vigenere_decrypt():
    text = request.form['inputCipherText']
    key = request.form['inputKeyCipher']
    Vigenere = VigenereCipher()
    decrypted_text = Vigenere.vigenere_decrypt(text, key)
    return render_template('vigenere.html', result=decrypted_text, operation='decrypt')

@app.route("/railfence")
def railfence():
    return render_template('railfence.html')

@app.route("/railfence/encrypt", methods=['POST'])
def railfence_encrypt():
    text = request.form['inputPlainText']
    key = int(request.form['inputKeyPlain'])
    RailFence = RailFenceCipher()
    encrypted_text = RailFence.rail_fence_encrypt(text, key)
    return render_template('railfence.html', result=encrypted_text, operation='encrypt')

@app.route("/railfence/decrypt", methods=['POST'])
def railfence_decrypt():
    text = request.form['inputCipherText']
    key = int(request.form['inputKeyCipher'])
    RailFence = RailFenceCipher()
    decrypted_text = RailFence.rail_fence_decrypt(text, key)
    return render_template('railfence.html', result=decrypted_text, operation='decrypt')

@app.route("/playfair")
def playfair():
    return render_template('playfair.html')

@app.route("/playfair/encrypt", methods=['POST'])
def playfair_encrypt():
    text = request.form['inputPlainText']
    key = request.form['inputKeyPlain']
    PlayFair = PlayFairCipher()
    matrix = PlayFair.create_playfair_matrix(key)
    encrypted_text = PlayFair.playfair_encrypt(text, matrix)
    return render_template('playfair.html', result=encrypted_text, operation='encrypt')

@app.route("/playfair/decrypt", methods=['POST'])
def playfair_decrypt():
    text = request.form['inputCipherText']
    key = request.form['inputKeyCipher']
    PlayFair = PlayFairCipher()
    matrix = PlayFair.create_playfair_matrix(key)
    decrypted_text = PlayFair.playfair_decrypt(text, matrix)
    return render_template('playfair.html', result=decrypted_text, operation='decrypt')

@app.route("/transposition")
def transposition():
    return render_template('transposition.html')

@app.route("/transposition/encrypt", methods=['POST'])
def transposition_encrypt():
    text = request.form['inputPlainText']
    key = int(request.form['inputKeyPlain'])
    Transposition = TranspositionCipher()
    encrypted_text = Transposition.encrypt(text, key)
    return render_template('transposition.html', result=encrypted_text, operation='encrypt')

@app.route("/transposition/decrypt", methods=['POST'])
def transposition_decrypt():
    text = request.form['inputCipherText']
    key = int(request.form['inputKeyCipher'])
    Transposition = TranspositionCipher()
    decrypted_text = Transposition.decrypt(text, key)
    return render_template('transposition.html', result=decrypted_text, operation='decrypt')

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5050, debug=True)
