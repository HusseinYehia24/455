from flask import Flask, render_template, request, redirect, url_for, send_from_directory
from aes import AES, hex_to_bytes, bytes_to_hex, pad_with_count, unpad_with_count

app = Flask(__name__)

MODES = ['ECB', 'CBC', 'CFB', 'OFB', 'CTR']
def build_trace_from_form(form):
    # operation: encrypt or decrypt
    operation = form.get('operation', 'encrypt')
    mode = form.get('mode', 'ECB')
    key_hex = form.get('key_hex', '')
    key_size = int(form.get('key_size', '128'))
    plaintext = form.get('plaintext', '')
    cipher_hex = form.get('cipher_hex', '')
    iv_hex = form.get('iv_hex', '00000000000000000000000000000000')
    counter_hex = form.get('counter_hex', '00000000000000000000000000000000')

    key = hex_to_bytes(key_hex)
    iv = hex_to_bytes(iv_hex)
    counter = hex_to_bytes(counter_hex)

    aes = AES(key=key, key_size=key_size)
    
    # Get detailed key expansion trace
    round_keys, key_traces = aes.key_expansion_with_trace(key)

    trace = {
        'operation': operation,
        'mode': mode,
        'key_size': key_size,
        'round_keys': [[f"{w:08x}" for w in rk] for rk in aes.round_keys],
        'key_expansion_traces': key_traces,
        'blocks': [],
        'iv': bytes_to_hex(iv),
        'counter': bytes_to_hex(counter),
        'plaintext_raw': plaintext,
        'plaintext_hex': '',
        'padded_hex': ''
    }

    prev_cipher = iv
    ctr = int.from_bytes(counter, 'big')

    # prepare blocks depending on operation
    if operation == 'encrypt':
        data = plaintext.encode('utf-8')
        trace['plaintext_hex'] = bytes_to_hex(data)
        padded = pad_with_count(data)
        trace['padded_hex'] = bytes_to_hex(padded)
        blocks = [padded[i:i+16] for i in range(0, len(padded), 16)]
    else:
        ch = cipher_hex.replace('\n', '').replace('\r', '').replace(' ', '')
        if ch.startswith('0x'):
            ch = ch[2:]
        try:
            cbytes = bytes.fromhex(ch)
        except Exception:
            raise ValueError("Invalid cipher hex")
        if len(cbytes) % 16 != 0:
            raise ValueError("Ciphertext length must be multiple of 16 bytes")
        trace['combined_cipher_hex'] = bytes_to_hex(cbytes)
        blocks = [cbytes[i:i+16] for i in range(0, len(cbytes), 16)]

    for i, block in enumerate(blocks):
        block_trace = {}
        if operation == 'encrypt':
            block_trace['plain'] = bytes_to_hex(block)
            block_trace['block_index'] = i
            block_trace['mode_operations'] = []
            
            # ENCRYPT
            if mode == 'ECB':
                block_trace['mode_operations'].append({'op': 'input', 'desc': 'Plaintext block (unchanged)', 'value': bytes_to_hex(block)})
                states, out = aes.encrypt_block_with_trace(block)
                block_trace['mode_operations'].append({'op': 'aes_encrypt', 'desc': 'AES Encrypt', 'value': bytes_to_hex(out)})
            elif mode == 'CBC':
                if i == 0:
                    block_trace['mode_operations'].append({'op': 'input', 'desc': 'Plaintext block', 'value': bytes_to_hex(block)})
                    block_trace['mode_operations'].append({'op': 'xor_with', 'desc': 'XOR with IV', 'value': bytes_to_hex(prev_cipher)})
                else:
                    block_trace['mode_operations'].append({'op': 'input', 'desc': 'Plaintext block', 'value': bytes_to_hex(block)})
                    block_trace['mode_operations'].append({'op': 'xor_with', 'desc': f'XOR with Block {i-1} ciphertext', 'value': bytes_to_hex(prev_cipher)})
                xored = bytes(a ^ b for a, b in zip(block, prev_cipher))
                block_trace['mode_operations'].append({'op': 'xor_result', 'desc': 'XOR result', 'value': bytes_to_hex(xored)})
                states, out = aes.encrypt_block_with_trace(xored)
                block_trace['mode_operations'].append({'op': 'aes_encrypt', 'desc': 'AES Encrypt', 'value': bytes_to_hex(out)})
                prev_cipher = out
            elif mode == 'CFB':
                if i == 0:
                    block_trace['mode_operations'].append({'op': 'encrypt_iv', 'desc': 'Encrypt IV', 'value': bytes_to_hex(prev_cipher)})
                else:
                    block_trace['mode_operations'].append({'op': 'encrypt_prev', 'desc': f'Encrypt Block {i-1} ciphertext', 'value': bytes_to_hex(prev_cipher)})
                states, keystream = aes.encrypt_block_with_trace(prev_cipher)
                block_trace['mode_operations'].append({'op': 'keystream', 'desc': 'Keystream generated', 'value': bytes_to_hex(keystream)})
                block_trace['mode_operations'].append({'op': 'xor_plain', 'desc': 'XOR keystream with plaintext', 'value': bytes_to_hex(block)})
                out = bytes(a ^ b for a, b in zip(keystream, block))
                block_trace['mode_operations'].append({'op': 'result', 'desc': 'Ciphertext output', 'value': bytes_to_hex(out)})
                prev_cipher = out
            elif mode == 'OFB':
                if i == 0:
                    block_trace['mode_operations'].append({'op': 'encrypt_iv', 'desc': 'Encrypt IV', 'value': bytes_to_hex(prev_cipher)})
                else:
                    block_trace['mode_operations'].append({'op': 'encrypt_keystream', 'desc': 'Encrypt previous keystream', 'value': bytes_to_hex(prev_cipher)})
                states, keystream = aes.encrypt_block_with_trace(prev_cipher)
                block_trace['mode_operations'].append({'op': 'keystream', 'desc': 'New keystream generated', 'value': bytes_to_hex(keystream)})
                block_trace['mode_operations'].append({'op': 'xor_plain', 'desc': 'XOR keystream with plaintext', 'value': bytes_to_hex(block)})
                out = bytes(a ^ b for a, b in zip(keystream, block))
                block_trace['mode_operations'].append({'op': 'result', 'desc': 'Ciphertext output', 'value': bytes_to_hex(out)})
                prev_cipher = keystream
            elif mode == 'CTR':
                counter_block = ctr.to_bytes(16, 'big')
                block_trace['mode_operations'].append({'op': 'counter', 'desc': f'Counter value {ctr}', 'value': bytes_to_hex(counter_block)})
                states, keystream = aes.encrypt_block_with_trace(counter_block)
                block_trace['mode_operations'].append({'op': 'keystream', 'desc': 'Keystream from encrypted counter', 'value': bytes_to_hex(keystream)})
                block_trace['mode_operations'].append({'op': 'xor_plain', 'desc': 'XOR keystream with plaintext', 'value': bytes_to_hex(block)})
                out = bytes(a ^ b for a, b in zip(keystream, block))
                block_trace['mode_operations'].append({'op': 'result', 'desc': 'Ciphertext output', 'value': bytes_to_hex(out)})
                ctr += 1
            else:
                raise ValueError("Unsupported mode")

            block_trace['cipher'] = bytes_to_hex(out)
            # Build labeled steps for encryption tracing
            labels = []
            labels.append('Initial AddRoundKey')
            for rn in range(1, aes.n_rounds):
                labels.append(f'Round {rn} — After SubBytes')
                labels.append(f'Round {rn} — After ShiftRows')
                labels.append(f'Round {rn} — After MixColumns')
                labels.append(f'Round {rn} — After AddRoundKey')
            labels.append(f'Round {aes.n_rounds} — After SubBytes')
            labels.append(f'Round {aes.n_rounds} — After ShiftRows')
            labels.append(f'Round {aes.n_rounds} — After AddRoundKey')

            steps = []
            for lbl, st in zip(labels, states):
                steps.append({'label': lbl, 'matrix': aes.state_to_hex_matrix(st)})

            block_trace['steps'] = steps
            trace['blocks'].append(block_trace)

        else:
            # DECRYPT
            block_trace['cipher'] = bytes_to_hex(block)
            block_trace['mode_operations'] = []
            
            if mode == 'ECB':
                block_trace['mode_operations'].append({'op': 'input', 'desc': 'Ciphertext block (unchanged)', 'value': bytes_to_hex(block)})
                states, out = aes.decrypt_block_with_trace(block)
                block_trace['mode_operations'].append({'op': 'aes_decrypt', 'desc': 'AES Decrypt', 'value': bytes_to_hex(out)})
            elif mode == 'CBC':
                block_trace['mode_operations'].append({'op': 'input', 'desc': 'Ciphertext block', 'value': bytes_to_hex(block)})
                block_trace['mode_operations'].append({'op': 'aes_decrypt', 'desc': 'AES Decrypt', 'value': bytes_to_hex(block)})
                states, decrypted = aes.decrypt_block_with_trace(block)
                block_trace['mode_operations'].append({'op': 'decrypted', 'desc': 'Decrypted result', 'value': bytes_to_hex(decrypted)})
                if i == 0:
                    block_trace['mode_operations'].append({'op': 'xor_with', 'desc': 'XOR with IV', 'value': bytes_to_hex(prev_cipher)})
                else:
                    block_trace['mode_operations'].append({'op': 'xor_with', 'desc': f'XOR with Block {i-1} ciphertext', 'value': bytes_to_hex(prev_cipher)})
                out = bytes(a ^ b for a, b in zip(decrypted, prev_cipher))
                block_trace['mode_operations'].append({'op': 'result', 'desc': 'Plaintext output', 'value': bytes_to_hex(out)})
                prev_cipher = block
            elif mode == 'CFB':
                if i == 0:
                    block_trace['mode_operations'].append({'op': 'encrypt_iv', 'desc': 'Encrypt IV', 'value': bytes_to_hex(prev_cipher)})
                else:
                    block_trace['mode_operations'].append({'op': 'encrypt_prev', 'desc': f'Encrypt Block {i-1} ciphertext', 'value': bytes_to_hex(prev_cipher)})
                states, keystream = aes.encrypt_block_with_trace(prev_cipher)
                block_trace['mode_operations'].append({'op': 'keystream', 'desc': 'Keystream generated', 'value': bytes_to_hex(keystream)})
                block_trace['mode_operations'].append({'op': 'xor_cipher', 'desc': 'XOR keystream with ciphertext', 'value': bytes_to_hex(block)})
                out = bytes(a ^ b for a, b in zip(block, keystream))
                block_trace['mode_operations'].append({'op': 'result', 'desc': 'Plaintext output', 'value': bytes_to_hex(out)})
                prev_cipher = block
            elif mode == 'OFB':
                if i == 0:
                    block_trace['mode_operations'].append({'op': 'encrypt_iv', 'desc': 'Encrypt IV', 'value': bytes_to_hex(prev_cipher)})
                else:
                    block_trace['mode_operations'].append({'op': 'encrypt_prev', 'desc': f'Encrypt Block {i-1} keystream', 'value': bytes_to_hex(prev_cipher)})
                states, keystream = aes.encrypt_block_with_trace(prev_cipher)
                block_trace['mode_operations'].append({'op': 'keystream', 'desc': 'Keystream generated', 'value': bytes_to_hex(keystream)})
                block_trace['mode_operations'].append({'op': 'xor_cipher', 'desc': 'XOR keystream with ciphertext', 'value': bytes_to_hex(block)})
                out = bytes(a ^ b for a, b in zip(block, keystream))
                block_trace['mode_operations'].append({'op': 'result', 'desc': 'Plaintext output', 'value': bytes_to_hex(out)})
                prev_cipher = keystream
            elif mode == 'CTR':
                counter_block = ctr.to_bytes(16, 'big')
                block_trace['mode_operations'].append({'op': 'counter', 'desc': f'Counter block {i}', 'value': bytes_to_hex(counter_block)})
                states, keystream = aes.encrypt_block_with_trace(counter_block)
                block_trace['mode_operations'].append({'op': 'keystream', 'desc': 'Keystream generated', 'value': bytes_to_hex(keystream)})
                block_trace['mode_operations'].append({'op': 'xor_cipher', 'desc': 'XOR keystream with ciphertext', 'value': bytes_to_hex(block)})
                out = bytes(a ^ b for a, b in zip(block, keystream))
                block_trace['mode_operations'].append({'op': 'result', 'desc': 'Plaintext output', 'value': bytes_to_hex(out)})
                ctr += 1
            else:
                raise ValueError("Unsupported mode")

            block_trace['plain'] = bytes_to_hex(out)
            # Build labeled steps for decryption tracing
            labels = []
            labels.append(f'Initial AddRoundKey (Round {aes.n_rounds})')
            labels.append('After InvShiftRows')
            labels.append('After InvSubBytes')
            for rn in range(aes.n_rounds-1, 0, -1):
                labels.append(f'Round {rn} — After AddRoundKey')
                labels.append(f'Round {rn} — After InvMixColumns')
                labels.append(f'Round {rn} — After InvShiftRows')
                labels.append(f'Round {rn} — After InvSubBytes')
            labels.append('Final AddRoundKey (Round 0)')

            steps = []
            for lbl, st in zip(labels, states):
                steps.append({'label': lbl, 'matrix': aes.state_to_hex_matrix(st)})

            block_trace['steps'] = steps
            trace['blocks'].append(block_trace)

    # If decrypting, attempt to unpad and provide human-readable plaintext
    if operation == 'decrypt':
        all_plain = b''.join(bytes.fromhex(b['plain']) for b in trace['blocks'])
        unp = unpad_with_count(all_plain)
        try:
            trace['decrypted_text'] = unp.decode('utf-8')
        except Exception:
            trace['decrypted_text'] = None
        trace['combined_plain_hex'] = ''.join(b['plain'] for b in trace['blocks'])
    else:
        trace['combined_cipher_hex'] = ''.join(b['cipher'] for b in trace['blocks'])

    trace['operation'] = operation
    return trace

@app.route('/', methods=['GET', 'POST'])
def index():
    trace = None
    error = None
    form_data = {}
    if request.method == 'POST':
        form_data = request.form
        try:
            trace = build_trace_from_form(request.form)
        except ValueError as exc:
            error = str(exc)
    return render_template('index.html', modes=MODES, trace=trace, error=error, form_data=form_data)

@app.route('/encrypt', methods=['POST'])
def encrypt():
    try:
        trace = build_trace_from_form(request.form)
    except ValueError as exc:
        return str(exc), 400
    return render_template('result.html', trace=trace)

@app.route('/mode-info/<mode>')
def mode_info(mode):
    if mode not in MODES:
        return "Invalid mode", 404
    return render_template('mode_info.html', mode=mode)

@app.route('/images/<path:filename>')
def images(filename):
    # Serve images from the images directory
    response = send_from_directory('images', filename)
    # Disable caching so updated diagrams show immediately
    response.headers['Cache-Control'] = 'no-cache, no-store, must-revalidate'
    response.headers['Pragma'] = 'no-cache'
    response.headers['Expires'] = '0'
    return response

if __name__ == '__main__':
    app.run(debug=True)
